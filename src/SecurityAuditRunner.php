<?php

declare(strict_types=1);

namespace PhilippeBaumann\SlimCheck;

use FilesystemIterator;
use Psr\Http\Message\ResponseInterface;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use ReflectionMethod;
use SplFileInfo;

/**
 * SlimCheck — Portable zero-dependency security audit suite for Slim 4 websites.
 */
final class SecurityAuditRunner
{
    private const USER_AGENT = 'SlimCheck/1.2';

    private const REQUIRED_HEADERS = [
        'X-Content-Type-Options',
        'X-Frame-Options',
        'Referrer-Policy',
        'Permissions-Policy',
        'Content-Security-Policy',
        'Cross-Origin-Opener-Policy',
        'X-Permitted-Cross-Domain-Policies',
    ];

    private const MIN_SLIM_VERSION = '4.16.3';

    private int $passed = 0;
    private int $warned = 0;
    private int $failed = 0;
    private int $skipped = 0;

    /**
     * @param list<string> $argv
     */
    public function run(array $argv): int
    {
        $options = $this->parseArgs(array_slice($argv, 1));

        if ($options['help']) {
            $this->printHelp();
            return 0;
        }

        $targetPath = $options['path'];
        if ($targetPath === null && $options['url'] === null) {
            $cwd = getcwd();
            $packageRoot = dirname(__DIR__);
            if (is_string($cwd)) {
                $resolvedCwd = realpath($cwd);
                $resolvedPackage = realpath($packageRoot);
                if (
                    $resolvedCwd !== false
                    && $resolvedCwd !== $resolvedPackage
                    && is_file($resolvedCwd . DIRECTORY_SEPARATOR . 'composer.json')
                ) {
                    $targetPath = $resolvedCwd;
                }
            }
        }

        if ($targetPath === null && $options['url'] === null) {
            $this->printHelp();
            return 0;
        }

        if ($targetPath !== null) {
            $resolved = realpath($targetPath);
            if ($resolved === false || !is_dir($resolved)) {
                $this->fail('Target path', 'Directory does not exist: ' . $targetPath);
                $this->printSummary();
                return 1;
            }
            $this->auditDirectory($resolved, $options['factory']);
            if ($options['audit']) {
                $this->auditComposerAdvisories($resolved);
            }
        }

        if ($options['url'] !== null) {
            $this->auditLiveUrl($options['url']);
        }

        $this->printSummary();

        return $this->failed > 0 ? 1 : 0;
    }

    /**
     * @param list<string> $args
     * @return array{path: ?string, url: ?string, factory: ?string, audit: bool, help: bool}
     */
    private function parseArgs(array $args): array
    {
        $result = [
            'path' => null,
            'url' => null,
            'factory' => null,
            'audit' => false,
            'help' => false,
        ];

        $count = count($args);
        for ($i = 0; $i < $count; $i++) {
            $arg = $args[$i];
            if ($arg === '--help' || $arg === '-h') {
                $result['help'] = true;
                continue;
            }
            if ($arg === '--audit') {
                $result['audit'] = true;
                continue;
            }
            foreach (['path', 'url', 'factory'] as $name) {
                $prefix = '--' . $name . '=';
                if (str_starts_with($arg, $prefix)) {
                    $result[$name] = substr($arg, strlen($prefix));
                    continue 2;
                }
                if ($arg === '--' . $name && isset($args[$i + 1])) {
                    $result[$name] = $args[++$i];
                    continue 2;
                }
            }
        }

        return $result;
    }

    private function printHelp(): void
    {
        echo "SlimCheck — Portable Slim 4 Security Audit Suite\n\n";
        echo "Usage:\n";
        echo "  slimcheck [--path=<dir>] [--url=<http(s)://...>] [--audit] [--factory=<FQCN::method>]\n\n";
        echo "Options:\n";
        echo "  --path=<dir>             Local Slim 4 project root to audit (auto-uses CWD if composer.json exists)\n";
        echo "  --url=<http(s)://...>    Live site URL to probe over HTTP/HTTPS\n";
        echo "  --audit                  Query Packagist Security Advisories API for all locked packages\n";
        echo "  --factory=<Class::fn>    Explicit App factory for PSR-7 checks (e.g. App\\AppFactory::create)\n";
        echo "  --help, -h               Show this help message\n";
    }

    private function auditDirectory(string $root, ?string $explicitFactory): void
    {
        echo "== Static & Repository Checks ($root) ==\n";

        $this->checkHtaccessFiles($root);
        $this->checkFrontControllerCliRouter($root);
        $this->checkErrorMiddlewareConfig($root);
        $this->checkPhpSecurityPatterns($root);
        $this->checkComposerDependencies($root);
        $this->checkTemplates($root);
        $this->checkJavaScriptSinks($root);
        $this->checkSvgAssets($root);

        echo "\n== In-Process Slim 4 PSR-7 Checks ==\n";
        $this->runInProcessSlimChecks($root, $explicitFactory);
    }

    private function checkHtaccessFiles(string $root): void
    {
        $publicHtaccess = $root . DIRECTORY_SEPARATOR . 'public' . DIRECTORY_SEPARATOR . '.htaccess';
        if (!is_file($publicHtaccess)) {
            $this->warn('public/.htaccess', 'File not found (skipping Apache checks; ensure Nginx configures headers & rules).');
        } else {
            $content = (string) file_get_contents($publicHtaccess);

            if (preg_match('/\bOptions\s+[^\r\n]*-Indexes\b/i', $content) === 1) {
                $this->pass('public/.htaccess directory listing', 'Options -Indexes is enabled.');
            } else {
                $this->fail('public/.htaccess directory listing', 'Missing "Options -Indexes" (risk of directory listing).');
            }

            $hasOpenRedirect = preg_match('/RewriteCond\s+%\{REQUEST_URI\}\s+\(\.\+\)\/\$/i', $content) === 1
                && preg_match('/RewriteRule\s+\^\s+%1\b/i', $content) === 1;
            if ($hasOpenRedirect) {
                $this->fail(
                    'public/.htaccess trailing-slash redirect',
                    'Vulnerable to //evil.com/ open redirect (uses %{REQUEST_URI} + %1). Use: RewriteRule ^(.+)/$ /$1 [L,R=301]'
                );
            } else {
                $this->pass('public/.htaccess trailing-slash redirect', 'No %{REQUEST_URI} open-redirect pattern detected.');
            }

            if (preg_match('/RewriteRule\s+\(\^\|\/\)\s*\\\\\.|<FilesMatch\s+["\']\^\\\\\.|RedirectMatch\s+.*\^\\\\\./i', $content) === 1
                || str_contains($content, '(^|/)\\.')
            ) {
                $this->pass('public/.htaccess dotfile blocking', 'Hidden dotfiles are blocked.');
            } else {
                $this->fail('public/.htaccess dotfile blocking', 'No dotfile blocking rule found (e.g. RewriteRule (^|/)\\.(?!well-known(/|$)) - [F,L]).');
            }

            if (preg_match('/Header\s+(?:always\s+)?unset\s+X-Powered-By\b/i', $content) === 1) {
                $this->pass('public/.htaccess X-Powered-By stripping', 'X-Powered-By is explicitly unset.');
            } else {
                $this->warn('public/.htaccess X-Powered-By stripping', 'Missing "Header always unset X-Powered-By" (PHP version may leak).');
            }

            foreach (array_merge(self::REQUIRED_HEADERS, ['Strict-Transport-Security']) as $header) {
                if (stripos($content, $header) !== false) {
                    $this->pass("public/.htaccess header: $header", 'Configured in Apache.');
                } else {
                    $this->fail("public/.htaccess header: $header", 'Missing from public/.htaccess.');
                }
            }

            if (preg_match('/Content-Security-Policy\s+"([^"]+)"/i', $content, $cspMatch) === 1) {
                $this->evaluateCspPolicy($cspMatch[1], 'public/.htaccess CSP');
            }
        }

        $rootHtaccess = $root . DIRECTORY_SEPARATOR . '.htaccess';
        if (is_file($rootHtaccess)) {
            $rootContent = (string) file_get_contents($rootHtaccess);

            if (preg_match('/\bOptions\s+[^\r\n]*-Indexes\b/i', $rootContent) === 1) {
                $this->pass('.htaccess (root) directory listing', 'Options -Indexes is enabled.');
            } else {
                $this->fail('.htaccess (root) directory listing', 'Missing "Options -Indexes" in root .htaccess.');
            }

            if (str_contains($rootContent, '(^|/)\\.') || preg_match('/composer\\\.\(json\|lock\)/i', $rootContent) === 1) {
                $this->pass('.htaccess (root) sensitive file blocking', 'Dotfiles / composer metadata blocked in root .htaccess.');
            } else {
                $this->warn('.htaccess (root) sensitive file blocking', 'Root .htaccess does not block dotfiles or composer.json/composer.lock.');
            }
        }
    }

    private function checkFrontControllerCliRouter(string $root): void
    {
        $frontController = $root . DIRECTORY_SEPARATOR . 'public' . DIRECTORY_SEPARATOR . 'index.php';
        if (!is_file($frontController)) {
            return;
        }

        $code = (string) file_get_contents($frontController);
        if (!str_contains($code, 'cli-server')) {
            return;
        }

        if (str_contains($code, 'realpath(')) {
            $this->pass('CLI-server static router containment', 'Uses realpath() containment check in public/index.php.');
        } else {
            $this->warn(
                'CLI-server static router containment',
                'public/index.php checks is_file(__DIR__ . $path) without realpath() directory containment.'
            );
        }
    }

    private function checkErrorMiddlewareConfig(string $root): void
    {
        $files = [];
        foreach (['src', 'app'] as $dir) {
            $candidate = $root . DIRECTORY_SEPARATOR . $dir;
            if (is_dir($candidate)) {
                $files = array_merge($files, $this->collectFiles($candidate, ['php']));
            }
        }
        $frontController = $root . DIRECTORY_SEPARATOR . 'public' . DIRECTORY_SEPARATOR . 'index.php';
        if (is_file($frontController)) {
            $files[] = $frontController;
        }

        $offenders = [];
        foreach ($files as $file) {
            $code = (string) file_get_contents($file);
            if (preg_match('/->addErrorMiddleware\s*\(\s*true\b/i', $code) === 1) {
                $offenders[] = $this->relativePath($root, $file);
            }
        }

        if ($offenders === []) {
            $this->pass('Slim ErrorMiddleware configuration', 'No hardcoded displayErrorDetails=true calls found.');
        } else {
            $this->fail(
                'Slim ErrorMiddleware configuration',
                'Hardcoded addErrorMiddleware(true, ...) leaks stack traces in: ' . implode(', ', $offenders)
            );
        }
    }

    private function checkPhpSecurityPatterns(string $root): void
    {
        $files = [];
        foreach (['src', 'app'] as $dir) {
            $candidate = $root . DIRECTORY_SEPARATOR . $dir;
            if (is_dir($candidate)) {
                $files = array_merge($files, $this->collectFiles($candidate, ['php']));
            }
        }
        $frontController = $root . DIRECTORY_SEPARATOR . 'public' . DIRECTORY_SEPARATOR . 'index.php';
        if (is_file($frontController)) {
            $files[] = $frontController;
        }

        if ($files === []) {
            $this->skip('PHP security pattern scan', 'No src/, app/, or public/index.php files found.');
            return;
        }

        $dangerousSinks = [];
        $sessionFiles = [];
        $mailFiles = [];
        $rawMailInputs = [];
        $unsanitizedMailFiles = [];

        foreach ($files as $file) {
            $rawCode = (string) file_get_contents($file);
            $rel = $this->relativePath($root, $file);
            $codeOnly = $this->stripPhpComments($rawCode);

            if (preg_match('/(?<!->|::|\?->)\b(?:eval|unserialize|shell_exec|exec|system|passthru|proc_open|popen)\s*\(/i', $codeOnly, $m) === 1) {
                $dangerousSinks[] = $rel . ' (' . trim($m[0]) . ')';
            }

            if (preg_match('/(?<!->|::|\?->)\bsession_start\s*\(/i', $codeOnly) === 1) {
                $sessionFiles[$rel] = $codeOnly;
            }

            if (preg_match('/(?<!->|::|\?->)\bmail\s*\(/i', $codeOnly) === 1) {
                $mailFiles[] = $rel;
                if (preg_match('/(?<!->|::|\?->)\bmail\s*\([^;]*\$_(?:POST|GET|REQUEST)\b/is', $codeOnly) === 1) {
                    $rawMailInputs[] = $rel;
                }
                $hasHeaderSanitize = str_contains($rawCode, '\\r') || str_contains($rawCode, '\\x00');
                $hasEmailFilter = stripos($codeOnly, 'FILTER_VALIDATE_EMAIL') !== false;
                if (!$hasHeaderSanitize || !$hasEmailFilter) {
                    $unsanitizedMailFiles[] = $rel;
                }
            }
        }

        if ($dangerousSinks === []) {
            $this->pass('PHP dangerous sink scan', 'No eval, unserialize, or shell execution calls found.');
        } else {
            $this->fail('PHP dangerous sink scan', 'Potentially unsafe PHP calls found: ' . implode(', ', $dangerousSinks));
        }

        if ($sessionFiles !== []) {
            $combined = implode("\n", $sessionFiles);
            $hasHttpOnly = stripos($combined, 'httponly') !== false;
            $hasSameSite = stripos($combined, 'samesite') !== false;
            $hasStrictMode = stripos($combined, 'use_strict_mode') !== false;

            if (!$hasHttpOnly || !$hasSameSite) {
                $missing = [];
                if (!$hasHttpOnly) {
                    $missing[] = 'httponly';
                }
                if (!$hasSameSite) {
                    $missing[] = 'samesite';
                }
                $this->fail(
                    'PHP session cookie hardening',
                    'session_start() missing required flags (' . implode(', ', $missing) . ') in: ' . implode(', ', array_keys($sessionFiles))
                );
            } elseif (!$hasStrictMode) {
                $this->warn(
                    'PHP session cookie hardening',
                    'httponly and samesite set, but use_strict_mode is missing in: ' . implode(', ', array_keys($sessionFiles))
                );
            } else {
                $this->pass(
                    'PHP session cookie hardening',
                    'session_start() configures httponly, samesite, and use_strict_mode.'
                );
            }
        }

        if ($mailFiles !== []) {
            if ($rawMailInputs !== []) {
                $this->fail(
                    'PHP mail() header-injection hygiene',
                    'Direct $_POST/$_GET/$_REQUEST passed to mail() in: ' . implode(', ', $rawMailInputs)
                );
            } elseif ($unsanitizedMailFiles !== []) {
                $this->warn(
                    'PHP mail() header-injection hygiene',
                    'mail() called without both control-char stripping and FILTER_VALIDATE_EMAIL in: ' . implode(', ', $unsanitizedMailFiles)
                );
            } else {
                $this->pass(
                    'PHP mail() header-injection hygiene',
                    'mail() calls sanitize control characters and validate email addresses.'
                );
            }
        }
    }

    private function stripPhpComments(string $code): string
    {
        $output = '';
        foreach (token_get_all($code) as $token) {
            if (is_array($token)) {
                if ($token[0] === T_COMMENT || $token[0] === T_DOC_COMMENT) {
                    continue;
                }
                $output .= $token[1];
            } else {
                $output .= $token;
            }
        }
        return $output;
    }

    private function checkComposerDependencies(string $root): void
    {
        $composerJson = $root . DIRECTORY_SEPARATOR . 'composer.json';
        if (!is_file($composerJson)) {
            $this->skip('Composer dependencies', 'composer.json not found.');
            return;
        }

        $lockFile = $root . DIRECTORY_SEPARATOR . 'composer.lock';
        if (!is_file($lockFile)) {
            $this->fail('composer.lock', 'composer.lock is missing (builds are not pinned to audited versions).');
            return;
        }

        $decoded = json_decode((string) file_get_contents($lockFile), true);
        if (!is_array($decoded)) {
            $this->fail('composer.lock', 'Unable to parse composer.lock JSON.');
            return;
        }

        $packages = array_merge($decoded['packages'] ?? [], $decoded['packages-dev'] ?? []);
        $slimVersion = null;
        foreach ($packages as $pkg) {
            if (is_array($pkg) && ($pkg['name'] ?? '') === 'slim/slim') {
                $slimVersion = (string) ($pkg['version'] ?? '');
                break;
            }
        }

        if ($slimVersion === null) {
            $this->warn('slim/slim version', 'slim/slim not listed in composer.lock.');
            return;
        }

        $normalized = ltrim($slimVersion, 'vV');
        if (str_starts_with($normalized, 'dev-')) {
            $this->warn('slim/slim version', "Development branch installed ($slimVersion); pin a release >= " . self::MIN_SLIM_VERSION . '.');
        } elseif (version_compare($normalized, self::MIN_SLIM_VERSION, '>=')) {
            $this->pass('slim/slim version', "Installed $slimVersion (>= " . self::MIN_SLIM_VERSION . ', patched for GHSA-w62v-rcw8-mxvw, GHSA-jjw6-p6v3-7mc7, GHSA-h797-3cr3-pc3x).');
        } else {
            $this->fail('slim/slim version', "Installed $slimVersion is below " . self::MIN_SLIM_VERSION . ' (vulnerable to GHSA-h797-3cr3-pc3x / GHSA-jjw6-p6v3-7mc7 / GHSA-w62v-rcw8-mxvw).');
        }
    }

    private function checkTemplates(string $root): void
    {
        $templateFiles = [];
        foreach (['templates', 'views', 'resources' . DIRECTORY_SEPARATOR . 'views'] as $dir) {
            $candidate = $root . DIRECTORY_SEPARATOR . $dir;
            if (is_dir($candidate)) {
                $templateFiles = array_merge($templateFiles, $this->collectFiles($candidate, ['php', 'html', 'htm', 'twig']));
            }
        }

        if ($templateFiles === []) {
            $this->skip('Template security audit', 'No templates/ or views/ directory found.');
            return;
        }

        $missingNoopener = [];
        $inlineEventHandlers = [];
        $rawSuperglobals = [];
        $inlineStyles = [];
        $postFormsTotal = 0;
        $postFormsMissingCsrf = [];

        foreach ($templateFiles as $file) {
            $html = (string) file_get_contents($file);
            $rel = $this->relativePath($root, $file);

            if (preg_match_all('/<form\b[^>]*\bmethod\s*=\s*["\']?post\b[^>]*>.*?<\/form>/is', $html, $formMatches) > 0) {
                foreach ($formMatches[0] as $formHtml) {
                    $postFormsTotal++;
                    if (preg_match('/<input\b[^>]*\bname\s*=\s*["\'][^"\']*(?:csrf|_token)[^"\']*["\']/i', $formHtml) !== 1) {
                        $postFormsMissingCsrf[] = $rel;
                    }
                }
            }

            if (preg_match_all('/<a\b[^>]*\btarget\s*=\s*["\']_blank["\'][^>]*>/i', $html, $matches) > 0) {
                foreach ($matches[0] as $tag) {
                    if (preg_match('/\brel\s*=\s*["\'][^"\']*\bnoopener\b/i', $tag) !== 1) {
                        $missingNoopener[] = $rel;
                        break;
                    }
                }
            }

            // Strip PHP blocks before scanning HTML attributes so PHP expressions do not trigger false positives.
            $htmlWithoutPhp = (string) preg_replace('/<\?(?:php|=).*?\?>/s', '', $html);

            if (preg_match('/<[a-z][^>]*\s+on[a-z]+\s*=\s*["\']/i', $htmlWithoutPhp) === 1) {
                $inlineEventHandlers[] = $rel;
            }

            if (preg_match('/<[a-z][^>]*\s+style\s*=\s*["\']/i', $htmlWithoutPhp) === 1) {
                $inlineStyles[] = $rel;
            }

            if (preg_match('/\$_(?:GET|POST|REQUEST|SERVER|COOKIE)\b/', $html) === 1) {
                $rawSuperglobals[] = $rel;
            }
        }

        if ($missingNoopener === []) {
            $this->pass('Template target="_blank" links', 'All external blank-target links include rel="noopener".');
        } else {
            $this->fail(
                'Template target="_blank" links',
                'target="_blank" without rel="noopener" in: ' . implode(', ', array_unique($missingNoopener))
            );
        }

        if ($inlineEventHandlers === []) {
            $this->pass('Template inline JS event handlers', 'No inline on*= event attributes found.');
        } else {
            $this->fail(
                'Template inline JS event handlers',
                'Inline JS event handlers found in: ' . implode(', ', array_unique($inlineEventHandlers))
            );
        }

        if ($rawSuperglobals === []) {
            $this->pass('Template superglobal isolation', 'No direct $_GET/$_POST/$_REQUEST/$_SERVER/$_COOKIE access in templates.');
        } else {
            $this->fail(
                'Template superglobal isolation',
                'Direct PHP superglobal access in templates: ' . implode(', ', array_unique($rawSuperglobals))
            );
        }

        if ($inlineStyles === []) {
            $this->pass('Template inline style attributes', 'Zero inline style="..." attributes (compatible with strict style-src \'self\').');
        } else {
            $this->warn(
                'Template inline style attributes',
                'Inline style="..." requires style-src \'unsafe-inline\' in: ' . implode(', ', array_unique($inlineStyles))
            );
        }

        if ($postFormsTotal === 0) {
            $this->pass('Template POST form CSRF', 'No POST forms found in templates.');
        } elseif ($postFormsMissingCsrf === []) {
            $this->pass('Template POST form CSRF', "All $postFormsTotal POST form(s) include a CSRF token field.");
        } else {
            $this->fail(
                'Template POST form CSRF',
                'POST form(s) missing a CSRF token input in: ' . implode(', ', array_unique($postFormsMissingCsrf))
            );
        }
    }

    private function checkJavaScriptSinks(string $root): void
    {
        $publicDir = $root . DIRECTORY_SEPARATOR . 'public';
        if (!is_dir($publicDir)) {
            $this->skip('Frontend JS sink scan', 'public/ directory not found.');
            return;
        }

        $jsFiles = array_values(array_filter(
            $this->collectFiles($publicDir, ['js']),
            static fn (string $path): bool => !str_contains($path, DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR)
                && !str_ends_with(strtolower($path), '.min.js')
        ));

        if ($jsFiles === []) {
            $this->pass('Frontend JS sink scan', 'No custom JS files found under public/.');
            return;
        }

        $findings = [];
        foreach ($jsFiles as $file) {
            $js = (string) file_get_contents($file);
            if (preg_match('/\.(?:innerHTML|outerHTML)\s*=|document\.write\s*\(|\beval\s*\(|new\s+Function\s*\(/', $js, $m) === 1) {
                $findings[] = $this->relativePath($root, $file) . ' (' . trim($m[0]) . ')';
            }
        }

        if ($findings === []) {
            $this->pass('Frontend JS sink scan', 'No unsafe DOM/eval sinks (innerHTML, outerHTML, document.write, eval, new Function) found.');
        } else {
            $this->fail('Frontend JS sink scan', 'Potential DOM XSS sinks found: ' . implode(', ', $findings));
        }
    }

    private function checkSvgAssets(string $root): void
    {
        $publicDir = $root . DIRECTORY_SEPARATOR . 'public';
        if (!is_dir($publicDir)) {
            return;
        }

        $svgFiles = $this->collectFiles($publicDir, ['svg']);
        if ($svgFiles === []) {
            $this->pass('Public SVG active-content scan', 'No SVG files under public/.');
            return;
        }

        $unsafeSvgs = [];
        foreach ($svgFiles as $file) {
            $svg = (string) file_get_contents($file);
            if (
                preg_match('/<\s*(?:script|foreignObject)\b/i', $svg) === 1
                || preg_match('/\bon[a-z]+\s*=\s*["\']/i', $svg) === 1
                || preg_match('/(?:href|xlink:href)\s*=\s*["\']\s*javascript:/i', $svg) === 1
            ) {
                $unsafeSvgs[] = $this->relativePath($root, $file);
            }
        }

        if ($unsafeSvgs === []) {
            $this->pass('Public SVG active-content scan', 'Scanned ' . count($svgFiles) . ' SVG files; zero embedded scripts or event handlers.');
        } else {
            $this->fail('Public SVG active-content scan', 'Active script/event content inside SVG: ' . implode(', ', $unsafeSvgs));
        }
    }

    private function evaluateCspPolicy(string $csp, string $label): void
    {
        $directives = [];
        foreach (explode(';', $csp) as $part) {
            $trimmed = trim($part);
            if ($trimmed === '') {
                continue;
            }
            $tokens = preg_split('/\s+/', $trimmed) ?: [];
            $name = strtolower((string) array_shift($tokens));
            if ($name !== '') {
                $directives[$name] = array_map('strtolower', $tokens);
            }
        }

        $scriptSrc = $directives['script-src'] ?? $directives['default-src'] ?? [];
        if (in_array("'unsafe-eval'", $scriptSrc, true) || in_array("'unsafe-inline'", $scriptSrc, true) || in_array('*', $scriptSrc, true)) {
            $this->fail("$label script policy", "script-src allows 'unsafe-inline', 'unsafe-eval', or '*'.");
        } else {
            $this->pass("$label script policy", "script-src blocks inline scripts, eval, and wildcards.");
        }

        $missingLockdowns = [];
        foreach (['object-src', 'base-uri', 'frame-ancestors'] as $requiredDirective) {
            if (!isset($directives[$requiredDirective])) {
                $missingLockdowns[] = $requiredDirective;
            }
        }
        if ($missingLockdowns !== []) {
            $this->warn("$label lockdown directives", 'Missing recommended directives: ' . implode(', ', $missingLockdowns));
        }

        $styleSrc = $directives['style-src'] ?? $directives['default-src'] ?? [];
        if (in_array("'unsafe-inline'", $styleSrc, true)) {
            $this->warn("$label style policy", "style-src contains 'unsafe-inline' (move inline styles to CSS classes to remove it).");
        } else {
            $this->pass("$label style policy", "style-src blocks 'unsafe-inline'.");
        }
    }

    private function runInProcessSlimChecks(string $root, ?string $explicitFactory): void
    {
        $autoload = $root . DIRECTORY_SEPARATOR . 'vendor' . DIRECTORY_SEPARATOR . 'autoload.php';
        if (!is_file($autoload)) {
            $this->skip('Slim PSR-7 dispatch', 'vendor/autoload.php not found (run composer install first).');
            return;
        }

        require_once $autoload;

        if (!class_exists(\Slim\Psr7\Factory\ServerRequestFactory::class)) {
            $this->skip('Slim PSR-7 dispatch', 'Slim\\Psr7\\Factory\\ServerRequestFactory is not installed.');
            return;
        }

        $callable = $this->resolveAppFactory($root, $explicitFactory);
        if ($callable === null) {
            $this->skip('Slim PSR-7 dispatch', 'Could not auto-detect AppFactory::create; pass --factory="Namespace\\AppFactory::create".');
            return;
        }

        $app = $this->invokeAppFactory($callable, $root);
        if (!$app instanceof \Slim\App) {
            $this->fail('Slim PSR-7 dispatch', 'Factory did not return an instance of Slim\\App.');
            return;
        }

        $requestFactory = new \Slim\Psr7\Factory\ServerRequestFactory();

        // 1. Check GET /
        $homeRes = $app->handle($requestFactory->createServerRequest('GET', '/'));
        if ($homeRes->getStatusCode() === 200) {
            $this->pass('PSR-7 GET / status', 'Returned HTTP 200.');
        } else {
            $this->warn('PSR-7 GET / status', 'Expected 200, got HTTP ' . $homeRes->getStatusCode() . '.');
        }
        $this->assertResponseHeaders($homeRes, 'PSR-7 GET /');
        $cspHeader = $homeRes->getHeaderLine('Content-Security-Policy');
        if ($cspHeader !== '') {
            $this->evaluateCspPolicy($cspHeader, 'PSR-7 CSP');
        }

        // 2. Host Header Injection check
        $hostSpoofReq = $requestFactory
            ->createServerRequest('GET', 'http://evil-host-probe.example/')
            ->withHeader('Host', 'evil-host-probe.example');
        $hostSpoofRes = $app->handle($hostSpoofReq);
        $hostSpoofBody = (string) $hostSpoofRes->getBody();
        if (stripos($hostSpoofBody, 'evil-host-probe.example') !== false) {
            $this->fail('PSR-7 Host-header injection', 'Untrusted Host header was reflected into rendered HTML/canonical links!');
        } else {
            $this->pass('PSR-7 Host-header injection', 'Untrusted Host header is not reflected in rendered HTML.');
        }

        // 3. Check XSS reflection & headers on 404
        $xssProbe = '<script>alert(1)</script>';
        $xssRes = $app->handle($requestFactory->createServerRequest('GET', '/' . $xssProbe));
        $xssBody = (string) $xssRes->getBody();

        if ($xssRes->getStatusCode() === 404) {
            $this->pass('PSR-7 404 handling', 'Unknown path returned HTTP 404.');
        } else {
            $this->warn('PSR-7 404 handling', 'Unknown XSS probe path returned HTTP ' . $xssRes->getStatusCode() . '.');
        }

        if (!str_contains($xssBody, $xssProbe)) {
            $this->pass('PSR-7 404 XSS escaping', 'Unescaped <script>alert(1)</script> is absent from response.');
        } else {
            $this->fail('PSR-7 404 XSS escaping', 'Reflected unescaped <script>alert(1)</script> in 404 body!');
        }
        $this->assertResponseHeaders($xssRes, 'PSR-7 404');

        // 4. Check 404 path truncation & absence of stack trace leaks
        $longSegment = str_repeat('a', 200);
        $longRes = $app->handle($requestFactory->createServerRequest('GET', '/' . $longSegment));
        $longBody = (string) $longRes->getBody();

        if (!str_contains($longBody, str_repeat('a', 150))) {
            $this->pass('PSR-7 404 path truncation', 'Overlong 404 path is truncated.');
        } else {
            $this->warn('PSR-7 404 path truncation', '404 template reflects full 200-char URL path without truncation.');
        }

        if ($this->containsStackTrace($longBody)) {
            $this->fail('PSR-7 404 error leakage', 'Stack trace or internal PHP error text appeared in 404 response.');
        } else {
            $this->pass('PSR-7 404 error leakage', 'No stack traces or internal errors leaked.');
        }

        // 5. Check 405 Method Not Allowed handling (framework fingerprinting & headers)
        $methodRes = $app->handle(
            $requestFactory->createServerRequest('DELETE', '/')->withHeader('Accept', 'text/html')
        );
        $methodBody = (string) $methodRes->getBody();
        if ($methodRes->getStatusCode() === 405) {
            $this->pass('PSR-7 405 status (DELETE /)', 'Unsupported method returned HTTP 405.');
            $this->assertResponseHeaders($methodRes, 'PSR-7 405');
            if ($methodRes->getHeaderLine('Allow') !== '') {
                $this->pass('PSR-7 405 Allow header', 'Allow header set (' . $methodRes->getHeaderLine('Allow') . ').');
            } else {
                $this->warn('PSR-7 405 Allow header', '405 response is missing the RFC 9110 Allow header.');
            }
            if (stripos($methodBody, 'Slim Application Error') !== false || $this->containsStackTrace($methodBody)) {
                $this->warn(
                    'PSR-7 405 framework fingerprinting',
                    'Default "Slim Application Error" page exposed on 405; register a custom HttpMethodNotAllowedException handler.'
                );
            } else {
                $this->pass('PSR-7 405 framework fingerprinting', 'No default Slim error banner or stack trace leaked on 405.');
            }
        }

        // 6. Check static POST routes for CSRF rejection and form Cache-Control: no-store
        $staticPostRoutes = [];
        $staticGetRoutes = [];
        foreach ($app->getRouteCollector()->getRoutes() as $route) {
            $pattern = $route->getPattern();
            if (str_contains($pattern, '{')) {
                continue;
            }
            $methods = $route->getMethods();
            if (in_array('POST', $methods, true)) {
                $staticPostRoutes[$pattern] = true;
            }
            if (in_array('GET', $methods, true)) {
                $staticGetRoutes[$pattern] = true;
            }
        }

        foreach (array_slice(array_keys($staticPostRoutes), 0, 3) as $postPattern) {
            $csrfReq = $requestFactory
                ->createServerRequest('POST', $postPattern)
                ->withParsedBody(['csrf_token' => 'invalid-probe-token']);
            $csrfRes = $app->handle($csrfReq);
            $status = $csrfRes->getStatusCode();
            if ($status === 400 || $status === 403) {
                $this->pass("PSR-7 POST $postPattern CSRF rejection", "Rejected invalid CSRF token with HTTP $status.");
            } else {
                $this->fail("PSR-7 POST $postPattern CSRF rejection", "Expected HTTP 400/403 for invalid CSRF token, got HTTP $status.");
            }
            $this->assertResponseHeaders($csrfRes, "PSR-7 POST $postPattern");

            if (isset($staticGetRoutes[$postPattern])) {
                $formRes = $app->handle($requestFactory->createServerRequest('GET', $postPattern));
                $formBody = (string) $formRes->getBody();
                if ($formRes->getStatusCode() === 200 && stripos($formBody, '<form') !== false) {
                    $cacheControl = strtolower($formRes->getHeaderLine('Cache-Control'));
                    if (str_contains($cacheControl, 'no-store')) {
                        $this->pass("PSR-7 GET $postPattern cache policy", 'Form page sends Cache-Control: no-store.');
                    } else {
                        $this->warn("PSR-7 GET $postPattern cache policy", 'Form page is missing Cache-Control: no-store.');
                    }
                }
            }
        }
    }

    private function assertResponseHeaders(ResponseInterface $response, string $label): void
    {
        $missing = [];
        foreach (self::REQUIRED_HEADERS as $header) {
            if ($response->getHeaderLine($header) === '') {
                $missing[] = $header;
            }
        }

        if ($missing === []) {
            $this->pass("$label security headers", 'All ' . count(self::REQUIRED_HEADERS) . ' security headers present.');
        } else {
            $this->fail("$label security headers", 'Missing headers: ' . implode(', ', $missing));
        }
    }

    private function auditComposerAdvisories(string $root): void
    {
        echo "\n== Live Dependency Advisory Checks (Packagist API) ==\n";

        $lockFile = $root . DIRECTORY_SEPARATOR . 'composer.lock';
        if (!is_file($lockFile)) {
            $this->skip('Live Packagist advisory audit', 'composer.lock not found.');
            return;
        }

        $decoded = json_decode((string) file_get_contents($lockFile), true);
        if (!is_array($decoded)) {
            $this->fail('Live Packagist advisory audit', 'Unable to parse composer.lock JSON.');
            return;
        }

        $packages = [];
        foreach (array_merge($decoded['packages'] ?? [], $decoded['packages-dev'] ?? []) as $pkg) {
            if (!is_array($pkg)) {
                continue;
            }
            $name = (string) ($pkg['name'] ?? '');
            $version = ltrim((string) ($pkg['version'] ?? ''), 'vV');
            if ($name === '' || $version === '' || !str_contains($name, '/')) {
                continue;
            }
            if (str_starts_with($version, 'dev-') || str_ends_with($version, '-dev')) {
                $this->warn("Advisory check ($name)", "Skipping dev version ($version); pin a tagged release.");
                continue;
            }
            $packages[$name] = $version;
        }

        if ($packages === []) {
            $this->skip('Live Packagist advisory audit', 'No locked release packages found.');
            return;
        }

        $checkedCount = 0;
        $advisoryHits = 0;
        $chunks = array_chunk(array_keys($packages), 40);

        foreach ($chunks as $chunk) {
            $query = implode('&', array_map(
                static fn (string $name): string => 'packages[]=' . rawurlencode($name),
                $chunk
            ));
            $res = $this->httpGet('https://packagist.org/api/security-advisories/?' . $query, 'GET', 'application/json');
            if ($res['error'] !== null || $res['status'] !== 200) {
                $reason = $res['error'] ?? ('HTTP ' . $res['status']);
                $this->skip('Live Packagist advisory audit', 'Packagist API unreachable (' . $reason . ').');
                return;
            }

            $payload = json_decode($res['body'], true);
            if (!is_array($payload) || !isset($payload['advisories']) || !is_array($payload['advisories'])) {
                $this->skip('Live Packagist advisory audit', 'Unexpected response format from Packagist API.');
                return;
            }

            foreach ($chunk as $pkgName) {
                $checkedCount++;
                $installed = $packages[$pkgName];
                $pkgAdvisories = $payload['advisories'][$pkgName] ?? [];
                if (!is_array($pkgAdvisories)) {
                    continue;
                }
                foreach ($pkgAdvisories as $advisory) {
                    if (!is_array($advisory)) {
                        continue;
                    }
                    $affected = (string) ($advisory['affectedVersions'] ?? '');
                    if ($affected === '' || !$this->matchesVersionConstraint($installed, $affected)) {
                        continue;
                    }
                    $advisoryHits++;
                    $id = (string) ($advisory['cve'] ?: ($advisory['advisoryId'] ?? 'unknown'));
                    $severity = strtoupper((string) ($advisory['severity'] ?? 'unknown'));
                    $title = (string) ($advisory['title'] ?? 'Security advisory');
                    $this->fail(
                        "Advisory $pkgName ($installed)",
                        "[$severity] $id: $title (affected: $affected)"
                    );
                }
            }
        }

        if ($advisoryHits === 0) {
            $this->pass(
                'Live Packagist advisory audit',
                "Checked $checkedCount locked package(s); zero known security advisories."
            );
        }
    }

    private function matchesVersionConstraint(string $version, string $constraint): bool
    {
        $orGroups = preg_split('/\s*\|\|\s*|\s*\|\s*/', trim($constraint)) ?: [];
        foreach ($orGroups as $group) {
            $group = trim($group);
            if ($group === '') {
                continue;
            }
            if ($group === '*') {
                return true;
            }
            $andParts = preg_split('/\s*,\s*/', $group) ?: [];
            $allMatch = true;
            foreach ($andParts as $part) {
                $part = trim($part);
                if ($part === '' || $part === '*') {
                    continue;
                }
                if (preg_match('/^(>=|<=|!=|==|>|<|=)?\s*v?([0-9][0-9A-Za-z.\-]*)$/', $part, $m) !== 1) {
                    $allMatch = false;
                    break;
                }
                $op = $m[1] !== '' ? $m[1] : '==';
                if ($op === '=') {
                    $op = '==';
                }
                if (!version_compare($version, $m[2], $op)) {
                    $allMatch = false;
                    break;
                }
            }
            if ($allMatch && $andParts !== []) {
                return true;
            }
        }

        return false;
    }

    private function auditLiveUrl(string $rawUrl): void
    {
        $parts = parse_url($rawUrl);
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host']) || !in_array(strtolower($parts['scheme']), ['http', 'https'], true)) {
            $this->fail('Live URL audit', 'Invalid URL (expected http:// or https://): ' . $rawUrl);
            return;
        }

        $baseUrl = rtrim($rawUrl, '/');
        echo "\n== Live HTTP/HTTPS Checks ($baseUrl) ==\n";

        $home = $this->httpGet($baseUrl . '/');
        if ($home['error'] !== null) {
            $this->fail('Live GET /', $home['error']);
            return;
        }

        if ($home['status'] === 200) {
            $this->pass('Live GET / status', 'Returned HTTP 200.');
        } else {
            $this->warn('Live GET / status', 'Returned HTTP ' . $home['status'] . '.');
        }

        $expected = self::REQUIRED_HEADERS;
        if (strtolower($parts['scheme']) === 'https') {
            $expected[] = 'Strict-Transport-Security';
        }
        $this->assertHeaderMap($home['headers'], $expected, 'Live GET /');

        if (($home['headers']['content-security-policy'] ?? '') !== '') {
            $this->evaluateCspPolicy($home['headers']['content-security-policy'], 'Live CSP');
        }

        // Check X-Powered-By / Server version disclosure
        if (($home['headers']['x-powered-by'] ?? '') !== '') {
            $this->warn('Live X-Powered-By disclosure', 'Server exposes X-Powered-By: ' . $home['headers']['x-powered-by']);
        } else {
            $this->pass('Live X-Powered-By disclosure', 'X-Powered-By header is hidden.');
        }

        // Open redirect probe (Apache trailing-slash bug)
        $openRedirect = $this->httpGet($baseUrl . '//evil.example/');
        if ($openRedirect['error'] === null) {
            $location = $openRedirect['headers']['location'] ?? '';
            $locHost = strtolower((string) (parse_url($location, PHP_URL_HOST) ?? ''));
            $isOpenRedirect = $openRedirect['status'] >= 300
                && $openRedirect['status'] < 400
                && (str_starts_with($location, '//') || $locHost === 'evil.example');
            if ($isOpenRedirect) {
                $this->fail('Live open-redirect probe (//evil.example/)', "Returned {$openRedirect['status']} redirecting to Location: $location");
            } else {
                $this->pass('Live open-redirect probe (//evil.example/)', "Returned {$openRedirect['status']} without redirecting offsite.");
            }
        }

        // Exposed sensitive files probe
        foreach (['/.env', '/.git/HEAD', '/composer.json', '/composer.lock'] as $sensitivePath) {
            $probe = $this->httpGet($baseUrl . $sensitivePath);
            if ($probe['error'] !== null) {
                continue;
            }
            if ($probe['status'] === 200) {
                $this->fail("Live sensitive file ($sensitivePath)", 'Publicly accessible with HTTP 200!');
            } else {
                $this->pass("Live sensitive file ($sensitivePath)", 'Blocked/unavailable (HTTP ' . $probe['status'] . ').');
            }
        }

        // Live 404 XSS + truncation probe
        $xssProbe = '<script>alert(1)</script>';
        $notFound = $this->httpGet($baseUrl . '/' . $xssProbe);
        if ($notFound['error'] === null) {
            $this->assertHeaderMap($notFound['headers'], self::REQUIRED_HEADERS, 'Live 404');
            if (!str_contains($notFound['body'], $xssProbe)) {
                $this->pass('Live 404 XSS escaping', 'Unescaped <script>alert(1)</script> absent.');
            } else {
                $this->fail('Live 404 XSS escaping', 'Unescaped <script>alert(1)</script> reflected in live 404!');
            }
        }

        $longProbe = $this->httpGet($baseUrl . '/' . str_repeat('a', 200));
        if ($longProbe['error'] === null) {
            if (!str_contains($longProbe['body'], str_repeat('a', 150))) {
                $this->pass('Live 404 path truncation', 'Overlong path is truncated.');
            } else {
                $this->warn('Live 404 path truncation', 'Full 200-char path reflected on live 404.');
            }
            if ($this->containsStackTrace($longProbe['body'])) {
                $this->fail('Live 404 error leakage', 'Stack trace or internal PHP error leaked!');
            } else {
                $this->pass('Live 404 error leakage', 'No stack traces leaked.');
            }
        }

        // Live 405 Method Not Allowed fingerprinting check
        $methodProbe = $this->httpGet($baseUrl . '/', 'DELETE');
        if ($methodProbe['error'] === null && $methodProbe['status'] === 405) {
            if (stripos($methodProbe['body'], 'Slim Application Error') !== false || $this->containsStackTrace($methodProbe['body'])) {
                $this->warn('Live 405 framework fingerprinting', 'Default "Slim Application Error" banner exposed on DELETE /.');
            } else {
                $this->pass('Live 405 framework fingerprinting', 'No default Slim error banner leaked on 405.');
            }
        }
    }

    /**
     * @param array<string, string> $headers
     * @param list<string> $expected
     */
    private function assertHeaderMap(array $headers, array $expected, string $label): void
    {
        $missing = [];
        foreach ($expected as $header) {
            if (($headers[strtolower($header)] ?? '') === '') {
                $missing[] = $header;
            }
        }

        if ($missing === []) {
            $this->pass("$label security headers", 'All checked headers present (' . count($expected) . ').');
        } else {
            $this->fail("$label security headers", 'Missing headers: ' . implode(', ', $missing));
        }
    }

    /**
     * @return array{status: int, headers: array<string, string>, body: string, error: ?string}
     */
    private function httpGet(string $url, string $method = 'GET', string $accept = 'text/html,*/*'): array
    {
        $ctx = stream_context_create([
            'http' => [
                'method' => $method,
                'ignore_errors' => true,
                'follow_location' => 0,
                'timeout' => 10,
                'header' => 'User-Agent: ' . self::USER_AGENT . "\r\nAccept: " . $accept . "\r\n",
            ],
        ]);

        $errorMessage = null;
        set_error_handler(static function (int $severity, string $message) use (&$errorMessage): bool {
            $errorMessage = $message;
            return true;
        });

        try {
            $body = file_get_contents($url, false, $ctx);
            $rawHeaders = $http_response_header ?? [];
        } finally {
            restore_error_handler();
        }

        if ($body === false && $rawHeaders === []) {
            return [
                'status' => 0,
                'headers' => [],
                'body' => '',
                'error' => $errorMessage ?? 'Connection failed',
            ];
        }

        $status = 0;
        $headers = [];
        foreach ($rawHeaders as $line) {
            if (preg_match('#^HTTP/\S+\s+(\d{3})#i', $line, $m) === 1) {
                $status = (int) $m[1];
                $headers = [];
                continue;
            }
            $colonPos = strpos($line, ':');
            if ($colonPos !== false) {
                $name = strtolower(trim(substr($line, 0, $colonPos)));
                $value = trim(substr($line, $colonPos + 1));
                $headers[$name] = $value;
            }
        }

        return [
            'status' => $status,
            'headers' => $headers,
            'body' => is_string($body) ? $body : '',
            'error' => null,
        ];
    }

    /**
     * @return array{0: class-string, 1: string}|null
     */
    private function resolveAppFactory(string $root, ?string $explicitFactory): ?array
    {
        if ($explicitFactory !== null && str_contains($explicitFactory, '::')) {
            [$class, $method] = explode('::', $explicitFactory, 2);
            if (class_exists($class) && method_exists($class, $method)) {
                return [$class, $method];
            }
            return null;
        }

        $composerJson = $root . DIRECTORY_SEPARATOR . 'composer.json';
        if (is_file($composerJson)) {
            $decoded = json_decode((string) file_get_contents($composerJson), true);
            $psr4 = $decoded['autoload']['psr-4'] ?? [];
            if (is_array($psr4)) {
                foreach (array_keys($psr4) as $namespace) {
                    $candidate = rtrim((string) $namespace, '\\') . '\\AppFactory';
                    if (class_exists($candidate) && method_exists($candidate, 'create')) {
                        return [$candidate, 'create'];
                    }
                }
            }
        }

        foreach (['App\\AppFactory', 'AppFactory'] as $fallbackClass) {
            if (class_exists($fallbackClass) && method_exists($fallbackClass, 'create')) {
                return [$fallbackClass, 'create'];
            }
        }

        return null;
    }

    /**
     * @param array{0: class-string, 1: string} $callable
     */
    private function invokeAppFactory(array $callable, string $root): mixed
    {
        $ref = new ReflectionMethod($callable[0], $callable[1]);
        return $ref->getNumberOfParameters() > 0
            ? $ref->invoke(null, $root)
            : $ref->invoke(null);
    }

    private function containsStackTrace(string $body): bool
    {
        return str_contains($body, 'Stack trace:')
            || str_contains($body, 'Fatal error:')
            || str_contains($body, 'Slim\\Exception\\');
    }

    /**
     * @param list<string> $extensions
     * @return list<string>
     */
    private function collectFiles(string $dir, array $extensions): array
    {
        $files = [];
        $iterator = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS)
        );

        foreach ($iterator as $fileInfo) {
            if (!$fileInfo instanceof SplFileInfo || !$fileInfo->isFile()) {
                continue;
            }
            $ext = strtolower($fileInfo->getExtension());
            if (in_array($ext, $extensions, true)) {
                $files[] = $fileInfo->getPathname();
            }
        }

        sort($files);
        return $files;
    }

    private function relativePath(string $root, string $path): string
    {
        $prefix = rtrim($root, DIRECTORY_SEPARATOR . '/') . DIRECTORY_SEPARATOR;
        if (str_starts_with($path, $prefix)) {
            return str_replace('\\', '/', substr($path, strlen($prefix)));
        }
        return str_replace('\\', '/', $path);
    }

    private function pass(string $check, string $detail): void
    {
        $this->passed++;
        echo "[PASS] $check: $detail\n";
    }

    private function warn(string $check, string $detail): void
    {
        $this->warned++;
        echo "[WARN] $check: $detail\n";
    }

    private function fail(string $check, string $detail): void
    {
        $this->failed++;
        echo "[FAIL] $check: $detail\n";
    }

    private function skip(string $check, string $detail): void
    {
        $this->skipped++;
        echo "[SKIP] $check: $detail\n";
    }

    private function printSummary(): void
    {
        echo "\nSummary: {$this->passed} passed, {$this->warned} warnings, {$this->failed} failed, {$this->skipped} skipped.\n";
    }
}
