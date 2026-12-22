# SlimCheck

**SlimCheck** is a portable, zero-dependency PHP CLI security audit suite for **Slim Framework 4** websites.

It combines static repository checks, in-process Slim 4 PSR-7 dispatch tests, and optional live HTTP/HTTPS probes in a single lightweight tool requiring only **PHP 8.1+**.

---

## What It Checks

### 1. Static & Repository Checks (`--path`)
- **Apache `.htaccess` (`public/.htaccess` & root `.htaccess`):**
  - Enforces `Options -Indexes` (prevents directory listings).
  - Detects the trailing-slash open-redirect bug (`RewriteCond %{REQUEST_URI} (.+)/$` paired with `RewriteRule ^ %1`).
  - Checks for hidden dotfile blocking (`.env`, `.git`) and root `composer.(json|lock)` blocking.
  - Verifies `Header always unset X-Powered-By` and Apache response headers: `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Content-Security-Policy`, `Cross-Origin-Opener-Policy`, `X-Permitted-Cross-Domain-Policies`, and `Strict-Transport-Security`.
  - Evaluates `Content-Security-Policy` directive strength (flags `'unsafe-eval'`, `'unsafe-inline'` in `script-src`/`style-src`, wildcards, and missing `object-src` / `base-uri` / `frame-ancestors`).
- **Front Controller (`public/index.php`):** Checks `realpath()` directory containment when `cli-server` static pass-through is used.
- **Error Leakage (`src/`, `app/`, `public/index.php`):** Flags hardcoded `->addErrorMiddleware(true, ...)` calls that expose stack traces.
- **PHP Security Patterns (`src/`, `app/`, `public/index.php`):** Strips comments via `token_get_all()` and scans for unsafe execution/deserialization sinks (`eval`, `unserialize`, `shell_exec`, `exec`, `system`, `passthru`, `proc_open`, `popen`), checks `session_start()` hardening (`httponly`, `samesite`, `use_strict_mode`), and verifies `mail()` calls do not pass raw superglobals and pair control-character stripping with `FILTER_VALIDATE_EMAIL`.
- **Dependencies (`composer.lock`):** Ensures `composer.lock` exists and verifies `slim/slim >= 4.16.3` (patched for `GHSA-w62v-rcw8-mxvw`, `GHSA-jjw6-p6v3-7mc7`, and `GHSA-h797-3cr3-pc3x`).
- **Templates (`templates/`, `views/`):** Flags `target="_blank"` anchors missing `rel="noopener"`, inline `on*=` event handlers, direct PHP superglobal access (`$_GET`, `$_POST`, etc.), inline `style="..."` attributes that prevent removing `'unsafe-inline'` from `style-src`, and `<form method="post">` blocks missing a CSRF token input.
- **Frontend JavaScript & SVGs (`public/`):** Scans custom JS for DOM/code sinks (`innerHTML`, `outerHTML`, `document.write`, `eval(`, `new Function(`) and public `.svg` assets for `<script>`, `<foreignObject>`, `on*=`, or `javascript:` URIs.

### 2. In-Process Slim 4 PSR-7 Checks
Auto-detects `<Psr4Namespace>\AppFactory::create` from `composer.json` (or accepts `--factory="Namespace\\AppFactory::create"`):
- Dispatches `GET /`, asserts all 7 core security headers, and evaluates CSP directive strength.
- Dispatches a spoofed `Host: evil-host-probe.example` request to detect Host-header injection in canonical/OG URLs.
- Dispatches `GET /<script>alert(1)</script>` and verifies 404 status, HTML escaping, and security headers on error responses.
- Dispatches a 200-character 404 path and checks path truncation plus zero PHP stack-trace leakage.
- Dispatches `DELETE /` (405) to check security headers and ensure Slim's default `"Slim Application Error"` banner is not exposed.
- Discovers static `POST` routes (up to 3), submits an invalid `csrf_token` probe to confirm HTTP `400`/`403` rejection with all 7 security headers, and checks matching `GET` form pages for `Cache-Control: no-store`.

### 3. Live HTTP/HTTPS Probes (`--url`)
- Verifies all 7 security headers on `/` and 404 responses (plus `Strict-Transport-Security` over `https://`), evaluates live CSP quality, and flags `X-Powered-By` disclosure.
- Tests `//evil.example/` with redirects disabled to catch protocol-relative open redirects.
- Probes `/.env`, `/.git/HEAD`, `/composer.json`, and `/composer.lock` to ensure none return HTTP 200.
- Verifies live 404 XSS escaping, path truncation, no error leakage, and 405 framework-fingerprinting suppression.

### 4. Live Dependency Advisory Check (`--audit`)
- Reads every package and locked version in `composer.lock` and queries Packagist's public Security Advisories API (`https://packagist.org/api/security-advisories/`).
- Flags any package matching an advisory's `affectedVersions` range with severity, CVE/advisory ID, title, and affected constraint (fails with exit code `1`).
- Keeps default `--path` mode 100% offline; gracefully emits `[SKIP]` if Packagist is unreachable.

> **Authorized Testing Only:** Only run `--url` probes against websites and servers you own or have explicit permission to test.

---

## Usage

### Standalone (Zero Install)
Clone or download SlimCheck and run it directly against any local Slim 4 project:

```bash
php /path/to/SlimCheck/bin/slimcheck --path=/path/to/your-slim-site
```

Run live probes against a staging or production URL:

```bash
php /path/to/SlimCheck/bin/slimcheck --url=https://example.com
```

Run live dependency advisories + site probes together:

```bash
php /path/to/SlimCheck/bin/slimcheck \
  --path=/path/to/your-slim-site \
  --audit \
  --url=https://example.com \
  --factory="MyApp\\AppFactory::create"
```

### Via Composer (Dev Dependency)
Once published to Packagist (or added as a VCS repository in `composer.json`):

```bash
composer require --dev philippebaumann/slimcheck
vendor/bin/slimcheck
```

When run inside your project root with no arguments, `vendor/bin/slimcheck` automatically audits the current working directory.

---

## Exit Codes

- `0`: Zero `[FAIL]` checks (`[PASS]`, `[WARN]`, and `[SKIP]` are allowed).
- `1`: One or more `[FAIL]` checks were detected.

---

## GitHub Actions Example

```yaml
name: Security Audit

on: [push, pull_request]

jobs:
  slimcheck:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: shivammathur/setup-php@v2
        with:
          php-version: '8.2'
      - run: composer install --no-interaction --no-progress
      - run: vendor/bin/slimcheck
```

---

## License

MIT — see [LICENSE](LICENSE).
