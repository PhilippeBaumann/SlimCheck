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
  - Verifies Apache response headers: `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Content-Security-Policy`, and `Strict-Transport-Security`.
- **Error Leakage (`src/`, `app/`, `public/index.php`):** Flags hardcoded `->addErrorMiddleware(true, ...)` calls that expose stack traces.
- **Dependencies (`composer.lock`):** Ensures `composer.lock` exists and verifies `slim/slim >= 4.16.1` (patched for `GHSA-w62v-rcw8-mxvw`).
- **Templates (`templates/`, `views/`):** Flags `target="_blank"` anchors missing `rel="noopener"`.
- **Frontend JavaScript (`public/**/*.js`):** Scans custom scripts for DOM/code sinks (`innerHTML`, `outerHTML`, `document.write`, `eval(`, `new Function(`).

### 2. In-Process Slim 4 PSR-7 Checks
Auto-detects `<Psr4Namespace>\AppFactory::create` from `composer.json` (or accepts `--factory="Namespace\\AppFactory::create"`):
- Dispatches `GET /` and asserts all 5 core security headers are returned by Slim middleware.
- Dispatches `GET /<script>alert(1)</script>` and verifies 404 status, HTML escaping, and security headers on error responses.
- Dispatches a 200-character 404 path and checks path truncation plus zero PHP stack-trace leakage.

### 3. Live HTTP/HTTPS Probes (`--url`)
- Verifies security headers on `/` and 404 responses (including `Strict-Transport-Security` over `https://`).
- Tests `//evil.example/` with redirects disabled to catch protocol-relative open redirects.
- Probes `/.env`, `/.git/HEAD`, `/composer.json`, and `/composer.lock` to ensure none return HTTP 200.
- Verifies live 404 XSS escaping, path truncation, and no error leakage.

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

Run both together with a custom `AppFactory`:

```bash
php /path/to/SlimCheck/bin/slimcheck \
  --path=/path/to/your-slim-site \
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
