# Security Hardening (Task 16)

Hardens the platform to OWASP Top 10 with new SSRF protection, secret
detection, and a dependency/supply-chain audit, on top of the existing
CSP/HSTS/CSRF/secure-cookie/prepared-statement baseline. Additive — no existing
control removed.

## New controls

| Control | Implementation |
|--------|----------------|
| SSRF protection | `core/Ssrf.php` — blocks non-HTTP(S) schemes and hosts resolving to private/loopback/link-local/cloud-metadata IPs; redirects disabled. Applied to intel feed fetch + webhook sender. |
| Secret detection | `core/SecretScanner.php` + `cli/security_scan.php` — scans source for API keys, private keys, tokens, password literals (placeholder-aware). |
| Dependency audit | `cli/security_scan.php` — verifies PHP version + required extensions from `composer.json`. |
| Supply chain | `cli/security_scan.php` — reports `composer.lock` presence/hash (the platform ships with **zero** third-party Composer packages, minimizing supply-chain surface). |

Run: `php cli/security_scan.php` (exit non-zero on secrets / missing deps —
suitable for CI / pre-commit).

## OWASP Top 10 (2021) mapping

| # | Risk | How Spectranox addresses it |
|---|------|------------------------------|
| A01 | Broken Access Control | server-side tenant scope (`core/Tenant.php`), RBAC capabilities (`core/Auth.php`), per-route capability checks |
| A02 | Cryptographic Failures | Argon2id passwords, AES-256-GCM at rest (`core/Crypto.php`), HMAC-chained audit log, TLS enforced (HSTS) |
| A03 | Injection | prepared-statements-only DB layer (`core/DB.php`), output escaping in views, CSP |
| A04 | Insecure Design | risk-based auth, simulation/shadow detection, least-privilege RBAC, quotas |
| A05 | Security Misconfiguration | hardened headers (CSP/HSTS/XFO/Referrer-Policy), secure cookie flags, `header_remove('X-Powered-By')` |
| A06 | Vulnerable & Outdated Components | dependency audit in `security_scan`; zero third-party Composer deps |
| A07 | Identification & Auth Failures | MFA/TOTP, WebAuthn/passkeys, session registry + hijack detection, refresh-token rotation, lockout, rate limiting |
| A08 | Software & Data Integrity Failures | signed audit chain, supply-chain audit, no remote code eval (Sigma uses a parser, not `eval`) |
| A09 | Logging & Monitoring Failures | append-only signed audit log, login history, security-events UI |
| A10 | SSRF | `core/Ssrf.php` on all user-controllable outbound URLs |

## SSRF details
`Ssrf::validate(url)` rejects: non-http(s) schemes, literal private IPs, and
hostnames that resolve to any private/reserved address (incl.
`169.254.169.254`). `guardedCurl` additionally disables redirects and pins the
protocol to HTTP/HTTPS so a 30x cannot pivot to an internal target.

## Tests
`php tests/run.php Task16Hardening` — SSRF private/metadata blocking + scheme
allow-list, and secret detection with placeholder suppression.
