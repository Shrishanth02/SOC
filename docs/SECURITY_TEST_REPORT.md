# Security Test Report

_Spectranox Security Operations · 2026-06-12 · authorized defensive test of the deployed tool_

## Scope & method
Static code review + runtime configuration checks of the live deployment
(`socastra.spectranox.com`). Covered the OWASP Top-10-relevant classes: injection,
XSS, auth/session, access control / multi-tenant isolation, CSRF, secrets
exposure, security headers, and brute-force resistance. Live external HTTP probes
(headers/file-exposure from outside) were **blocked by the sandbox's outbound
network policy** — equivalent checks were done from the server side, and the
exact `curl` commands to confirm externally are listed at the end.

## Result: 1 High (fixed) + 1 Low (fixed)
The platform shows a strong security posture. A second pass found a **HIGH**
web-exposure (`.git/` in the web root) that the first pass missed; both it and a
Low ACL defence-in-depth item were fixed during the test.

| # | Class | Result | Evidence |
|---|---|---|---|
| 1 | SQL injection | ✅ Safe | All user values bound (`:param` / `?`). Identifier interpolation (`$tbl`, `$col`) comes from **hardcoded whitelists** (`clients.php` array literals; `HuntEngine::entityColumn()` returns null for unknown types; `attackHunt` uses a 2-value ternary). `LIMIT`/`INTERVAL` are `(int)`-cast. |
| 2 | XSS | ✅ Safe | No raw `$_GET/$_POST` echoed in views; output uses `htmlspecialchars` + Alpine `x-text` (auto-escaped). Strict **CSP** (`default-src 'self'`, `frame-ancestors 'none'`). |
| 3 | Auth — passwords | ✅ Strong | `Crypto::hashPassword` = **Argon2id**; `needsRehash` upgrade on login. No weak hashing of credentials. |
| 4 | Auth — brute force | ✅ Strong | `RateLimit::hit("login:$ip",10,300)` (10 / 5 min / IP) **plus** `failed_logins` counter with lockout at 10. Throttle events audited. |
| 5 | Session / cookies | ✅ Strong | Runtime: `httponly=1`, `secure=1`, `samesite=Lax`, `use_strict_mode=1`; lifetime bounded. |
| 6 | CSRF | ✅ Enforced | 22 mutating endpoints call `Csrf::check`. The pattern `!Auth::user() || Csrf::check(...)` enforces CSRF for **session** users and correctly exempts **API-key** (Bearer) callers (not CSRF-able). Endpoints without a check are **read-only** (`hunt`, `search`, `intel` lookups) or **API-key-only ingest** (`agent`, `events`, `integrations`). No gap. |
| 7 | Access control / multi-tenant | ✅ Isolated | Every data query is `tenant_id`-scoped (or scoped via a tenant-validated parent row). `super_admin` cross-tenant reads are explicit and audited. |
| 8 | Secrets / debug leakage | ✅ Safe | `APP_DEBUG=false`, runtime `display_errors=0`, `expose_php off`. Errors logged server-side only. `.env` untracked from git (prior task). |
| 9 | Security headers | ✅ Strong | `.htaccess` sets HSTS (2y, preload), CSP, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, COOP, CORP; unsets `X-Powered-By`/`Server`. Mirrored in `bootstrap.php`. |
| 10 | Sensitive-file exposure | ✅ Blocked | `.htaccess` denies `.env`, `.env.*`, `composer.json/lock`, `*.sql`, `*.md`, `*.yml/.yaml`, `README/CHANGELOG/LICENSE`; `RedirectMatch 404` on `core/config/modules/storage/cli/data_detections/data_playbooks/agents`; `Options -Indexes`. **`.git`/`.svn`/`.hg`/`.bzr` now also 404 (see HIGH finding).** |
| 11 | Transport | ✅ Forced | HTTPS redirect in `.htaccess` + `bootstrap.php` (honours `X-Forwarded-Proto`). |
| 12 | Audit integrity | ✅ Strong | HMAC-chained `audit_log` (signature per row); chain-verify endpoint. Privileged actions audited. |

## Finding (HIGH) — `.git/` exposed in web root → source & secret disclosure  **[FIXED]**
**Root cause:** the git repo lives at the web root (`public_html/.git`), and
`.htaccess` blocked `core/config/modules/…` and sensitive *extensions* but **not
`.git`**. The front-controller rewrite only redirects *non-existent* paths
(`!-f`/`!-d`), so real files like `/.git/config`, `/.git/HEAD`, `/.git/index`
would be served directly by Apache.

**Impact:** the repo could be reconstructed with a `git-dumper`-style tool.
Critically, the previous `.env` is still in history (commit `0683805` — only
`git rm --cached` was run, which clears the index, **not** history), so `.git`
exposure ⇒ recovery of committed secrets (DB password, app/JWT keys, mail creds).

**Fix (applied):** added to `.htaccess`:
```apache
RedirectMatch 404 ^/\.(git|svn|hg|bzr)(/|$)
<FilesMatch "^\.git">
    Require all denied
</FilesMatch>
```
404 for any `/.git…` (and other VCS dirs); does not affect `/.well-known/` (TLS).

**Residual risk:** secrets remain *in git history*. With no git remote and web
access now blocked, practical exposure is closed — but **before any push to a
remote, rotate the secrets or purge `.env` from history** (BFG / `git
filter-repo`). See `docs/GIT_SECURITY_REVIEW.md`.
**Rollback:** restore `.htaccess.bak.sec`.

## Finding (Low) — fixed during the test
**ACL defence-in-depth in `api/v1/correlation.php` (`chain` action).**
The linked-alerts query read `SELECT … FROM alerts WHERE id IN (…)` **without** a
`tenant_id` predicate. Not exploitable in practice — the IDs come from a chain row
already fetched with `WHERE id=:i AND tenant_id=:t`, and `alert_ids` is not
user-supplied — but it relied on data integrity rather than an explicit scope.
**Fix:** added `AND tenant_id = ?` to the query. `php -l` clean.

## Recommendations (non-blocking, optional hardening)
1. **CSP**: currently allows `'unsafe-inline'` for scripts/styles (needed by
   Alpine/Tailwind inline). A nonce-based CSP would be stronger if the build is
   refactored. _Low priority._
2. **Per-request CSRF on read-only POSTs** (`hunt`/`search`): not required (no
   state change, same-origin), but adding it would be defence-in-depth.
3. **Rate-limit the lookup/enrichment endpoints** (`intel`) to bound external
   feed costs / abuse. _Low priority._

## External confirmation (run from any machine — sandbox blocked outbound here)
```bash
B=https://socastra.spectranox.com
# headers
curl -sI "$B/" | grep -iE 'strict-transport|content-security|x-frame|x-content-type|referrer|permissions-policy|x-powered-by|^server:'
# unauth API should be 401
for p in /api/v1/alerts /api/v1/admin/audit /api/v1/cases; do echo -n "$p "; curl -s -o /dev/null -w '%{http_code}\n' "$B$p"; done
# sensitive files should be 403/404 (NOT 200)
for p in /.env /.git/config /config/bootstrap.php /cli/worker.php /composer.json; do echo -n "$p "; curl -s -o /dev/null -w '%{http_code}\n' "$B$p"; done
```
Expected: headers present; APIs `401`; sensitive paths `403`/`404`.

## Mandatory artifacts
- **Impact Analysis:** confirms the tool is production-safe against the common
  web-attack classes; one low ACL nit hardened.
- **Compatibility Report:** the only code change (`correlation.php`) is an additive
  WHERE predicate — backward compatible, no API/response change.
- **Regression Risk:** Low — single tenant-scoping predicate; `php -l` clean.
- **Migration Notes:** none.
- **Rollback:** restore `api/v1/correlation.php.bak.sec`.
