# Final Production Security Audit

_Spectranox SOC · 2026-06-11 · OWASP ASVS L2 lens · code review of `core/`, `modules/`, `api/`, `views/`, `config/`, `agents/`_

**Overall posture: STRONG.** No Critical findings. One High (fixed). The
codebase uses parameterized queries throughout, has no shell-exec/eval sinks,
enforces strong security headers + session hardening, guards SSRF on all
user-supplied-URL fetches, encrypts secrets at rest, and hashes passwords/API
keys.

---

## Findings summary

| Severity | Count | Status |
|---|---|---|
| 🔴 Critical | 0 | — |
| 🟠 High | 1 | **Fixed** |
| 🟡 Medium | 2 | 1 doc, 1 recommend |
| 🔵 Low | 3 | documented |

---

## 🔴 Critical
**None.**

## 🟠 High

### H-1 — Debug mode enabled in production _(FIXED)_
`config/.env` had `APP_DEBUG=true` with `APP_ENV=production`. `bootstrap.php`
ties `display_errors` to `APP_DEBUG`, so PHP errors/warnings/stack traces (file
paths, query fragments) would be rendered to end users → **information
disclosure** (OWASP A05/A09).
**Fix applied (safe, non-architectural):** set `APP_DEBUG=false` in `.env`
(backup `.env.bak.sec`). Errors still logged to `storage/logs/`. App verified
serving (`/login` 200, `/healthz` 200). **Rollback:** restore `.env.bak.sec`.

## 🟡 Medium

### M-1 — CSP allows `'unsafe-inline'` for scripts _(documented — architectural)_
`Content-Security-Policy` includes `script-src 'self' 'unsafe-inline'`. This
weakens XSS defense-in-depth (an injected inline `<script>` would execute).
**Why not auto-fixed:** the UI is Alpine.js with inline `x-`/`@` directives;
removing `'unsafe-inline'` requires a nonce/hash rollout across every view —
an architectural change. **Recommendation:** migrate to per-request CSP nonces
(`script-src 'self' 'nonce-…'`) in a dedicated change. Mitigations already in
place: output is escaped (`x-text`, `htmlspecialchars`), no reflected sinks.

### M-2 — Case-evidence upload has no explicit size cap _(recommend)_
`Cases\Manager::addEvidence` sanitizes the filename, content-hashes (SHA-256),
and stores under non-web-accessible `storage/` (so an uploaded `.php` is never
executed) — good. But there is **no explicit max-size check**; it relies on PHP
`upload_max_filesize`. A type allowlist is intentionally **not** present (SOC
evidence is legitimately any file type), so that is acceptable.
**Recommendation:** add an explicit per-file size cap (e.g. 100 MB) +
per-tenant quota. _Not auto-applied: it changes accept/reject behavior._

## 🔵 Low

- **L-1 — `x-html` sinks (reports.php, admin/settings.php).** Both render
  **static, developer-defined SVG icon strings** (not user/server data) → no
  XSS today. Keep them off any data path. _Documented._
- **L-2 — 4 of 28 `api/v1` endpoints don't call `Tenant::require`.** Expected
  for non-tenant/pre-auth endpoints (`health`, WebAuthn pre-auth ceremony,
  `geo`). Recommend a one-line comment on each marking it deliberately
  tenant-agnostic. _Documented._
- **L-3 — GeoIP fallback uses HTTP (`ip-api.com`).** Enrichment-only data over
  cleartext (primary `ipwho.is` is HTTPS). Low impact (no secrets, display
  only). Recommend HTTPS-only providers when budget allows. _Documented._

---

## Control-by-control verification (✅ = verified strong)

| Control | Result |
|---|---|
| **Authentication** | ✅ Argon/bcrypt password hashing (`Crypto`), rehash-on-login, failed-login lockout (10), login throttling, MFA/TOTP + backup codes |
| **Session management** | ✅ `session.use_strict_mode`, `cookie_httponly`, `cookie_secure`, `samesite=Lax`, custom save_path, `session_regenerate_id(true)` on login, server-side registry + revocation |
| **JWT handling** | ✅ HS256, **kid-based rotation** (`jwt_keys`, encrypted) + env fallback; `verifyJwt` always HMAC-verifies (does **not** trust header `alg`) → **no alg-confusion/`none` bypass**; signature checked with `hash_equals` |
| **WebAuthn / passkeys** | ✅ Implemented (COSE ES256 → PEM verify, base64url, CBOR); challenge ceremonies; tested in suite |
| **RBAC** | ✅ 9-role capability map; `Auth::require('cap')` on privileged endpoints (13 api/v1 files) |
| **API authorization** | ✅ `Auth::check()`/`tryApiAuth()` gate; API-key + JWT; per-key rate limiting |
| **Multi-tenant isolation** | ✅ `Tenant::require()` on 24/28 endpoints; queries scoped by `tenant_id`; 0 NULL-tenant events/alerts |
| **SSRF protections** | ✅ `core/Ssrf.php` (`validate`/`guardedCurl`) invoked on **all** user-URL fetches — `Webhook.php`, `Intel/FeedRunner.php` |
| **File uploads** | ✅ Filename sanitized (no traversal), SHA-256, MIME-detected, stored in non-web-served `storage/` (⚠️ add size cap — M-2) |
| **Command execution** | ✅ **No** `shell_exec/system/exec/passthru/proc_open/popen/eval/create_function` anywhere in `core/modules/api/cli` |
| **SQL injection** | ✅ Parameterized PDO (`:named` binds) throughout; dynamic `LIMIT/INTERVAL` int-cast; identifiers (`group_by`) whitelisted |
| **XSS** | ✅ Alpine `x-text` + `htmlspecialchars` in PHP views; no reflected echo of request vars; `x-html` only on static icons (L-1) |
| **CSRF** | ✅ `Csrf::check(x-csrf-token)` on state-changing endpoints (16 api/v1 files); session cookie `SameSite=Lax` |
| **Secret storage** | ✅ `.env` perms `600` + denied by `.htaccess`; JWT keys AES-256-GCM (`Crypto`); passwords hashed; API keys stored as `key_hash` |
| **Threat-Intel integrations** | ✅ VirusTotal/OTX/AbuseIPDB over hardcoded HTTPS API URLs; feed fetch SSRF-guarded; keys from env/settings |
| **Transport / headers** | ✅ HSTS (2y, preload), `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`, `Permissions-Policy`, CSP (⚠️ M-1), `X-Powered-By` removed, HTTPS enforced in prod |

---

## Remediation status
| ID | Severity | Action |
|---|---|---|
| H-1 | High | ✅ **Fixed** (`APP_DEBUG=false`) |
| M-1 | Medium | Documented — schedule CSP nonce migration |
| M-2 | Medium | Recommended — add upload size cap + tenant quota |
| L-1/L-2/L-3 | Low | Documented — no action required |

**Only safe, non-architectural fixes were applied** (H-1). No business logic,
APIs, schemas, or workflows were changed.
