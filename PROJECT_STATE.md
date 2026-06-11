# Spectranox — Project State

Living execution state for the roadmap in `tasks.txt`. Updated after every
implementation phase. See `ROADMAP_STATUS.md` for per-task completion % and
`CHANGELOG.md` for the chronological record.

Last updated: 2026-06-11

---

## Current task
**Task 2 — Detection Engine 2.0** (starting). Task 1 is 100% complete.

## Completed tasks
- **Task 1 — Enterprise Authentication & Session Security (100%).** Backend:
  device fingerprinting, server-side session registry + concurrent-session
  control + revocation, hijack detection, refresh-token rotation with reuse
  detection, JWT key rotation, GeoIP + impossible-travel risk-based auth,
  WebAuthn/passkeys (ES256/RS256). UI: `/security` self-service page (passkeys,
  sessions, sign-in activity), passkey sign-in on `/login`, admin
  `/admin/login-history` Security Events console. Migration `0001`, tests in
  `tests/Task1AuthTest.php` (7/7), docs `docs/SECURITY-AUTH.md`.

## Partially completed tasks
All of Tasks 1–11, 13–19 have pre-existing baselines. Task 1 is being actively
hardened to enterprise grade this phase.

## Remaining tasks
Tasks 2–11, 13–19 per roadmap, plus completion of Task 1 UI surfaces.

---

## Architecture (as-is)
- PHP 8.1+ (runs on 8.5), no framework — custom PSR-4 core under
  `Spectranox\Core\*` and `Spectranox\Modules\*`.
- MySQL 8 / MariaDB 10.5+ via `core/DB.php` (prepared-statements only).
- Front controller `index.php` → `config/routes.php` → views / `api/v1/*`.
- Multi-tenant: scope held server-side in `core/Tenant.php`, never from query.
- Audit: append-only HMAC-chained log in `core/Audit.php`.
- Workers: single `cli/worker.php` invoked by cron each minute.
- Tests: plain PHP scripts (no PHPUnit). Runner added at `tests/run.php`.
- Migrations: `cli/migrate.php` loads idempotent `schema.sql`, then applies
  numbered files in `migrations/` tracked in `schema_migrations`.

## Files modified / added (Task 1 phase)
Added:
- `core/SessionManager.php`, `core/RiskEngine.php`, `core/RefreshToken.php`,
  `core/JwtKeys.php`, `core/Cbor.php`, `core/WebAuthn.php`.
- `api/v1/sessions.php` — list/revoke sessions + personal sign-in history.
- `api/v1/webauthn.php` — passkey register/authenticate/list/delete.
- `views/security.php` — self-service Account Security page.
- `views/admin/login_history.php` — admin Security Events console.
- `migrations/0001_task1_auth_session_security.sql`, `migrations/README.md`
- `tests/run.php`, `tests/Task1AuthTest.php`
- `docs/SECURITY-AUTH.md`
Modified:
- `core/Auth.php` — integrate SessionManager/RiskEngine/JwtKeys/refresh tokens,
  login-history recording; public signatures preserved.
- `core/DB.php` — added non-fatal `available()` probe + `connect()` (additive).
- `api/auth.php` — `refresh` action; `jwt` also issues a refresh token.
- `api/v1/admin.php` — `login_history` action (Security Events).
- `config/routes.php` — session/webauthn/refresh/security/login-history routes.
- `views/auth/login.php` — passkey sign-in button + ceremony JS.
- `views/layouts/app.php` — nav: admin "Security Events" + footer "Security".
- `cli/migrate.php` — runs numbered migrations after schema load.
- `.env.example` — `MAX_CONCURRENT_SESSIONS`, `JWT_KEY_ROTATION`.
- `README.md` — capability matrix updated with Task 1 auth features.

## Database migrations
- `0001_task1_auth_session_security.sql`: `auth_sessions`, `refresh_tokens`,
  `jwt_keys`, `login_history`, `webauthn_credentials`; additive `users` columns
  (`mfa_enforced`, `risk_baseline_cc`). All additive — no drops, no renames.

## APIs added
- `GET  /api/v1/sessions` — list caller's active sessions.
- `POST /api/v1/sessions/{id}/revoke` — revoke a session.
- `POST /api/v1/sessions/revoke-others` — revoke all but current.
- `POST /api/v1/auth/refresh` — rotate refresh token, issue new JWT.
- `POST /api/v1/webauthn/register/options` + `/register/verify`.
- `POST /api/v1/webauthn/auth/options` + `/auth/verify`.
All require existing auth (session or bearer) except webauthn auth options,
which are pre-auth by design and rate-limited.

## Security changes
- Sessions bound to device fingerprint + IP; mismatch ⇒ revoke + audit.
- Risk-based auth can force step-up MFA or deny on impossible travel.
- JWT key rotation enables compromise recovery without invalidating config.
- Refresh-token reuse detection revokes the entire token family.

## Known issues / limitations
- WebAuthn attestation verification supports `none` and `packed` (self) only;
  full FIDO metadata chain validation is out of scope this phase.
- DB-backed integration tests cannot run in this dev box (no local MySQL);
  unit tests (TOTP, fingerprint, haversine, JWT, CBOR, key rotation) do run.
- Impossible-travel uses external GeoIP (ipwho.is/ip-api) with on-disk cache;
  offline installs degrade to "unknown" geo (fails open, logged).

## Infrastructure requirements
- Task 1: none beyond existing MySQL + PHP. Optional Redis for session store.
- Tasks 5/17: OpenSearch, Kafka/Redis Streams — **Requires VPS/Container Infra.**
- Task 6: ETW/eBPF collectors — host-level agent deployment.

## Next actions
1. Task 2 (Detection Engine 2.0): rule testing framework with fixtures, rule
   dependency management, performance scoring, simulation mode surfacing, and
   an ATT&CK coverage dashboard. Build on existing `Modules\Detection\Engine`
   and `core/Sigma` without breaking current rule evaluation.
