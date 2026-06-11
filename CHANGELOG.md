# Changelog

All notable changes to Spectranox during the roadmap (`tasks.txt`) execution.
Format loosely follows Keep a Changelog. Dates are absolute.

## [Unreleased]

### 2026-06-11 — Roadmap kickoff + Task 1 (Enterprise Auth & Session Security)

#### Added
- Project tracking: `PROJECT_STATE.md`, `ROADMAP_STATUS.md`, `CHANGELOG.md`.
- Migration framework: numbered files under `migrations/`, applied by
  `cli/migrate.php` after the idempotent `schema.sql`, tracked in a new
  `schema_migrations` table.
- `migrations/0001_task1_auth_session_security.sql` — new tables
  `auth_sessions`, `refresh_tokens`, `jwt_keys`, `login_history`,
  `webauthn_credentials`; additive `users` columns. Fully backward compatible
  (no drops/renames; existing login path unaffected).
- `core/SessionManager.php` — server-side session registry with device
  fingerprinting, concurrent-session limits, per-session revocation, and
  session-hijacking detection (fingerprint + IP binding).
- `core/RiskEngine.php` — GeoIP anomaly detection, impossible-travel
  (haversine speed) detection, and a risk score → allow/step-up/deny decision.
- `core/RefreshToken.php` — refresh-token issuance with rotation and
  token-family reuse detection.
- `core/JwtKeys.php` — JWT signing-key rotation (kid in header), with
  backward-compatible fallback to the existing `JWT_SECRET`.
- `core/Cbor.php` — minimal CBOR decoder for WebAuthn attestation parsing.
- `core/WebAuthn.php` — WebAuthn/passkey registration + assertion verification
  (ES256, `none`/`packed` attestation).
- API endpoints: session management (`/api/v1/sessions*`), token refresh
  (`/api/v1/auth/refresh`), WebAuthn ceremonies (`/api/v1/webauthn/*`).
- Tests: `tests/run.php` runner + `tests/Task1AuthTest.php` (TOTP, device
  fingerprint, haversine/impossible-travel, JWT sign/verify + key rotation,
  CBOR decode, base32 round-trip).

#### Changed
- `core/Auth.php` — integrates SessionManager, RiskEngine, JwtKeys, and login
  history recording into the existing login flow. Public method signatures
  preserved; MFA/TOTP/backup-code behavior unchanged for existing users.
- `config/routes.php` — registered new session/refresh/WebAuthn routes.
- `cli/migrate.php` — runs numbered migrations after schema load.

#### Compatibility
- No existing API, route, table, column, or workflow removed or renamed.
- New auth features are additive and gated; users without passkeys/refresh
  tokens continue to use the existing session+MFA flow unchanged.

#### Migration / rollback
- Apply: `php cli/migrate.php` (idempotent).
- Rollback: drop the five new tables and the two additive `users` columns; the
  prior login flow is fully restored (see `migrations/0001_*.sql` header).

#### Added (Task 1 UI — completes Task 1 to 100%)
- `views/security.php` — self-service **Account Security** page: add/remove
  passkeys via the browser WebAuthn API, list + revoke active sessions
  (and "sign out all other sessions"), and view personal sign-in activity.
- `views/admin/login_history.php` — admin **Security Events** console: every
  authentication outcome with risk score and contributing factors, filterable.
- `views/auth/login.php` — "Sign in with a passkey" button + assertion ceremony.
- `views/layouts/app.php` — nav entries: admin "Security Events" and a
  footer "Security" link (visible to all signed-in users).
- API: passkey `list`/`delete` (`/api/v1/webauthn/credentials*`), personal
  sign-in history (`/api/v1/sessions/history`), admin security events
  (`/api/v1/admin/login-history`).
- `core/DB.php` — non-fatal `available()` connectivity probe (additive) so
  rotation-aware subsystems degrade gracefully and remain unit-testable.

Task 1 is now **100% complete**: backend, WebAuthn/passkeys, session +
device + passkey management UI, security-event auditing UI, tests passing,
migration, and documentation all delivered.
