# Authentication & Session Security (Task 1)

Enterprise authentication hardening for Spectranox. All features below are
additive and backward compatible — installs that have not applied migration
`0001` continue to use the prior session + TOTP flow unchanged.

## Components

| Concern | Implementation |
|--------|----------------|
| Password hashing | Argon2id (`core/Crypto.php`) |
| MFA | TOTP (RFC 6238) + single-use backup codes (`core/Auth.php`) |
| Passkeys | WebAuthn register/assert, ES256/RS256 (`core/WebAuthn.php`, `core/Cbor.php`) |
| Session registry | `core/SessionManager.php` + `auth_sessions` table |
| Hijack detection | Device fingerprint + IP binding; mismatch ⇒ revoke + audit |
| Concurrent sessions | `MAX_CONCURRENT_SESSIONS` env; oldest revoked beyond limit |
| Risk-based auth | `core/RiskEngine.php`: new-device, new-country, impossible-travel, failure-burst |
| Refresh tokens | `core/RefreshToken.php`: single-use rotation + family reuse revocation |
| JWT key rotation | `core/JwtKeys.php`: `kid` header, AES-256-GCM key at rest, env fallback |
| Audit | Append-only HMAC-chained log (`core/Audit.php`) |

## Login decision flow

```
password ok ─▶ RiskEngine.assess(user, ip)
                 │
   ┌─────────────┼──────────────┐
   ▼             ▼              ▼
 deny        step_up          allow
 (block)   (force MFA if      (or MFA if user
            user has TOTP)     has MFA / enforced)
```

- **deny** is reserved for very high-confidence compromise signals
  (impossible travel, or aggregate score ≥ 80).
- **step_up** forces MFA even when the user has not enabled enforcement, but
  only when the user actually has a TOTP secret; otherwise it degrades to allow
  and is recorded in `login_history` for review (no lockout).
- GeoIP failures **fail open** (logged) so offline installs are not blocked.

## API

| Method | Path | Auth | Purpose |
|--------|------|------|---------|
| GET  | `/api/v1/sessions` | session | List your active sessions |
| POST | `/api/v1/sessions/{id}/revoke` | session + CSRF | Revoke one session |
| POST | `/api/v1/sessions/revoke-others` | session + CSRF | Revoke all but current |
| POST | `/api/v1/auth/refresh` | refresh token | Rotate token, mint new JWT |
| POST | `/api/v1/webauthn/register/options` | session | Begin passkey registration |
| POST | `/api/v1/webauthn/register/verify` | session + CSRF | Finish passkey registration |
| POST | `/api/v1/webauthn/auth/options` | public (rate-limited) | Begin passkey login |
| POST | `/api/v1/webauthn/auth/verify` | public (rate-limited) | Finish passkey login |

## Configuration (`.env`)

```
SESSION_LIFETIME=480            # minutes; bounds auth_sessions.expires_at
MAX_CONCURRENT_SESSIONS=0       # 0 = unlimited
JWT_TTL=900                     # access token seconds
JWT_REFRESH_TTL=2592000         # refresh token seconds (30d)
JWT_KEY_ROTATION=on             # off = JWT_SECRET only, skip DB keys
```

## JWT key rotation runbook

```php
use Spectranox\Core\JwtKeys;
JwtKeys::rotate();        // new active key; previous → 'retiring' (still verifies)
// after old access tokens expire (>= JWT_TTL):
JwtKeys::retire($oldKid); // 'retired' → no longer accepted
```
Tokens minted before any rotation carry no `kid` and verify against
`JWT_SECRET`, so rotation can be adopted with zero downtime.

## WebAuthn scope & limitations

- Verifies `webauthn.create` / `webauthn.get` ceremonies: challenge binding,
  origin + `rpIdHash` match, user-presence flag, ES256/RS256 signature, and
  signature-counter clone detection.
- Attestation formats accepted: `none` and `packed` (self). Full FIDO MDS
  attestation-chain validation is out of scope for this phase.
- `APP_URL` determines the RP ID and expected origin. Set it correctly in
  production or passkeys will fail origin validation.

## Migration / rollback

Apply: `php cli/migrate.php`.
Rollback: drop `auth_sessions`, `refresh_tokens`, `jwt_keys`, `login_history`,
`webauthn_credentials` and the two additive `users` columns
(`mfa_enforced`, `risk_baseline_cc`). The pre-migration login flow is fully
restored with no data loss to pre-existing tables.

## Tests

`php tests/run.php Task1Auth` — TOTP, device fingerprint, impossible-travel
distance, JWT sign/verify + tamper + expiry, CBOR decoding, and WebAuthn
COSE→PEM reconstruction validated against an OpenSSL-signed ES256 signature.
