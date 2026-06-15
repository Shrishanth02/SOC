# Deployment Test Plan — Tasks 1–5

Exact, copy-paste steps to validate the Tasks 1–5 work on a real stack
(MySQL 8 / MariaDB 10.5+, PHP 8.1+ with `openssl`, `curl`, `mbstring`,
`pdo_mysql`, `json`, `hash`, `fileinfo`). OpenSearch is optional.

Throughout, `BASE=https://your-host` (or `http://localhost:8080` for the Docker
compose stack). WebAuthn requires HTTPS (or `localhost`) and a real browser.

---

## 0. Prerequisites

```bash
cp .env.example .env          # if not already configured
php cli/keygen.php            # writes APP_KEY + JWT_SECRET
# set DB_* in .env to point at your database
```

Quick environment self-check:
```bash
php cli/smoke_test.php        # verifies PHP, extensions, .env, DB, tables, rules
```

## 1. Run migrations (exact)

```bash
# 1a. (fresh install only) create DB + load base schema
mysql -u root -p -e "CREATE DATABASE IF NOT EXISTS spectranox CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
mysql -u root -p spectranox < schema.sql

# 1b. apply base schema + numbered migrations 0001–0004 (idempotent)
php cli/migrate.php

# expected tail:
#   OK   0001_task1_auth_session_security (...)
#   OK   0002_task2_detection_engine (...)
#   OK   0003_task3_correlation (...)
#   OK   0004_task4_ueba (...)
#   Migrations complete.

# 1c. confirm idempotency (safe re-run)
php cli/migrate.php           # now prints SKIP for 0001–0004

# 1d. seed a tenant + admin + built-in detections (fresh install)
php cli/seed.php
```

Verify tables:
```bash
mysql -u root -p spectranox -e "SELECT version FROM schema_migrations ORDER BY version;"
mysql -u root -p spectranox -e "SHOW TABLES LIKE 'auth_sessions'; SHOW TABLES LIKE 'detection_versions'; SHOW TABLES LIKE 'attack_chains'; SHOW TABLES LIKE 'ueba_entity_scores';"
```

## 2. Run tests (exact)

```bash
php tests/run.php                  # all suites — expect: 26 passed, 0 failed
php tests/run.php Task1Auth        # auth/session/JWT/WebAuthn-COSE/CBOR
php tests/run.php Task2Detection   # Sigma eval, dep cycles, perf scoring
php tests/run.php Task3Correlation # kill-chain, entity edges, campaign clustering
php tests/run.php Task4Ueba        # Isolation Forest, DBSCAN, EWMA
php tests/run.php Task5Search      # search query-DSL + driver selection
```
> If `mb_strtolower` is missing locally, the three RuleTester cases self-skip;
> install `php-mbstring` to run them. Production requires mbstring.

Lint sweep:
```bash
find core modules api views config cli -name '*.php' -print0 | xargs -0 -n1 php -l | grep -v "No syntax errors" || echo "ALL CLEAN"
```

---

## 3. Manual validation

Log in once in a browser and grab a session for API calls:
```bash
# Save cookies; the login form posts username/password/_csrf.
# Easiest path: log in via the browser, then copy the session cookie, OR use
# the JWT path below for API-only checks.
curl -s -c cookies.txt -b cookies.txt "$BASE/login" > /dev/null   # sets CSRF cookie
```
For API checks that accept a bearer token, mint one after a browser login via
`GET /api/auth.php?action=jwt` (returns `token` + `refresh_token`).

### 3.1 Authentication
1. Browse to `$BASE/login`, sign in as the seeded admin → lands on `/dashboard`.
2. Wrong password ×N → account lock after 10 fails (`users.status='locked'`).
3. Check audit + history:
   ```sql
   SELECT action,result,occurred_at FROM audit_log ORDER BY id DESC LIMIT 5;
   SELECT outcome,risk_score,geo_country,occurred_at FROM login_history ORDER BY id DESC LIMIT 5;
   ```
   Expect `auth.login.success` and a `login_history` row with a risk score.
4. Risk step-up: a login from a new device/country raises `risk_score`; if the
   user has TOTP it forces MFA (`auth.login.mfa_required` with
   `reason=risk_step_up`). Impossible travel → `auth.login.risk_denied`.
5. Token refresh + rotation reuse defense:
   ```bash
   TOK=$(curl -s -b cookies.txt "$BASE/api/auth.php?action=jwt")
   RT=$(echo "$TOK" | php -r 'echo json_decode(file_get_contents("php://stdin"),true)["refresh_token"];')
   curl -s -X POST "$BASE/api/v1/auth/refresh" -H 'Content-Type: application/json' -d "{\"refresh_token\":\"$RT\"}"   # → new token + refresh_token
   # Replay the OLD $RT again → 401 invalid_refresh_token AND the token family is revoked.
   curl -s -X POST "$BASE/api/v1/auth/refresh" -H 'Content-Type: application/json' -d "{\"refresh_token\":\"$RT\"}"   # → 401
   ```
6. Session management UI: open `$BASE/security` → "Active sessions" lists the
   current device; "Sign out all other sessions" revokes others
   (`auth_sessions.revoked_at` set). Admin view: `$BASE/admin/login-history`.
7. JWT key rotation (optional): in `php -a` run
   `\Spectranox\Core\JwtKeys::rotate();` then confirm old tokens still verify
   (kid `env` / retiring) and new tokens carry a `kid` header.

### 3.2 Passkeys / WebAuthn  (HTTPS or localhost + real browser)
1. Ensure `APP_URL` matches the browsed origin exactly (RP ID/origin check).
2. `$BASE/security` → **Add passkey** → complete the platform/security-key
   prompt. Expect a new row:
   ```sql
   SELECT label,aaguid,sign_count,created_at FROM webauthn_credentials ORDER BY created_at DESC LIMIT 1;
   ```
   and audit `auth.webauthn.registered`.
3. Sign out. On `$BASE/login` click **Sign in with a passkey** → completes the
   assertion → redirected to `/dashboard`; audit `auth.webauthn.verified`;
   `sign_count` increments.
4. Tamper check: a replayed/old assertion fails (`signature_invalid` or
   `counter_anomaly`).
5. `$BASE/security` → **Remove** the passkey → row deleted, audit
   `auth.webauthn.deleted`.

### 3.3 Detection Engine 2.0
1. Create a rule (status `shadow`) via the editor `/detections/new` or:
   ```bash
   curl -s -b cookies.txt -X POST "$BASE/api/v1/detections" \
     -H 'Content-Type: application/json' -H "x-csrf-token: $CSRF" \
     -d '{"status":"shadow","rule_yaml":"title: Test Enc PS\nlogsource:\n  category: process\ndetection:\n  sel:\n    process_name|contains: powershell\n    command_line|contains: -enc\n  condition: sel\n"}'
   ```
2. Ingest a matching event (API key required):
   ```bash
   curl -s -X POST "$BASE/api/v1/events" -H "X-API-Key: <prefix.secret>" \
     -H 'Content-Type: application/json' \
     -d '{"category":"process","process_name":"powershell.exe","command_line":"powershell -enc ZQ==","severity":"HIGH"}'
   ```
   **Simulation mode check:** a *shadow* rule must NOT create an alert; instead:
   ```sql
   SELECT detection_id,event_id,matched_at FROM detection_simulations ORDER BY id DESC LIMIT 3;  -- has rows
   SELECT COUNT(*) FROM alerts WHERE detection_id = '<rule id>';                                 -- still 0
   ```
3. Versioning: `PUT /api/v1/detections/{id}` (edit YAML) → `detection_versions`
   gains a snapshot and `detections.version` increments; `test_status` resets.
4. Testing framework:
   ```bash
   curl -s -b cookies.txt -X POST "$BASE/api/v1/detections/{id}/tests" -H "x-csrf-token: $CSRF" \
     -H 'Content-Type: application/json' \
     -d '{"name":"fires","expect_match":true,"sample_event":{"category":"process","process_name":"powershell.exe","command_line":"powershell -enc AA=="}}'
   curl -s -b cookies.txt -X POST "$BASE/api/v1/detections/{id}/tests/run" -H "x-csrf-token: $CSRF"   # → passed:1
   ```
5. Dependencies: `POST /api/v1/detections/{id}/dependencies` with an unknown
   sigma_id → 422; with a cycle → 422 "Dependency cycle detected".
6. Coverage dashboard: `$BASE/detections/coverage` renders tactic columns;
   `GET /api/v1/detections/coverage` returns `summary.techniques_covered`.
7. Performance: `POST /api/v1/detections/recompute-perf` → `perf_score`
   populated; `GET /api/v1/detections/performance` lists worst-first.

### 3.4 Correlation Engine 2.0
1. Ensure several alerts exist for one host across different ATT&CK tactics
   (ingest events that trip rules tagged Initial Access, Execution, C2).
2. Force a pass: `POST /api/v1/correlation/recompute` (or wait for the worker).
3. Attack story:
   ```bash
   curl -s -b cookies.txt "$BASE/api/v1/correlation/chains"            # list
   curl -s -b cookies.txt "$BASE/api/v1/correlation/chains/<id>"       # has .story narrative + .alerts
   ```
   UI: `$BASE/correlation` → "Attack Stories" tab shows ordered tactic chips.
4. Entity graph: `GET /api/v1/correlation/graph?type=host&value=<host>` returns
   nodes + weighted edges; UI "Entity Graph" pivot lists neighbours.
5. Campaign: with ≥3 alerts sharing ≥2 indicators →
   `GET /api/v1/correlation/campaigns` returns a campaign; check
   `campaign_members`.
6. Threat actor: create one, then track:
   ```bash
   curl -s -b cookies.txt -X POST "$BASE/api/v1/correlation/actors" -H "x-csrf-token: $CSRF" \
     -H 'Content-Type: application/json' \
     -d '{"name":"APT-Test","techniques":["T1059"],"indicators":["1.2.3.4"]}'
   # ingest an alert with technique T1059 or entity 1.2.3.4, run recompute, then:
   curl -s -b cookies.txt "$BASE/api/v1/correlation/actors/<id>/sightings"
   ```

### 3.5 UEBA 2.0
1. Ensure ≥8 users have events over the window (for the Isolation Forest to be
   meaningful) — ideally seed/replay realistic auth + network events.
2. Force a pass: `POST /api/v1/ueba/recompute`.
3. Risk leaderboard:
   ```bash
   curl -s -b cookies.txt "$BASE/api/v1/ueba/entities"     # risk_score desc, behavior/ato/insider sub-scores
   ```
   UI: `$BASE/ueba` → leaderboard; high-risk rows highlighted.
4. Account takeover: replay a failed→success burst from many IPs (and, if Task 1
   login_history has impossible-travel) → that user's `ato_score` rises.
5. Insider: replay heavy after-hours + broad dst-IP fan-out for a user →
   `insider_score` rises.
6. Peer groups: `GET /api/v1/ueba/peer-groups` → groups by role with `outliers`;
   a user behaving unlike role peers gets `peer_outlier=1`.

### 3.6 OpenSearch fallback mode
**Default (no OpenSearch):**
1. `GET /api/v1/search/status` → `{"driver":"mysql","opensearch":false,...}`.
2. `$BASE/datalake` shows `MYSQL` badge; a search returns events from MySQL.
3. `POST /api/v1/search {"q":"powershell","severity":"HIGH"}` → results (MySQL path).

**With OpenSearch (Requires VPS/Container Infrastructure):**
1. Start cluster + provision (see `deploy/opensearch/README.md`):
   ```bash
   docker compose --profile datalake up -d opensearch opensearch-dashboards
   # load ILM policy + index template + bootstrap write alias (commands in README)
   ```
2. Set `.env`: `SEARCH_DRIVER=opensearch`, `OPENSEARCH_HOST`, user/pass,
   `OPENSEARCH_VERIFY_TLS=false` for local.
3. `GET /api/v1/search/status` → `{"driver":"opensearch","opensearch":true}`.
4. Ingest an event → it is written to MySQL **and** indexed to
   `spectranox-events`. Confirm:
   ```bash
   curl -k -u admin:'<pass>' "https://localhost:9200/spectranox-events/_count"
   ```
5. `POST /api/v1/search` now returns hits from OpenSearch
   (`"driver":"opensearch"`).
6. **Fallback test:** stop OpenSearch (`docker compose stop opensearch`).
   - Ingestion still succeeds (MySQL write unaffected; index hook is non-fatal).
   - Set `SEARCH_DRIVER=mysql` → search serves from MySQL again with no errors.

---

## 4. Exit criteria
- Migrations apply + re-apply cleanly; `schema_migrations` has 0001–0004.
- `php tests/run.php` → 26 passed.
- Each §3 feature behaves as described; audit rows present where noted.
- Existing login / API-key ingestion / existing routes unchanged.
- On success, resume at **Task 6** (PROJECT_STATE.md → "Current task").
