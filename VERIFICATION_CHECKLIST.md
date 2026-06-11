# Verification Checklist — Tasks 1–5

Use this to confirm the Tasks 1–5 work is sound before Task 6. Items marked
**[auto]** are covered by the unit suite; **[manual]** need a running stack
(MySQL, the app behind a web server, optionally OpenSearch).

Current automated status: **26 unit tests passing, 69 assertions** (run
`php tests/run.php`). Note: the dev box used during development has **no MySQL,
no OpenSearch, and no mbstring**, so DB/ingest paths were validated by code
review + guards, not execution. This checklist drives the real run.

---

## A. New APIs introduced (Tasks 1–5)

### Task 1 — Auth & Session Security
| Method | Path | Auth |
|--------|------|------|
| GET | `/api/v1/sessions` | session |
| POST | `/api/v1/sessions/{id}/revoke` | session + CSRF |
| POST | `/api/v1/sessions/revoke-others` | session + CSRF |
| GET | `/api/v1/sessions/history` | session |
| POST | `/api/v1/auth/refresh` | refresh token |
| POST | `/api/v1/webauthn/register/options` | session |
| POST | `/api/v1/webauthn/register/verify` | session + CSRF |
| GET | `/api/v1/webauthn/credentials` | session |
| POST | `/api/v1/webauthn/credentials/{id}/delete` | session + CSRF |
| POST | `/api/v1/webauthn/auth/options` | public (rate-limited) |
| POST | `/api/v1/webauthn/auth/verify` | public (rate-limited) |
| GET (UI) | `/security`, `/admin/login-history` | session |

### Task 2 — Detection Engine 2.0
`GET /api/v1/detections/coverage`, `/performance`, `POST /recompute-perf`,
`GET /detections/{id}/versions`, `/simulations`, `/tests`,
`POST /detections/{id}/tests`, `/tests/run`, `/tests/delete`, `/dependencies`;
UI `/detections/coverage`.

### Task 3 — Correlation Engine 2.0
`GET /api/v1/correlation/chains`, `/chains/{id}`, `/graph`, `/campaigns`,
`/campaigns/{id}`, `/actors`, `POST /actors`, `GET /actors/{id}/sightings`,
`POST /recompute`; UI `/correlation`.

### Task 4 — UEBA 2.0
`GET /api/v1/ueba/entities`, `/entity`, `/peer-groups`, `POST /recompute`;
UI `/ueba`.

### Task 5 — Data Lake
`GET/POST /api/v1/search`, `GET /api/v1/search/status`; UI `/datalake`.

## B. New configuration variables (`.env`)
| Var | Default | Purpose |
|-----|---------|---------|
| `MAX_CONCURRENT_SESSIONS` | `0` (unlimited) | revoke oldest sessions beyond N |
| `JWT_KEY_ROTATION` | `on` | `off` = use `JWT_SECRET` only (skip DB keys) |
| `SEARCH_DRIVER` | `mysql` | `opensearch` to use the data lake |
| `OPENSEARCH_HOST` | (empty) | e.g. `https://127.0.0.1:9200` |
| `OPENSEARCH_USER` / `OPENSEARCH_PASS` | (empty) | basic auth |
| `OPENSEARCH_INDEX_PREFIX` | `spectranox` | index name prefix |
| `OPENSEARCH_VERIFY_TLS` | `true` | TLS cert verification |

Existing options reused (not new): `JWT_REFRESH_TTL`, `SESSION_LIFETIME`,
`JWT_TTL`, `JWT_SECRET`, `APP_KEY`, `APP_URL`.

## C. New dependencies
**None.** No Composer/PHP-extension additions. All ML (Isolation Forest,
DBSCAN, EWMA), WebAuthn (CBOR + COSE→PEM via OpenSSL), and the OpenSearch
client are implemented against the already-required extensions
(`openssl`, `curl`, `mbstring`, `json`, `pdo_mysql`, `hash`). OpenSearch itself
is an **optional external service** (Task 5), not a code dependency.

## D. Checklist

### Build / static
- [ ] `php -l` clean on all changed files (CI: lint `core/`, `modules/`, `api/`, `views/`).
- [ ] **[auto]** `php tests/run.php` → 26 passing.
- [ ] `git log --oneline` shows one commit per task (Tasks 1–5).

### Migrations
- [ ] `php cli/migrate.php` runs clean; prints `OK 0001`…`OK 0004`.
- [ ] Re-running `php cli/migrate.php` prints `SKIP` for applied versions (idempotent).
- [ ] `SELECT * FROM schema_migrations;` lists 0001–0004.
- [ ] New tables present (see DATABASE_MIGRATION_SUMMARY.md §"New tables").

### Backward compatibility
- [ ] Existing login (password + TOTP) still works unchanged.
- [ ] Existing API consumers / API-key ingestion still works.
- [ ] App boots and serves before migrations are applied (guards hold).
- [ ] No existing route/column/table removed (diff `schema.sql` untouched).

### Per-feature (see DEPLOYMENT_TEST_PLAN.md for exact steps)
- [ ] **[manual]** Authentication: login, MFA, lockout, risk step-up, audit row.
- [ ] **[manual]** Passkeys/WebAuthn: register, list, passkey login, delete.
- [ ] **[manual]** Session mgmt: list sessions, revoke one, revoke others.
- [ ] **[manual]** Detection Engine: shadow simulation, version snapshot, run tests, coverage, perf recompute.
- [ ] **[manual]** Correlation: recompute → attack chain story, entity graph pivot, campaign, actor sighting.
- [ ] **[manual]** UEBA: recompute → entity risk scores, peer-group outliers.
- [ ] **[manual]** OpenSearch fallback: `/datalake` shows `mysql` driver; search works; switching to `opensearch` shows the new driver.

### Sign-off
- [ ] All boxes above checked → resume at **Task 6** per PROJECT_STATE.md.
