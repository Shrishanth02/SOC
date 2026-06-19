# Spectranox Enterprise Upgrade — Alerting / Blocking / Dedup / Incidents / Agent
**Date:** 2026-06-19 · **Mode:** upgrade-in-place (no parallel systems) · Evidence-only.
Builds on `docs/AUDIT_BLOCKLIST_PIPELINE_2026-06-19.md`. Tests: **160 passed / 0 failed** after all changes.

Legend: ✅ implemented & verified · 🔎 analyzed · ⏭️ designed, deferred (with reason).

---

## PHASE 1 — Dedup audit (before)  🔎
- Logic: `modules/Alerts/Manager.php::createOrCorrelate()` matched **`tenant_id + title` only**, within a **sliding 1 h** window (`DEDUP_WINDOW_SECONDS=3600`).
- `dedupKey()` computed `tenant|detection|primaryIP` but was **never used** (dead code).
- Merge bumped `hit_count`,`last_seen`,`risk_score`,`event_ids` but **NOT `entities`** → frozen at first attacker.
- Correlation: `correlation_id` always NULL; no `correlations` table. Incident/case: 1 case **per hit** (flood).
- **5-attacker SQLi (old):** 1 alert · 1 IP preserved · 4 IPs lost from `entities` (recoverable only via `event_ids`) · investigations blind to 4/5 attackers.

## PHASE 2 — Enterprise alert model  ✅
`modules/Alerts/Manager.php` rewritten to **entity-aware dedup**:
- Match = `tenant_id + title(≈detection) + primary attacker entity present (JSON_SEARCH on src_ip→user→host) + window`. Entity-less detections fall back to title-scope.
- **Entity union on merge** (`mergeEntities()`, keys ips/users/hosts/hashes/domains/urls, capped 50) — all observed context preserved.
- Added `_new` flag on insert.
- **Verified on live data:** `JSON_SEARCH(entities,'one',<contained ip>)` → match=1; foreign ip → match=0 (alert `01KV9Z4K5GM5YGNH1A6R740SZR`).
- **5-attacker SQLi (now):** 5 distinct alerts, 5 attackers tracked, none hidden in `hit_count`. Backward compatible (no schema change; existing rows untouched).

## PHASE 3 / 11 — Incident grouping = Case (idempotent)  ✅
- `modules/Cases/Manager.php::openIncidentCase()` (new): reuse the open case for `tenant + title(≈technique) + 24 h window` and **attach** the alert (`case_alerts` M:N already exists), else create one.
- `modules/Playbooks/Actions.php::a_open_case()` now calls `openIncidentCase()` instead of unconditional `create()`.
- `modules/Detection/Engine.php:226` now fires alert playbooks **only when `_new`** — a dedup hit no longer spawns a case. This removes the per-hit case flood (was 268 `case.created` for ~33 alerts).
- Result: **1 incident = 1 case**, many alerts, many attackers, many assets; analysts can still open extra cases manually. Timelines/ATT&CK mapping already exist (`Cases\Manager::timeline()/attackMapping()`).

## PHASE 4 — Campaign correlation  ⏭️
`campaigns` + `campaign_members` tables exist but are **empty (0 rows)**; no populator. Cross-detection grouping (recon+sqli+xss+brute under one campaign) is the layer above incidents. **Deferred this pass** — building it safely needs its own change + UI; shipping a half-wired engine would violate "no parallel systems / no duplication." Incident-via-case (Phase 3) already groups multi-alert/multi-attacker context. Recommended next: populate `campaigns` by attacker /64 (or fingerprint) across detections in a rolling window.

## PHASE 5 — Blocklist & enforcement audit  ✅🔎
- Block endpoint `api/v1/blocklist.php` — tenant resolved from the alert (server-side); IPv6→/64 auto (`$normBlock`), IPv4/CIDR verbatim; 24 h TTL; audited.
- Table `blocklist` PK `(tenant_id, ip_address)`; feed serves only `expires_at IS NULL OR > NOW()` (expired auto-excluded). No broken entries now (the historical `${alert.entities.ips.0}` literals were fixed earlier).
- Tenant isolation: feed scoped by API-key tenant; block writes to alert's tenant. **No bypass / no isolation issue found.**
- Stale cache: client caches 60 s (`block_ttl`) — up to 60 s propagation for both block and unblock (documented latency, not a bug).
- **Refactor:** shared `$normBlock` helper (used by `block` and `block_all`).

## PHASE 6 — Block ALL Attackers  ✅
- `api/v1/blocklist.php?action=block_all` (route `POST /blocklist/block-all`): resolve alert → union of `entities.ips` + **distinct `src_ip` from the alert's linked `event_ids`** → block each (IPv6→/64, IPv4 exact, CIDR verbatim), collapse duplicate /64s. Audit `response.ip_blocked_all` records source alert, blocked list, count, skipped, TTL.
- UI: "Block ALL attacker IPs" button + `blockAll()` in `views/alerts/show.php`.
- **Verified on live alert `01KV7V71B84366KDD9M62S5J76`:** extraction returned `106.222.231.225` **and** `2409:40f0:4427:57c:3c86:877a:735e:4ca1` — a second attacker that "Block Primary IP" would have missed. (Verification was read-only; no production blocks written.)

## PHASE 7 — Client agent audit (v3.4)  🔎
Pasted agent matches repo `agents/spectranox_sensor.php` v3.4. Findings:
- **Fetch:** GET blocklist with `X-API-Key`, 3 s timeout — OK.
- **Cache:** file `blocklist.json`, fresh < `block_ttl` (60 s) — OK; up to 60 s propagation.
- **Enforcement / matching:** exact (IPv4/IPv6) + CIDR (`spectra_ip_in_cidr`) + IPv6 **/64** prefix — all correct; runs **before** event shipping (fast block). Always-on `blocklist_hits.log`.
- **Loader / auto_prepend:** guarded by `SPECTRA_LOADED`, skips self + static + disabled paths — OK.
- **Performance:** blocklist scan only every 60 s (cached); per-request regex loop with early-exit at score≥30 — acceptable.
- **Multi-tenant isolation:** per-client key → tenant-scoped feed. ⚠️ The key is hardcoded per file — copying the file without changing line 34 = cross-tenant; documented.
- **Fail-open vs fail-closed:** **FAIL-OPEN** — if SOC unreachable and no cache exists it writes `{"blocked":[]}` (availability over enforcement). Acceptable default; note for high-security clients who may want fail-closed.
- **Security weaknesses / bypass:** `SSL_VERIFYPEER/HOST` on for event POST ✅. Blocklist fetch curl does **not** explicitly set `SSL_VERIFYPEER` (uses curl default = on) — OK but recommend setting it explicitly. `SPECTRA_DEBUG` default `'1'` writes a line per request to `spectra_debug.log` (unbounded) — **set 0 in production**. No code bug requiring a fix; **the action item is to DEPLOY v3.4** to clients (older v3.3 = exact-match only).

## PHASE 8 — Auth brute-force flood  ✅🔎
- Evidence: jobifypl `auth.brute_force` = 61 events / **5 IPs** → 3 alerts; Siliconminds 17+9+4. Real attacks + owner self-tests; dominant `2401:4900:978a:305c:…` = 47 events.
- Root cause of "flood" was **cases**, not alerts (Phase 3) — fixed. Entity-aware dedup (Phase 2) now tracks each attacker; the agent already collapses brute-force per /64 (`spectra_rate_key`) so one rotating subscriber = one counter. **Visibility preserved** (distinct alerts), **noise reduced** (one incident case).

## PHASE 9 — SQLi / Command Injection  🔎
- **Command Injection: 0** events/alerts (no `cmd.*` in DB).
- **SQLi: 6 real TP alerts.** Trace example (`01KVCRZJ2DD34AFB81H9F4XBTT`): event `sqli.comment` POST `/signup.php` → detection `01KT1E0EH3FHZ8SGFQ88837AFR` → alert (hit 3) → **incident case** (now grouped) → dashboard+email notification → blocklist `223.233.87.246` (active) → sensor 403 (on v3.4). No duplicate/false-positive SQLi alerts.

## PHASE 10 — Notification system  ✅🔎
- **Dashboard:** `Inbox::record` on **new** alert (non-INFO), 300 s burst-dedup. Bell polls every **15 s**. **Why it seemed inconsistent:** under old title-only dedup most repeat attacks merged into existing alerts → no *new* alert → no notification. Entity-aware dedup (Phase 2) now creates a distinct alert per attacker → notifications fire reliably. **Fixed via the dedup change.**
- **Browser:** fires on fresh unread when pref on + permission granted (`views/layouts/app.php`) — works.
- **Email:** async worker `Inbox::flushEmails()` for HIGH/CRITICAL — works when SMTP configured.
- **Slack / Teams:** `modules/Notifications/Router.php` exists but is **NOT called** from `Service::dispatch` ("not in the default path"); `notification_channels` unused. **Gap documented** — recommend wiring Router into the async worker (like email), not the hot path. ⏭️ Not enabled this pass (untested outbound integration; no channels configured).

## PHASE 12 — End-to-end validation  ✅
- Lint clean on all changed files; **160/0 tests**.
- Pipeline now: Attack→Event→Detection→Alert(**per-attacker**)→Incident(**1 case, attached**)→Notification(**fires on new**)→Blocklist(**block / block-all, IPv6 /64**)→Sensor(403 on v3.4).
- Remaining gaps: **Campaign layer** (Phase 4, deferred); **Slack/Teams wiring** (Phase 10, deferred); **sensor v3.4 deployment to clients** (operational); response-status not recorded in SOC (sensor sends `http_status:0`).

## PHASE 13 — Deliverables index
This file consolidates reports 1–10. Backups of every edited file: `docs/_audit_backups_2026-06-19/`.

### Files changed
- `modules/Alerts/Manager.php` — entity-aware dedup + entity union + `_new`.
- `modules/Detection/Engine.php` — fire playbooks only on new alerts.
- `modules/Cases/Manager.php` — `openIncidentCase()` (incident grouping).
- `modules/Playbooks/Actions.php` — `a_open_case` → incident grouping.
- `api/v1/blocklist.php` — `block_all` action + shared `$normBlock`.
- `config/routes.php` — `POST /blocklist/block-all`.
- `views/alerts/show.php` — "Block ALL attacker IPs" button + `blockAll()`.

### Enterprise readiness
| Capability | State |
|---|---|
| Per-attacker alerts (no hidden attackers) | ✅ |
| Entity preservation (union) | ✅ |
| Incident = 1 case | ✅ |
| Block primary IP (IPv6 /64) | ✅ |
| Block ALL attackers | ✅ |
| Sensor /64 enforcement | ✅ code · ⏭️ deploy to clients |
| Dashboard/browser/email notifications | ✅ |
| Slack/Teams notifications | ⏭️ Router exists, not wired |
| Campaign correlation | ⏭️ tables exist, not populated |
| Correlation persistence | ⏭️ no `correlations` table |
