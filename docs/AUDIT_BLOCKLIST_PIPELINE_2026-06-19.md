# Spectranox — Blocklist Enforcement & Detection Pipeline Audit
**Date:** 2026-06-19 (DB time 03:41:19) · **Method:** live DB + source + audit log + sensor code. No synthetic data. Unverifiable items marked **NOT VERIFIED**.

Tenants: `jobifypl` = `01KTXGS11GQ83X3CX09HFPKKKQ` · `Siliconminds` = `01KV58JJXFJ08VKGZDENCWWB5P` · `Spectranox` = `01KTXBZXQ3Y5VAMZBFEZDXD40G`.
Row counts: alerts **33**, events **289**, blocklist **2**, cases **250**, iocs **1,008,296** (threat-intel feeds: abuse.ch/blocklist.de/cisa — only 4 `manual`), notifications **5**.

---

## PHASE 1 — BLOCKLIST ENFORCEMENT AUDIT

### Flow
```
Alert (entities.ips[0]) ──► POST /api/v1/blocklist/block {alert_id, ip}
  api/v1/blocklist.php:41   ├─ resolve alert tenant (server-side)               ✅
                            ├─ IPv6 → store /64 (l.62-68) ; IPv4 → exact         ✅
                            └─ REPLACE INTO blocklist (ttl 24h)                   ✅
blocklist table ──► GET /api/v1/blocklist  (X-API-Key, expires_at>NOW())         ✅
  sensor fetch (block_ttl=60s cache) ──► /tmp/spectra_state/blocklist.json
  sensor enforcement:
     v3.4 repo  = exact + CIDR + /64   ✅
     v3.3 DEPLOYED = in_array() EXACT ONLY   ❌  ← #1 current root cause
```

### Item-by-item
1. **Alert→Block flow** — WORKS. `views/alerts/index.php:96` (list) + `views/alerts/show.php` (detail) both POST `/api/v1/blocklist/block`.
2. **Entities extraction** — PARTIAL. Uses `entities.ips[0]` only (`blocklist.php:54`). `entities` holds **only the first attacker IP** (see Phase 2 dedup bug).
3. **Playbook variable substitution** — HISTORICAL BUG, FIXED. Audit log shows 5 blocks 06-13→06-16 stored the literal `${alert.entities.ips.0}` as the IP (never enforceable). Root cause was `Engine::resolveInputs` not decoding JSON-string `entities`; fixed (commit `c090d3f`) + IP validation in `a_block_ip`.
4. **Blocklist insertion** — WORKS. `REPLACE INTO blocklist` keyed on `(tenant_id, ip_address)`.
5. **Blocklist API** — WORKS. Sensor feed returns active (`expires_at IS NULL OR > NOW()`), tenant-scoped, rate-limited.
6. **Sensor fetch** — WORKS (curl + `X-API-Key`).
7. **Sensor cache** — `block_ttl=60s`. Up to **60 s** window where a freshly-blocked IP still gets 200. (NOT a failure — by design; documented as latency.)
8. **Sensor enforcement** — **BROKEN on deployed v3.3** (exact `in_array`). Repo is v3.4 (exact+CIDR+/64) but **deployment to clients NOT VERIFIED** from SOC host.
9. **IPv4** — WORKS both sides.
10. **IPv6** — SOC stores /64 (correct); **v3.3 sensor cannot match /64** → no 403.
11. **CIDR** — SOC can store; only v3.4 sensor enforces.
12. **Jio/Airtel rotating IPv6** — only stopped if (a) SOC stores /64 [yes] AND (b) sensor matches /64 [only v3.4]. With v3.3 deployed → attacker keeps getting 200.
13. **Cache refresh** — 60 s (`block_ttl`).
14. **Expired cleanup** — feed filters expired out (correct); rows are **not deleted** (no reaper) — cosmetic only.
15. **Tenant isolation** — WORKS. Block writes to the **alert's** tenant; feed scoped by API-key tenant.

### Current blocklist (evidence)
| tenant | ip_address | reason | blocked_at | expires_at | state @03:41 |
|---|---|---|---|---|---|
| Siliconminds | 223.233.81.129 | alert 01KVAGAJ70WY1DGWVP521DN3GZ | 06-17 10:00 | 06-18 10:00 | **EXPIRED** |
| Siliconminds | 223.233.87.246 | alert 01KVCRZJ2DD34AFB81H9F4XBTT | 06-18 07:10 | 06-19 07:10 | **ACTIVE** |

Both IPv4, both SQLi on `/signup.php` by `ajaykumarnakka0786@gmail.com`. **jobifypl blocklist is currently EMPTY.** All IPv6 /64 blocks created on 06-17 were unblocked the same day (testing).

### ROOT CAUSES of "sometimes 403, sometimes 200"
1. **Deployed sensor v3.3 = exact-match.** A `…::/64` entry (and even rotating single IPv6) never equals the client address → no 403. **Fix: deploy v3.4.**
2. **`${alert.entities.ips.0}` literal blocks** (06-13→06-16): invalid IPs, never enforceable. **Fixed in code.**
3. **Single-IP blocking** of a rotating attacker (before /64 auto-block existed): each request = new address.
4. **TTL/expiry**: early blocks used 60-min TTL and expired quickly.
5. **60 s cache** latency window.

---

## PHASE 2 — MULTI-ATTACKER SCENARIO

### Dedup mechanism (the core issue) — `modules/Alerts/Manager.php`
- `createOrCorrelate()` lines 22-30 dedups on **`tenant_id + title + status + last_seen within 1h`** — a **sliding 1-hour, title-only window**.
- `dedupKey()` (l.83-90) computes `tenant|detection|primaryIP` but **is never used** → **dead code**.
- On a dedup hit (l.37-42) it bumps `hit_count`, `last_seen`, `event_ids` but **does NOT update `entities`** → the alert permanently shows **only the first attacker's IP**.

### Answers
1. **5 attackers, same attack, within 1h** → **1 alert** (title-deduped), `hit_count≈5`, **entities.ips = [first IP only]**. Events for all 5 are linked in `event_ids`, but only IP #1 is visible in entities. Evidence: jobifypl `auth.brute_force` = **61 events across 5 IPs → 3 alerts**; Siliconminds `xss.script_tag` = 71 events / 7 IPs → 4 alerts.
2. **"Block Primary IP"** → blocks **exactly one IP** = `entities.ips[0]` (IPv6 auto-expanded to its /64).
3. It blocks: **only one IP** ✅ — NOT all IPs on the alert, NOT all IPs for the detection, NOT the campaign.
4. **Same attack / different IPs / same tenant / same 1h window** → collapse into **one alert**; only the first IP is blockable from the UI; the other attackers continue.
5. Block-all from **alert group / campaign / correlation** → **NONE exist.** `correlations` table is **absent**; `campaigns`/`campaign_members` exist but are **empty (0 rows)**; no "block all event IPs" endpoint.

### Enterprise standard
Sentinel (entity-mapped incidents), Splunk ES (notable→adaptive-response, risk-based grouping), Cortex XDR (causality/incident grouping), CrowdStrike (process-tree + network containment), Elastic (alert→case with all entities) all **block/contain every observable on the incident**, not a single primary IP. Recommendation: add **"Block ALL attacker IPs"** that pulls distinct `src_ip` from the alert's linked events and blocks each (IPv6→/64), plus campaign/correlation roll-up.

---

## PHASE 3 — ALERT AUTHENTICITY

**Verdict: REAL traffic through the live sensor pipeline.** Real hosting FQDNs (`in-mum-web2204.main-hosting.eu` = jobifypl, `sg-nme-web2186.main-hosting.eu` = Siliconminds), real carrier source IPs (Jio `2409:40f0::/…`, Airtel/ACT `2401:4900::/…`, IPv4 `106.x`, `223.233.x`), real attack URLs/payloads. **Not seeded, not synthetic, not stale.** Some `users` are owner self-tests (`test@gmail.com`, `efwgr@erth.gi`, `bhai@gmail.com`); others are real subjects (`ajaykumarnakka0786@gmail.com`, `bharathvamsi985@gmail.com`). 1 SQLi alert is `closed`; rest `open`.

| Category | Alerts | Detection | Real? | TP/FP |
|---|---|---|---|---|
| SQL Injection | 6 (5 open,1 closed) | `01KT1E0EH3FHZ8SGFQ88837AFR` | Real | TP (payloads e.g. `id=1 UNION SELECT 1,2,3`, `sqli.comment` on `/signup.php`) |
| XSS | 11 | `01KT1E0EH35J7FC0E8T00AW1F1` | Real | TP (mostly), some owner self-test |
| Brute Force / Cred-Stuffing | 6 | `01KT1E0EH1Z1A7FSMD0SY965D5` | Real | TP — genuine repeated `/login.php`,`/auth/*` |
| Command Injection | **0** | — | — | **No `cmd.*` events exist at all** |
| DoS | 0 alerts (thresholds not hit) | — | — | — |
| Recon | 1 (`Web Reconnaissance`) | `01KTX9N5C5361DPSC08ZH2KYY9` | Real | TP (LOW) |
| Auth/other | UEBA anomalies ×7 (no detection_id), 1 IOC-match, 1 Uncategorized | UEBA / IOC | Real-derived | Mostly TP-adjacent; UEBA z-scores on owner test traffic = noise |

**Duplicates:** alerts themselves are reasonably deduped (33 rows); the duplication problem is in **cases** (Phase 4), not alerts.

---

## PHASE 4 — AUTH BRUTE-FORCE FLOOD

**The dashboard flood is CASES, not alerts.** Only **6 brute-force alerts** exist, but **95 `Auto: Authentication…` cases** + 123 XSS + 18 SQLi = **245 auto-cases** (audit `case.created`=268).

### Root cause (code)
1. `modules/Detection/Engine.php:226-227` calls `PlaybookEngine::triggerForAlert($alert)` for **every** alert returned by `createOrCorrelate()` — and that **returns the existing alert on a dedup hit too** (`Manager.php:44`). So the playbook fires **per event/hit**, not per new alert.
2. Playbook **"High Alert Auto-Case"** (enabled, `trigger {type:alert, filter:severity:[HIGH]}`) runs `open_case`.
3. `modules/Playbooks/Actions.php:207 a_open_case()` calls `Cases\Manager::create()` **unconditionally — no "case already open for this alert" guard** → a brand-new case per hit.

Detection / threshold / correlation / dedup themselves are fine for **alerts**; the flood is the **non-idempotent auto-case playbook firing per hit**.

- Genuine attacks? **Yes.** · Duplicates? **Yes — duplicate cases.** · Misconfiguration? **Yes — non-idempotent playbook.** · Testing? Partly (owner self-tests inflate counts). · One IP or many? **Many** (e.g. jobify brute-force = 5 IPs; dominant `2401:4900:978a:305c:…` = 47 events → 1 alert hit_count 48).

---

## PHASE 5 — SQLi / COMMAND INJECTION

**Command Injection: 0** — no `cmd.*` events in the DB. Nothing to review.

**SQLi: 6 alerts (real).** Representative evidence:
| Alert | Tenant | IP | URL | Detection rule | Blocked? |
|---|---|---|---|---|---|
| 01KVCRZJ2DD34AFB81H9F4XBTT | Siliconminds | 223.233.87.246 | POST /signup.php | sqli.comment | **YES (active)** |
| 01KVAGAJ70WY1DGWVP521DN3GZ | Siliconminds | 223.233.81.129 | POST /signup.php | sqli.comment | YES (expired) |
| 01KV5D02HG08GT8GV45J6RSMXZ | Siliconminds | 2409:40f0:500d:e21e:8000:: | /login.php | sqli.tautology | No |
| 01KVA1YKPPXF4F4JMZ02WY5XYB | Siliconminds | 2401:4900:cbdb:a8a2:… | /save-activity.php | sqli | No (/64 was blocked then unblocked) |
| 01KV0B62G4V20MJ11PM30AB3XX | jobifypl | 2401:4900:889d:1f89:… | /auth/getUser.php?id=1 UNION SELECT 1,2,3 | sqli.union | No |
| 01KTZY20P9D3PJA5CY557C1HGJ | jobifypl | 2409:40f0:410f:e9f8:… | /advertise/ContactSend.php | sqli | No (closed) |

All **real attacks, true positives, distinct alerts** (not duplicates). Only the two IPv4 `/signup.php` attackers are currently/recently blocked.

---

## PHASE 6 — PIPELINE TRACE (alert 01KVCRZJ2DD34AFB81H9F4XBTT — the active block)

| Stage | Evidence | Status |
|---|---|---|
| Attack | POST `/signup.php`, IP 223.233.87.246, user `ajaykumarnakka0786@gmail.com`, 06-18 07:08:59 | ✅ |
| Event | events row, action `sqli.comment`, outcome failure (http_status 0 — sensor pre-response) | ✅ |
| Detection | `01KT1E0EH3FHZ8SGFQ88837AFR` SQL Injection (HIGH) | ✅ |
| Alert | created 07:08:59, hit_count 3, first→last 07:08:59→07:30:33 | ✅ |
| Correlation | `correlation_id = NULL`; `correlations` table absent | ❌ MISSING |
| Case | `01KVCT80BA7VAS59ACEKBPJNQQ` (Auto:) — plus duplicate auto-cases on each hit | ⚠️ DUP |
| Notification | dispatched (notif row "SQL Injection Detected" 06-18 07:08:59, unread) | ✅ |
| Blocklist | admin blocked 06-18 07:10:20 → row 223.233.87.246 ttl 24h | ✅ |
| Sensor enforce | feed serves it; **403 only if client runs v3.4** — NOT VERIFIED on client; not recordable in SOC DB | ⚠️ |

**Delays:** ~81 s attack→block (manual). **Drops:** correlation stage. **Duplicates:** cases. **Missing:** response-status feedback (sensor sends `http_status:0`, so the SOC cannot confirm the 403 — only the client's `blocklist_hits.log` can).

---

## PHASE 7 — ENTERPRISE RECOMMENDATIONS

**Broken**
- Deployed sensor **v3.3 exact-match** can't enforce /64 or CIDR → rotating IPv6 keeps getting 200. **Deploy v3.4.**
- **Case flooding** — non-idempotent `a_open_case` firing per hit (Actions.php:207 + Engine.php:226).
- **Correlation not persisted** (no `correlations` table; `correlation_id` always NULL).

**Partially working**
- Block IP: server-side correct (tenant scope + IPv6→/64) but blocks **only the first IP**; `entities` frozen at first attacker (Manager.php:37-42).
- Alert dedup: works but **title-only** (IP `dedupKey` is dead code); merges distinct attackers and hides their IPs.
- Campaigns: tables exist, **never populated**.

**Fully working**
- Event ingestion, detection rules (real TPs), tenant isolation, blocklist feed/TTL, **notification dedup** (5 rows, `cnt`), threat-intel IOC feeds.

**Improve / Automate**
1. **Deploy sensor v3.4** to both clients (set per-client key) — single highest-impact fix.
2. **Block ALL attacker IPs** action: distinct `src_ip` from alert's `event_ids`, each IPv6→/64. + optional **auto-SOAR block** for HIGH/CRITICAL SQLi/cmdi.
3. **Idempotent auto-case**: guard `a_open_case` (one open case per alert) and/or trigger playbooks **only on new-alert creation**, not on dedup hits.
4. **Update `entities` on dedup merge** (union IPs) so multi-attacker IPs are visible/blockable; or switch dedup to **entity-aware** key.
5. **Persist correlation** (create `correlations` + populate `correlation_id`) and **populate campaigns** for campaign-wide blocking.
6. **Auth brute-force noise**: aggregate per /64, raise case only on threshold, suppress owner self-test source.
7. **Block-confirmation feedback**: ingest the sensor `blocklist_hits.log` (or have the sensor emit a `block.enforced` event) so the SOC can prove 403s.
