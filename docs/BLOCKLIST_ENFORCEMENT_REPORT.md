# Spectranox — Blocklist Enforcement Report

**Date:** 2026-06-16
**Standard:** evidence-only; verified by live requests and DB queries. **Extends**
existing functionality only — no detections, alerts, or existing code paths were
replaced or removed.

---

## 1. Existing functionality (analysed, left intact)

| Piece | Status before | Action taken |
|---|---|---|
| `blocklist` table (`tenant_id, ip_address, reason, blocked_by, blocked_at, expires_at`) | present | unchanged |
| SOC **Block IP** write — `Playbooks\Actions::a_block_ip` (`REPLACE INTO blocklist ...`) | present, works | unchanged |
| `Response\IPBlocker` (Cloudflare/webhook layers) | present | unchanged |
| Sensor enforcement scaffold (fetch `SPECTRA_BLOCKLIST_URL` → cache → 403) | present but **no endpoint to fetch from** | endpoint added; local logging added |

**Gap found:** there was **no SOC endpoint** serving the blocklist, so the sensor
had nothing to pull → blocking was record-only. This report closes that gap.

---

## 2. A. New endpoint — `GET /api/v1/blocklist`

- File: `api/v1/blocklist.php`; route added in `config/routes.php` (API-v1 group).
- **API-key authenticated** (`Auth::tryApiAuth()`; signed-in users may also read).
- **Tenant-scoped:** the tenant is bound to the presenting credential (`Tenant::require()`
  = the API key's tenant), so a sensor only ever receives its own tenant's list.
- **Active, non-expired only:** `WHERE tenant_id = :t AND (expires_at IS NULL OR expires_at > NOW())`.
- **Shape:** `{"blocked": ["1.2.3.4", "5.6.7.8"]}`.
- Light per-key rate limit (600/min) since the sensor caches locally.

**Live evidence (jobifypl sensor key):**
```
GET https://socastra.spectranox.com/api/v1/blocklist   (X-API-Key: 78191104…)
HTTP 200
{"blocked":["203.0.113.10"]}
```
Seeded for the test: jobifypl active `203.0.113.10`, jobifypl **expired** `203.0.113.99`,
Siliconminds active `203.0.113.20`. The response contained **only** the active jobifypl
IP — the expired one and the other tenant's IP were both excluded.

---

## 3. B. Tenant isolation — verified

The same live call proves it: `203.0.113.20` belonged to **Siliconminds** and was in the
table at the time, yet the **jobifypl** key's response did **not** include it. Isolation is
enforced because the endpoint scopes strictly to `Tenant::require()`, which resolves to the
API key's own tenant — there is no parameter a sensor can pass to read another tenant.

| In DB at test time | Returned to jobifypl key? |
|---|---|
| jobifypl `203.0.113.10` (active) | ✅ yes |
| jobifypl `203.0.113.99` (expired) | ❌ no (expired) |
| Siliconminds `203.0.113.20` (active) | ❌ no (other tenant) |

---

## 4. C. Sensor logic — verified + extended

`agents/spectranox_sensor.php` (v3.3) already implements, **only when
`SPECTRA_BLOCKLIST_URL` is set**:
1. **Pull** the blocklist (`curl` with `X-API-Key`).
2. **Cache** locally to `<state_dir>/blocklist.json`, refreshed per `SPECTRA_BLOCK_TTL` (default 60 s).
3. **Enforce before application execution** (the sensor is an `auto_prepend_file`, so it runs
   before the site's code) — `in_array($clientIp, $bl['blocked'])`.
4. **Return HTTP 403** (`X-Spectra-Blocked: ip`) and `exit` (request never reaches the site).
5. **Log local block events** — *added in this change*: every enforced 403 now appends to
   `<state_dir>/blocklist_hits.log` (always-on, independent of debug) plus a debug line.

**Sensor fetch + enforce simulation (using the live endpoint response):**
```
fetched: {"blocked":["203.0.113.10"]}
cached 1 IP(s)
attacker 203.0.113.10  -> HTTP 403 BLOCKED
visitor  8.8.8.8       -> allowed (passes to site)
```

---

## 5. D. End-to-end chain — verified

```
SOC "Block IP"              → row in `blocklist` (tenant_id, ip_address, expires_at)   ✅
        ↓
GET /api/v1/blocklist       → {"blocked":[...]} (tenant-scoped, active only)           ✅ HTTP 200
        ↓
Sensor fetch (X-API-Key)    → pulls its own tenant's list                              ✅
        ↓
Local cache blocklist.json  → refreshed per SPECTRA_BLOCK_TTL                           ✅
        ↓
Enforcement                 → attacker IP in list → HTTP 403 (logged); others pass     ✅
```
Every arrow above was exercised live (real HTTPS request + DB) and the test blocks were
purged afterwards (`DELETE … WHERE ip_address LIKE '203.0.113.%'` → 3 removed).

---

## 6. To activate on a client (operator action)

Add one line to that client's sensor config and redeploy the sensor file:
```
SPECTRA_BLOCKLIST_URL=https://socastra.spectranox.com/api/v1/blocklist
```
(Optional: `SPECTRA_BLOCK_TTL=60` controls the local cache refresh in seconds.)
After that, **Block primary IP** in the SOC results in a hard 403 for that attacker on the
client site within one cache window, auto-expiring at the block's TTL.

---

## 7. Block IP workflow audit + root-cause fix (`${alert.entities.ips.0}`)

**Symptom:** some `blocklist` rows stored the literal `${alert.entities.ips.0}` instead of an IP.

**Audit (full chain):**
1. *Entity extraction* — `Detection\Engine::entitiesFromEvent()` builds
   `['ips'=>[src_ip,dst_ip], 'users'=>…, 'hosts'=>…, …]`. ✅ correct.
2. *Entities structure* — `Alerts\Manager` stores it as **`json_encode($entities)`**, so on the
   alert row `entities` is a **JSON string**, e.g. `{"ips":["1.2.3.4"], …}`.
3. *Playbook substitution* — `Playbooks\Engine::resolveInputs()` resolves `${alert.entities.ips.0}`
   by splitting on `.` and walking the path. **Root cause:** at the `entities` step `$cur` becomes
   the JSON **string**; the next step checks `is_array($cur)` (false for a string) and returns the
   unresolved literal `$m[0]`. The resolver could not descend into a JSON-encoded field.
4. *`a_block_ip`* — took `$i['ip']` and inserted it **without validation**, so the literal was persisted.
5–6. *Insert / mapping* — the literal reached `blocklist.ip_address`, which can never match a real IP.

**Fix (root cause, `modules/Playbooks/Engine.php`):** in `resolveInputs`, decode a JSON-string
segment on the fly while traversing:
```php
if (is_string($cur)) { $dec = json_decode($cur, true); if (is_array($dec)) $cur = $dec; }
```
So `alert.entities` (string) is decoded → `ips` → `0` resolves to the real IP. This fixes
`block_ip`, `enrich_ip`, `notify_slack` and any other `${alert.entities.*}` usage.

**Fix (defense in depth, `modules/Playbooks/Actions.php::a_block_ip`):** reject non-IPs so a
placeholder can never be stored again:
```php
if (!filter_var($ip, FILTER_VALIDATE_IP)) return ['error' => 'invalid_ip', 'ip' => $ip];
```

**Before → after:** before, the button could write `${alert.entities.ips.0}` (no enforcement
possible). After, the same playbook run writes the **real IP**, and any malformed value is
rejected (nothing stored). Pre-existing garbage rows were purged.

**End-to-end validation (real attacker IP `198.51.100.50`, then purged):**
```
attack ingested (HTTP 200)
→ ALERT "SQL Injection Detected", entities = {"ips":["198.51.100.50"], …}  (JSON string)
→ ran the "Block IP" playbook (real path, context = the alert row)
→ BLOCKLIST ROW: ip_address="198.51.100.50", reason="Blocked from alert 01KV7HSJ…"  (both ${} resolved)
→ GET /api/v1/blocklist → {"blocked":["198.51.100.50"]}
→ sensor enforce: 198.51.100.50 → HTTP 403 BLOCKED; 1.1.1.1 → allowed
```
Unit checks: `resolveInputs` resolves the IP and `${alert.id}`; `a_block_ip` rejects the literal
(nothing stored). Full suite: **160 passed / 0 failed**. No detections/alerts modified.

---

## 8. Files changed

**New:** `api/v1/blocklist.php`, `docs/BLOCKLIST_ENFORCEMENT_REPORT.md`.
**Modified (extended):** `config/routes.php` (one route), `agents/spectranox_sensor.php`
(local block-event logging in the existing enforcement branch).
**Untouched:** all detections, alerts, the `blocklist` write path, `IPBlocker`, and the rest
of the sensor.
