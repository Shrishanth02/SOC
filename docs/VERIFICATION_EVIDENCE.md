# Spectranox — Verification Evidence

**Standard:** evidence-only. Every value is quoted from source/DB/runtime. Anything not present in code is marked **NOT IMPLEMENTED** or **NOT VERIFIED** — not estimated.
**Repo paths** are relative to `/home/u209569084/domains/socastra.spectranox.com/public_html`.
**Verified:** 2026-06-13. **Validation methods used:** source read (`grep -n`/`sed -n`), DB query (live), runtime (`Detection\Engine::processEvent` in a rolled-back transaction), HTTP round-trip (`POST /api/v1/events`).

---

# PHASE 1 — DoS / DDoS VERIFICATION

## 1. Detection Logic (where DoS is decided)

DoS detection is **application-layer only**, implemented in the client web sensor as a per-network request-rate counter. There is **no network-layer (L3/L4) DoS detection** in this codebase — **NOT IMPLEMENTED** (the platform is a PHP app, not an edge/transport device).

**Source:** `agents/spectranox_sensor.php`, "STATEFUL DETECTORS" block.

```
447  //  STATEFUL DETECTORS  —  rate / brute force / credential stuffing
449  $now = time();
450  $ipKey = hash('sha256', spectra_rate_key($clientIp));
452  // Global request rate per IP
453  $bucket = $SPECTRA['state_dir'] . "/r_$ipKey.dat";
454  $state = is_file($bucket) ? @json_decode(... $bucket) : null;
455  $state = is_array($state) ? $state : ['c' => 0, 'w' => $now];
456  if ($now - (int)$state['w'] > 60) $state = ['c' => 0, 'w' => $now];
457  $state['c']++;
458  @file_put_contents($bucket, json_encode($state), LOCK_EX);
459  if ($state['c'] > $SPECTRA['dos_per_min']) { $findings['abuse.dos'] = [7, 'T1498', 'rate', 'dos']; $score += 7; }
460  if ($state['c'] > $SPECTRA['dos_severe'])  { $findings['abuse.dos_severe'] = [10, 'T1498', 'rate', 'dos']; $score += 10; }
```

**Mechanism (verified):** a per-`ipKey` counter file in `sys_get_temp_dir()/spectra_state/r_<sha256(ipKey)>.dat`. The window is a **fixed 60-second tumbling window** — the counter resets to 0 whenever the stored window start is older than 60s (line 456). It is **not** a sliding window and **not** a token bucket.

## 2. Thresholds (file : line : value : purpose)

| Threshold | File | Line | Value (default) | Purpose |
|---|---|---|---|---|
| DoS — requests per 60s window | `agents/spectranox_sensor.php` | 57 | `SPECTRA_DOS_PER_MIN` = **100** | Fires `abuse.dos` (weight 7, MITRE T1498) when `count > 100` in 60s |
| DoS-severe — requests per 60s window | `agents/spectranox_sensor.php` | 58 | `SPECTRA_DOS_SEVERE` = **500** | Fires `abuse.dos_severe` (weight 10, T1498) when `count > 500` in 60s |
| Rate window length | `agents/spectranox_sensor.php` | 456 | **60 seconds** (literal `> 60`) | Counter reset interval (tumbling) |
| Sensor block threshold (WAF mode) | `agents/spectranox_sensor.php` | 55 | `SPECTRA_BLOCK_THRESHOLD` = **12** (score) | In `block` mode, returns HTTP 403 when accumulated score ≥ 12 (line 657) |
| Requests **per second** | — | — | **NOT IMPLEMENTED** | No per-second tracking exists |
| Requests **per hour** | — | — | **NOT IMPLEMENTED** | No per-hour tracking exists |
| **Burst** threshold | — | — | **NOT IMPLEMENTED** | No distinct burst metric; only the 60s count |
| **Cooldown** period | — | — | **NOT IMPLEMENTED** (implicit) | No explicit cooldown; the window simply resets after 60s (line 456) |

> **Effective detection rate with current defaults:** the sensor raises `abuse.dos` when **more than 100 requests** arrive from one client network **within a 60-second window** (i.e. **>100 req/min**), and `abuse.dos_severe` at **>500 req/min**. Sub-100/min floods are **not** flagged by default. (Tunable via `SPECTRA_DOS_PER_MIN` / `SPECTRA_DOS_SEVERE`.)

## 3. Detection → Trigger → Correlation → Escalation → Case workflow

### 3.1 Sensor → SOC (trigger)
- The sensor only ships an event when there is ≥1 finding (else 1-in-200 benign heartbeat). **File:** `agents/spectranox_sensor.php:524-528` (severity map: `score>=18 CRITICAL`, `>=10 HIGH`, `>=5 MEDIUM`, else LOW) and `:644` (`spectra_post(...)`).
- A standalone `abuse.dos` finding = score 7 → sensor severity **MEDIUM**; `abuse.dos_severe` = score 10 → **HIGH**.
- Ship is an HTTPS `POST` to `SPECTRA_SOC_URL` with `X-API-Key`. **File:** `:591-623`.

### 3.2 SOC ingestion (trigger gate)
- **File:** `api/v1/events.php`. Auth required (`:14`), per-API-key ingest rate limit **6000 events / 60s** (`:23`, `RateLimit::hit("ingest:$keyId", 6000, 60)`), batch cap **1000** (`:37`), per-tenant daily quota (`:41`, guarded). Each event → `Engine::processEvent` (`:67`).

### 3.3 Detection (alert creation)
- Dedicated rule fires the named DoS alert. **File:** `data_detections/builtin/web_dos.yml` — `source: web_sensor` + `action|startswith: 'abuse.dos'`, **`level: high`**, tags `attack.impact`, `attack.t1498`, `attack.t1498.001`.
- Runtime-verified: `abuse.dos` → **1 alert** "Denial of Service / HTTP Request Flood"; the catch-all is excluded for `abuse.dos*` (`sensor_catchall.yml` `filter_dos`). Validation: `processEvent` in rolled-back transaction.

### 3.4 Correlation workflow
- **Event-stage** (`modules/Detection/Correlation.php`): pattern windows are **600s / 300s / 120s** (`:20,:30,:40`). **None of the 3 patterns is a DoS/rate pattern** → DoS does **not** participate in event-stage correlation. **NOT IMPLEMENTED for DoS.**
- **Alert-stage kill-chain** (`modules/Detection/KillChain.php`): window **48h** (`:42 WINDOW_HOURS = 48`). A DoS alert carries tactic *Impact* (T1498); it would only join a chain if other ordered tactics exist on the same pivot in 48h. A lone DoS does **not** form a chain. (Mechanism exists; no DoS-specific chaining.)

### 3.5 Escalation workflow
- After an alert is created, `Engine::processEvent` calls `PlaybookEngine::triggerForAlert($alert)`. **File:** `modules/Detection/Engine.php:227`.

### 3.6 Case-creation workflow — **KEY FINDING**
- The only **enabled, alert-triggered** playbook is **"Critical Alert Auto-Triage"** (`data_playbooks/builtin/critical_alert_triage.json`; DB `enabled=1`), whose trigger filter is `{ "severity": ["CRITICAL"] }` and which runs `open_case` (`Cases\Manager::create`, `modules/Playbooks/Actions.php:210`).
- The DoS rule is **`level: high`**, so DoS alerts are **HIGH, not CRITICAL** → the auto-triage playbook **does NOT fire** → **no case is auto-created and no automated response runs for DoS by default.** Verified: only this playbook is enabled + alert-triggered (DB query of `playbooks`).
- `Block IP`, `Isolate Compromised Host`, `Phishing URL Response` are `trigger: manual` and (except none) **disabled** by default → no automatic IP block on DoS. **NOT IMPLEMENTED (automatic).**

## 4. Tracking (what identity the rate counter keys on)

| Dimension | Implemented? | Evidence | Detail |
|---|---|---|---|
| **IP tracking** | ✅ | `spectranox_sensor.php:450,453` | Counter keyed on `hash('sha256', spectra_rate_key($clientIp))` |
| **IPv6 normalization** | ✅ | `:283-289` `spectra_rate_key()` | IPv6 collapsed to **/64** network; IPv4 used whole |
| **Proxy / X-Forwarded-For** | ✅ (guarded) | `:247-264` `spectra_client_ip()` | XFF / X-Real-IP honored **only if** the immediate peer (`REMOTE_ADDR`) is in `SPECTRA_TRUSTED_PROXIES` (line 257); otherwise `REMOTE_ADDR` is used |
| **Trusted-proxy default** | ✅ | `:63` | `SPECTRA_TRUSTED_PROXIES` default = **empty** → XFF is **NOT trusted by default** → keys on `REMOTE_ADDR` |
| **Tenant tracking** | ✅ (at SOC) | `api/v1/events.php` (`Tenant::require()`), `RateLimit` bucket `ingest:$keyId` (`:23`) | Tenant derived from the API key; ingest rate-limit is **per API key** |
| **API-key tracking** | ✅ (ingest RL) | `api/v1/events.php:22-23` | Ingest throttle keyed on `keyId` |
| **Session tracking (DoS)** | ❌ | — | **NOT IMPLEMENTED** — the DoS counter is per-IP-network, not per session |
| **User tracking (DoS)** | ❌ | — | **NOT IMPLEMENTED** — DoS is not keyed on user (brute-force/cred-stuffing is; see `:474`) |
| **CDN handling** | ⚠ partial | `:257` | Only as XFF via trusted-proxy allow-list; no CDN-specific header (e.g. `CF-Connecting-IP`) parsing — **NOT IMPLEMENTED** |
| **Load balancer handling** | ⚠ partial | `:247-264` | Same trusted-proxy XFF mechanism; no dedicated LB logic — **NOT VERIFIED beyond XFF** |

## 5. Validation — what the sensor can and cannot see

The sensor is a PHP `auto_prepend_file` agent. **It executes only when PHP executes for a request.** Verified control-flow in `agents/spectranox_sensor.php`:
- Early return if no API key (`:67`), if the request path is the sensor itself (`:70`), if the path is a **static asset** (`:73-74`, extensions list `:67` config), or a disabled path (`:77`).

| Scenario | Sensor sees it? | Evidence / reason |
|---|---|---|
| Traffic never reaches PHP (cache hit, static file, L3/L4 flood) | **NO** | Sensor is `auto_prepend_file`; if PHP isn't invoked, no code runs, no log line, no event |
| Static-asset flood (`.css/.js/.png/...`) | **NO** | `:73-74` returns before the rate counter (`:447`) |
| **Cloudflare** blocks/serves first | **NO** | Request terminated at the edge before origin PHP |
| **Nginx** blocks/rate-limits first (e.g. `limit_req`) | **NO** | Returned by the web server before PHP/FPM |
| **Apache / LiteSpeed** blocks/caches first | **NO** | Returned/served before PHP (LiteSpeed LSCache serves cached pages without PHP) |
| **ModSecurity / WAF** blocks first | **NO** | WAF returns 403 before the app; sensor never runs |
| App-layer flood that **reaches PHP** under the edge limit | **YES** | Counted at `:457`, fires at `:459/:460` |

**Runtime corroboration (live DB):** the production client `jobifypl` has **zero `abuse.dos*` events ever** while serving real traffic, and the most recent sensor events are IPv6 with rotating low-64 bits — consistent with (a) floods absorbed at the host edge/cache before PHP and (b) the pre-fix full-IP keying. (Validation method: `SELECT ... FROM events WHERE action LIKE 'abuse.dos%'`.)

## 6. Findings

### F-1 — DoS alerts do not auto-escalate to a case or response — **HIGH**
- **Severity:** High. **Impact:** A detected application-layer flood produces a HIGH alert that sits unworked unless an analyst sees it; no case, no auto-block, no notification by default. **Risk:** delayed response / missed availability incident. **Exploitability:** N/A (gap, not a vuln). **Evidence:** `web_dos.yml level: high` vs auto-triage filter `severity:["CRITICAL"]` (`critical_alert_triage.json`); DB shows it is the only enabled alert-triggered playbook.
- **Recommended action:** either raise `abuse.dos_severe`'s alert to CRITICAL (separate rule/level) so auto-triage fires, or add an `alert`-triggered playbook filtered on the DoS title/technique that opens a case + (optionally) blocks the IP + notifies.

### F-2 — Edge/cache blindness for volumetric DoS — **MEDIUM** (architectural)
- **Severity:** Medium. **Impact:** volumetric/cached/static floods are invisible to the sensor (Section 5). **Risk:** false sense of coverage if volumetric DoS is expected to be app-sensor-detected. **Exploitability:** an attacker flooding cached/static URLs or at L3/L4 generates no app-layer telemetry. **Evidence:** Section 5 control-flow + zero live `abuse.dos` events.
- **Recommended action:** treat volumetric/rate DoS as an **edge** control (Hostinger/LiteSpeed anti-DDoS, ideally Cloudflare in front for logs); document the sensor as app-layer + distributed-low-rate backstop only.

### F-3 — Fixed 60s tumbling window allows threshold straddling — **LOW**
- **Severity:** Low. **Impact:** a flood spread across a window boundary (e.g. 100 in the last 30s + 100 in the next 30s) may not exceed 100 within either 60s bucket. **Risk:** edge-case under-detection. **Exploitability:** low (timing-dependent). **Evidence:** `:456` tumbling reset.
- **Recommended action:** optional — switch to a sliding window or two half-buckets if precision matters; current behavior is acceptable for a coarse floor.

### F-4 — No per-second / per-hour / burst / cooldown metrics — **INFORMATIONAL**
- **Impact:** the requested per-second, per-hour, burst, and cooldown thresholds **do not exist** (Section 2). **Recommended action:** none required unless those granularities are a stated requirement; add additional counters if so.

### F-5 — Orphan test playbooks present in DB — **LOW (hygiene)**
- **Evidence:** DB `playbooks` contains **two** rows named `__approval_smoke__` (`enabled=1`, `trigger: manual`) — leftover from SOAR approval-gate testing.
- **Impact:** none functional (manual trigger, never auto-fires). **Risk:** clutter / confusion. **Recommended action:** delete both rows (`DELETE FROM playbooks WHERE name='__approval_smoke__'`). _Flagged for approval — not deleted in this verification pass._

---

## Direct answers to the operator's questions
- **"How many requests/min does it detect now?"** → **>100 requests per 60-second window** per client network = `abuse.dos` (MEDIUM at the sensor); **>500** = `abuse.dos_severe` (HIGH). Values at `spectranox_sensor.php:57-58`.
- **"Any issue leaving it as is?"** → No functional/correctness issue with the **detection logic**. The real gaps are operational: (1) DoS alerts don't auto-create a case/response (F-1), and (2) volumetric/edge floods are invisible by design (F-2). Detection of app-layer floods that reach PHP works at the documented thresholds.

_Phase 2 pending operator instruction._
