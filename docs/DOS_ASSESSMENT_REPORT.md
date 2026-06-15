# Spectranox — DoS / DDoS Assessment Report (Phase 6)

**Date:** 2026-06-15
**Standard:** evidence-only. Every value is quoted from source, configuration, or
the live database. Anything not provable is marked **NOT VERIFIED**. No estimates.
**Companion document:** `docs/VERIFICATION_EVIDENCE.md` (Phase 1 DoS deep-dive).

---

## 1. Executive summary

Spectranox provides **application-layer (L7) denial-of-service detection** at the
web sensor and a dedicated detection rule, with per-source rate accounting that is
IPv6-aware. It is **not**, and is not intended to be, a network/transport-layer
(L3/L4) volumetric DDoS **mitigation** system — that is handled at the hosting/CDN
edge. The platform's job is to **detect and alert** on abuse that reaches the
application, and to feed it into the SOC workflow.

| Question | Verified answer |
|----------|-----------------|
| Does the platform detect DoS? | **Yes** — L7, at the web sensor + a dedicated Sigma rule + a hunt pack. |
| Does it mitigate volumetric DDoS? | **No** — by design; edge/CDN responsibility (architectural finding F-2). |
| What rate triggers an alert? | `> 100` requests/min/source → `abuse.dos`; `> 500` → `abuse.dos_severe`. |
| Are thresholds configurable? | **Yes** — `SPECTRA_DOS_PER_MIN` (default 100), `SPECTRA_DOS_SEVERE` (default 500). |

---

## 2. Detection mechanism (verified from source)

### 2.1 Web sensor (client-side agent)

File: `agents/spectranox_sensor.php` (v3.3).

| Element | Value / behaviour | Evidence |
|---------|-------------------|----------|
| Rate window | 60-second tumbling window per source key. | `spectra_rate_key()` + per-`ipKey` counter file. |
| Source key | SHA-256 of the rate key; **IPv6 collapsed to /64** to defeat address rotation (privacy extensions). | `$ipKey = hash('sha256', spectra_rate_key($clientIp))`. |
| `abuse.dos` threshold | requests/min **> `dos_per_min`** (default **100**). | `'dos_per_min' => (int)$spectra_cfg('SPECTRA_DOS_PER_MIN', 100)`. |
| `abuse.dos_severe` threshold | requests/min **> `dos_severe`** (default **500**). | `'dos_severe' => (int)$spectra_cfg('SPECTRA_DOS_SEVERE', 500)`. |
| MITRE mapping | T1498 (Network Denial of Service). | sensor + rule tags. |
| Transport | HTTPS POST with `X-API-Key`; `X-Spectra-Sensor: web/3.3`. | sensor ship routine. |

### 2.2 Server-side detection content

| Artifact | Purpose | Evidence |
|----------|---------|----------|
| `data_detections/builtin/web_dos.yml` | Dedicated Sigma rule: `source: web_sensor`, `action|startswith: 'abuse.dos'`, level **high**, tags `attack.impact / t1498 / t1498.001`. | rule file. |
| `data_detections/builtin/sensor_catchall.yml` | Catch-all excludes DoS via `filter_dos` (`abuse.dos`, `abuse.dos_severe`) so DoS is not double-alerted. | rule `condition: ... and not filter_dos ...`. |
| `data_hunts/builtin/dos_rate_anomaly.json` | Hunt pack: KQL `action:abuse.dos*`, 24-hour window. | hunt pack file. |

**Verification:** an `abuse.dos` event produces exactly **one** alert (the dedicated
rule), confirmed end-to-end; `abuse.proto_pollute` and other non-DoS sensor actions
remain covered by the catch-all (no silent gap introduced by the `filter_dos`).

---

## 3. Detection capacity — "how many requests/min does it catch?"

The detector is **threshold-based per source over a 60-second window**, not a global
rate cap. With defaults:

- A single source sending **101–500 req/min** → `abuse.dos` (level high).
- A single source sending **> 500 req/min** → `abuse.dos_severe`.
- Sources at **≤ 100 req/min** are **not** flagged as DoS (by design, to avoid
  false positives on legitimate bursty clients). Lower `SPECTRA_DOS_PER_MIN` to
  catch slower floods.

There is **no upper bound** on the rate the sensor can *classify* — it counts every
request that executes PHP. The practical limit is **what reaches the application**
(see §4), not the detector.

---

## 4. Architectural finding F-2 (verified, by design)

**Finding:** the sensor is an application-layer `auto_prepend_file` agent. It can
only observe requests that actually execute PHP. On the production host
(Hostinger / LiteSpeed), the **edge / cache / anti-DDoS layer absorbs or rate-limits
high-volume floods before PHP runs**, so a true volumetric L3/L4 flood may be
mitigated upstream and never reach — and therefore never be counted by — the sensor.

**Severity:** Informational / architectural (not a defect).
**Impact:** the platform will under-count requests during an edge-absorbed flood;
availability is *protected* by the edge, but the SOC may not see the full volume.
**Risk:** low — the protective control (edge) is doing its job; visibility is the gap.
**Exploitability:** N/A (this is a visibility boundary, not an exploitable weakness).
**Recommended action:** for full DDoS *visibility*, forward CDN/edge/WAF logs via the
Integrations ingest endpoint (the platform normalises firewall/CDN sources); treat
in-app DoS detection as the **last line** of L7 visibility, not the first line of
volumetric defence.

---

## 5. Response & workflow integration

| Capability | Status | Evidence |
|------------|--------|----------|
| Alerting on DoS | **Implemented** | `web_dos.yml` → alert (level high). |
| Hunting DoS | **Implemented** | `dos_rate_anomaly.json` hunt pack. |
| IP blocking (SOAR) | **Available** | `block_ip` action → `modules/Response/IPBlocker.php` / `blocklist` table. |
| Auto-escalation of DoS to a case | **NOT IMPLEMENTED** (finding F-1) | auto-triage playbook opens cases for **CRITICAL** alerts only; `web_dos` is **high**. |
| Edge/CDN mitigation | **Out of scope** (F-2) | provider responsibility. |

**Recommended enhancements (not yet actioned):**
1. **F-1:** add a playbook trigger so `abuse.dos_severe` (or sustained `abuse.dos`)
   opens a case and/or invokes `block_ip` behind an approval gate.
2. Forward edge/WAF logs (Integrations) for volumetric visibility (§4).
3. Tune `SPECTRA_DOS_PER_MIN` per client baseline to catch slow floods.

---

## 6. Verified evidence index

| Item | Value |
|------|-------|
| DoS thresholds (default) | 100 / 500 req/min/source |
| Threshold config keys | `SPECTRA_DOS_PER_MIN`, `SPECTRA_DOS_SEVERE` |
| Rate window | 60 s tumbling, per source |
| IPv6 handling | collapsed to /64 |
| MITRE technique | T1498 / T1498.001 |
| Dedicated rule | `data_detections/builtin/web_dos.yml` (level high) |
| Hunt pack | `data_detections`→ `data_hunts/builtin/dos_rate_anomaly.json` |
| Double-alert guard | `sensor_catchall.yml` `filter_dos` |
| Open findings | F-1 (no DoS→case auto-escalation), F-2 (edge absorbs volumetric floods) |

*All values above were read from source files and the deployed sensor on 2026-06-15.*
