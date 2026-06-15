# SOC Quality Review

_Spectranox SOC · 2026-06-11 · operational-maturity & analyst-experience assessment_
_Scope: live tenant data (Jobifypl: 343 events, 15 alerts, 9 cases) + platform config._

**Headline:** the platform is feature-complete, but operationally it is in a
**"deployed but not yet operating"** state. Three signals dominate:
1. **No triage loop** — 15 open alerts, **0 acknowledged**, **8 SLA-breached**.
2. **Detection breadth without depth** — **34 of 36** production rules have
   **never fired** because the only live telemetry is the web sensor.
3. **Analytics dormant** — correlation, UEBA, and threat-intel produce **zero**
   output (worker cron not scheduled; no intel feeds configured).

None of these need new features — they need **tuning, activation, and a tighter
analyst workflow.** Prioritized actions are marked **[NOISE] / [ACCURACY] /
[WORKFLOW]**.

---

## 1. Alert quality — ⚠️ Needs calibration
**Observed:** 15 alerts = 1 CRITICAL + 14 HIGH. **Zero MEDIUM/LOW.** Everything
is HIGH → analysts cannot prioritize. Duplicate rules inflate volume (see §2).
**Actions**
- **[NOISE]** Calibrate severities so HIGH means "act now." Recon/scanner/bot
  findings → MEDIUM; brute-force *attempts* → MEDIUM, brute-force *success* →
  HIGH/CRITICAL. Today the catch-all "Web Sensor Attack (Uncategorized)" forces
  HIGH on everything.
- **[WORKFLOW]** Add an "oldest un-acknowledged alert" and "SLA at-risk" widget
  so the queue is worked, not just grown.

## 2. False-positive rate — ⚠️ Structural duplication
**Observed:** 5 attack classes each have **two** production rules that both fire
on the same event (`SQL Injection Detected` **+** `SQL Injection Pattern in HTTP
Request`; same for XSS, Path Traversal, Command Injection, Auth). Alert dedup is
keyed on **title**, so different titles bypass it → **2 alerts per attack**.
The catch-all rule fires on **every** sensor event, adding a 3rd alert.
`fp_rate` is not populated (no analyst-feedback loop).
**Actions**
- **[NOISE]** De-duplicate: keep one production rule per class; move the redundant
  "…Pattern in HTTP Request" rules to **`shadow`** (still evaluate + count, no
  alert), **or** dedup alerts by `(entity, mitre_technique)` instead of title.
  Expected **~50–70% fewer alerts**, zero telemetry loss.
- **[NOISE]** Downgrade the catch-all to MEDIUM (backstop, not primary).
- **[ACCURACY]** Wire a "Mark false positive" action on alerts → increments the
  rule's `fp_rate`; auto-suggest shadowing rules above an FP threshold.

## 3. Detection coverage — ⚠️ Breadth ≠ effective coverage
**Observed:** 36 production + 362 shadow rules, but **34/36 production rules have
never matched** — they target Windows/process/cloud telemetry the platform does
**not** currently ingest. Only **2 rules** (web/auth) actually fire on the live
data. This is "coverage on paper."
**Actions**
- **[ACCURACY]** On the Detections list + Coverage page, flag rules whose
  `log_source` has **no ingesting source** as "**no telemetry**" so analysts
  see *effective* vs *theoretical* coverage.
- **[ACCURACY]** Prioritize rules for the **active** surface (web + auth + the
  ingestion connectors actually in use). Park the rest in `shadow`.

## 4. ATT&CK coverage — 🟡 Good breadth, skewed depth
**Observed:** **24 distinct techniques** mapped in production — strong on
Initial Access (T1190), Credential Access (T1110), Execution (T1059). But
process/persistence/lateral techniques have rules **without a feeding source**.
**Actions**
- **[ACCURACY]** Make the ATT&CK heatmap distinguish **"rule exists"** (amber)
  from **"rule firing on real data"** (green). Today it over-reports green.

## 5. Correlation effectiveness — 🔴 Dormant
**Observed:** `attack_chains=0, campaigns=0, threat_actors=0`. The brute-force /
DoS / kill-chain patterns are correct but run **only in the worker**, which is
**not scheduled** (see Operational Activation). The real, repeated brute force
from `106.222.231.180` (143 events) is **not** being correlated into a chain.
**Actions**
- **[WORKFLOW]** Schedule the worker cron (already documented). Then validate
  that the live brute force raises a correlation alert + an attack chain.

## 6. UEBA effectiveness — 🔴 Dormant + limited by telemetry
**Observed:** `ueba_baselines=0, ueba_entity_scores=0, peer_groups=0`. No
baselines have ever been built (needs the worker). Also, with **web-only**
telemetry (no auth-success/user/host activity), UEBA's user/host behavioral
value is inherently limited.
**Actions**
- **[WORKFLOW]** Run baseline rebuild via the worker; set expectations — UEBA
  becomes valuable once endpoint/auth/identity logs are ingested.

## 7. Threat-Intel enrichment — 🔴 Configured but empty
**Observed:** `intel_feeds=0, iocs=1 (0 enriched), intel_enrichment_cache=0`.
VirusTotal/OTX/AbuseIPDB integrations exist but **no feeds are configured** and
**no alert IPs are auto-enriched**. The 3 known attacker IPs have **no
reputation/context** attached.
**Actions**
- **[ACCURACY]** Add 1–2 free feeds (abuse.ch Feodo/URLhaus, AlienVault OTX) and
  enable on-alert IP enrichment so analysts see reputation + first-seen inline.

## 8. Dashboard usefulness — 🟡 Good, needs operational widgets
**Observed:** strong real-time breadth (live stream, risk score, ATT&CK, threat
map — *map render bug fixed this session*). Missing the metrics that drive a
shift.
**Actions**
- **[WORKFLOW]** Surface: **oldest un-acked alert**, **open by severity**,
  **SLA breaches**, **top-firing rules (24h)**, **MTTD/MTTR** (once triage loop
  is active). These turn the dashboard from "pretty" into "actionable."

## 9. MSSP usability — 🟡 Works; tidy the tenant view
**Observed:** 2 tenants (1 real + 1 `testing` sample), fleet console + per-tenant
isolation functional.
**Actions**
- **[WORKFLOW]** Hide/clearly-flag empty sample tenants in the fleet view; add a
  one-line per-tenant summary (open alerts · SLA · last event) for at-a-glance
  triage across clients.

## 10. Executive reporting — 🟡 Capable; needs cadence + trends
**Observed:** Reports module generates PDF/XLSX with an executive summary; data
exists. No scheduled cadence, no period-over-period trend, no MTTD/MTTR (blocked
on the triage loop).
**Actions**
- **[WORKFLOW]** Enable scheduled (weekly) emailed exec reports once the cron is
  live; add trend deltas vs prior period.

---

## Prioritized action plan (no new features)

### P0 — Reduce alert noise (this week)
1. **[NOISE]** De-duplicate the 5 overlapping rule pairs (shadow the redundant
   "…Pattern" rules) → halve alert volume immediately.
2. **[NOISE]** Catch-all "Uncategorized" → MEDIUM; alert only on MEDIUM+.
3. **[NOISE]** Re-tier recon/bot/scanner findings to MEDIUM.

### P1 — Activate the triage loop & analytics
4. **[WORKFLOW]** Schedule the worker + queue cron → correlation, UEBA, SLA
   sweeps, intel feeds start producing. (8 SLA breaches are currently unworked.)
5. **[WORKFLOW]** Work the queue: acknowledge/close the 15 open alerts; the Ack
   button + SLA timers already exist.

### P2 — Increase detection accuracy
6. **[ACCURACY]** Flag "no-telemetry" rules; focus production set on the active
   surface; promote high-value shadow rules that actually match.
7. **[ACCURACY]** Add FP feedback → `fp_rate` → auto-tune.
8. **[ACCURACY]** Configure 1–2 intel feeds + on-alert IP enrichment.

### P3 — Analyst experience polish
9. **[WORKFLOW]** Dashboard operational widgets (oldest un-acked, SLA, top rules,
   MTTD/MTTR); per-tenant MSSP summaries; scheduled exec reports.

**Net:** these are tuning + activation + workflow changes — no architecture, no
new modules. They move Spectranox from "feature-complete" to "operationally
mature": fewer, sharper alerts; analytics that actually run; and a dashboard a
shift can work from.

---

### Maturity scorecard
| Area | Now | After P0–P2 |
|---|---|---|
| Alert noise | High (dupes, all-HIGH) | Low |
| Detection accuracy | 2/36 firing | Focused on live surface |
| Correlation/UEBA/Intel | Dormant | Producing |
| Triage loop | None (0 acked) | Active (SLA-driven) |
| Analyst workflow | Pretty, not actionable | Queue-driven |
