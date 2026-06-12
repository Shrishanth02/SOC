# Spectranox SOC — Product Walkthrough (Task 11)

_Spectranox Security Operations · 2026-06-12_

A module-by-module guide to the platform: what each surface is for, how it works,
where its data comes from, the analyst/manager/MSSP workflow, expected output,
empty vs. healthy states, dependencies, shared-hosting limits, VPS advantages,
SOC use cases, and example investigations.

> **Platform-wide context.** Every module is **multi-tenant** (`tenant_id`-scoped),
> RBAC-gated, and writes to the **HMAC-chained audit log**. The continuous
> analytics (Correlation, UEBA, intel feeds, retention) run in `cli/worker.php`,
> driven by a 1-minute cron. On shared hosting (Hostinger), workers are
> **self-budgeted single-pass** jobs; brokered queues/search (Redis/Kafka/
> OpenSearch) are VPS upgrades.

---

## 1. Dashboard (`/dashboard`, `/dashboards`)
- **Purpose:** at-a-glance SOC posture — open alerts, events ingested, top
  attacker IPs, ATT&CK heatmap, cases closed.
- **How it works:** reads precomputed KPI rollups (`*_24h`, `*_30d`) + summary
  queries, tenant-scoped.
- **Data sources:** `events`, `alerts`, `cases`, detection hits.
- **Processing flow:** page loads → `GET /api/v1/dashboard*` → render cards/trends.
- **Workflow:** *Analyst* triages from "Open alerts"; *Manager* watches trend/SLA;
  *MSSP* switches tenant context to compare clients.
- **Expected output:** counters, 30-day event trend bars, ATT&CK heatmap.
- **Empty state:** zeros + flat trend when no events (fresh deploy / stalled
  ingestion). **Healthy:** non-zero counters, moving trend, recent timestamps.
- **Dependencies:** event ingestion; correlation for some widgets.
- **Shared-hosting limits:** fixed 24h/30d windows (rollup-backed). **VPS:**
  custom-window dashboards over OpenSearch aggregations.
- **SOC use case:** shift handover snapshot.
- **Example:** spike in "Events (24h)" + new top attacker IP → pivot to Hunt.

## 2. Fleet (`/fleet`)
- **Purpose:** multi-host/agent overview — which hosts are under attack, event
  volume per host.
- **Data sources:** assets/agents + per-host event counts.
- **Empty state:** "no hosts" until agents/assets exist. **Healthy:** per-host
  cards with 24h events and "under attack" badges.
- **VPS:** real-time fleet telemetry vs. polled batches.
- **Use case:** identify the noisiest/most-targeted host quickly.

## 3. Security Events (`/security`)
- **Purpose:** raw authentication/security event stream with risk + outcome.
- **Data sources:** `events` (authentication category), risk scoring.
- **Workflow:** *Analyst* reviews failed-login bursts, risky sign-ins.
- **Empty state:** no events listed; **Healthy:** chronological events with
  success/failure/denied outcomes.
- **Use case:** brute-force / impossible-travel triage feeder into UEBA.

## 4. Alerts (`/alerts`, `/alerts/{id}`)
- **Purpose:** the analyst triage queue — detections that fired become alerts.
- **How it works:** list with severity/status/tenant filters + three row actions:
  **Acknowledge** (`POST …/ack` → open→triaged, stamps acknowledged_at/by),
  **Block IP** (records src_ip as an IOC), **Create case** (`{from_alert}` →
  links alert, redirects to the case).
- **Data sources:** `alerts`, `iocs`, `cases`, `audit_log`.
- **Processing flow:** detection/correlation raises alert → analyst acks →
  triaged → (optional) containment + case → close.
- **Workflow:** *Analyst* works the queue; *Manager* tracks SLA/breaches; *MSSP*
  filters by tenant.
- **Expected output:** counters move on ack (open−1, active+1); audit event
  `alert.acknowledged`.
- **Empty state:** "no alerts"; **Healthy:** triageable rows, SLA timers.
- **Shared-hosting limits:** SLA sweep runs in the worker (needs cron). **VPS:**
  real-time push + faster bulk actions.
- **Use case / example:** CRITICAL "SQLi" alert → ack → Block IP → Create case →
  investigate in the case timeline. (See `docs/ALERT_ACTION_AUDIT.md`.)

## 5. Cases (`/cases`, `/cases/{id}`)
- **Purpose:** incident container — link alerts/IOCs/evidence, assign, track to
  closure.
- **How it works:** create (manual or from alert), set status/priority/assignee,
  link related alerts, attach notes/evidence, timeline.
- **Data sources:** `cases`, `case_links`, `alerts`, evidence store.
- **Workflow:** *Analyst* investigates + documents; *Manager* assigns/reviews;
  *MSSP* reports per-client incidents.
- **Empty state:** "no cases"; **Healthy:** cases with linked alerts and an
  activity timeline.
- **VPS:** larger evidence uploads, faster timelines.
- **Example:** correlate 4 alerts from one attacker into a single intrusion case.

## 6. Detection Engine (`/detections`, `/detections/coverage`, `/detections/new`)
- **Purpose:** the Sigma-style rule library that turns events into alerts.
- **How it works:** rules in `detections` (status: production/shadow/draft/
  retired; logsource-gated). Per-event engine evaluates rules; coverage view maps
  rules to ATT&CK; editor creates/tests/edits rules (24h test). MITRE
  tactic/technique arrays render as readable labels (e.g. "Credential Access",
  "T1110").
- **Data sources:** `events`, `detections`, hit rollups (`hits_24h`/`hits_7d`).
- **Workflow:** *Engineer* authors/tunes rules; *Analyst* reads hit counts;
  *Manager* tracks coverage %.
- **Empty/Healthy:** healthy = production rules with non-zero hits and recent
  "last triggered". Shadowed duplicates suppress noise (see
  `docs/NOISE_REDUCTION_REPORT.md`).
- **Shared-hosting limits:** per-event evaluation at ingest; heavy backtesting is
  bounded. **VPS:** continuous large-scale backtesting/replay.
- **Example:** author a Sigma rule for `action:sqli*`, Test (24h), promote to
  production.

## 7. Correlation (`/correlation`)
- **Purpose:** multi-stage attack-chain detection across events/alerts (beyond
  single-event rules).
- **How it works:** `Modules\Detection\Correlation` runs in the worker, matching
  hardcoded multi-stage PATTERNS to build `attack_chains` and graph relations.
- **Data sources:** `events`, `alerts`, `attack_chains`, `entity_relationships`.
- **Workflow:** *Analyst* reviews chains (recon→exploit→C2→exfil); *Manager*
  sees campaign-level picture.
- **Empty state:** "No attack chains" — **currently expected**: the worker is
  unscheduled and events are stale (see `docs/PLATFORM_HEALTH_REVIEW.md`).
  **Healthy:** ranked chains with stages and involved entities.
- **Dependencies:** **cron-driven worker** + fresh in-window events.
- **VPS:** graph DB + continuous correlation at scale.
- **Validation status:** **BLOCKED on cron + ingestion** (code path runs clean).

## 8. UEBA (`/ueba`)
- **Purpose:** behavioral analytics — baseline users/hosts/IPs, score anomalies,
  peer-group outliers, account-takeover signals.
- **How it works:** `UEBA\Baseline`/`BehaviorScorer`/`PeerGroup` in the worker
  build `ueba_baselines` and write `ueba_entity_scores`.
- **Data sources:** `events`, baselines, peer groups.
- **Workflow:** *Analyst* investigates high-risk entities; *Manager* watches
  insider-risk trend.
- **Empty state:** "No entity scores" — **currently expected** (worker
  unscheduled; baselines need days of activity). **Healthy:** entities with risk
  scores + peer deviation.
- **Dependencies:** **cron-driven worker**, sustained activity history.
- **Validation status:** **BLOCKED on cron + ingestion** (code path runs clean).

## 9. Threat Hunting (`/hunt`)
- **Purpose:** interactive search/pivot across events — KQL, Sigma, IOC, Timeline,
  ATT&CK, Entity modes, with AI-assisted query generation.
- **How it works:** `POST /api/v1/hunt` over `events`, time-bounded by the
  standardized selector (1h→180d + **Custom Range**; see
  `docs/TIME_RANGE_STANDARDIZATION.md`), tenant-scoped, capped to 365d/scan cap.
- **Workflow:** *Analyst/Threat-hunter* pivots from an indicator to a timeline.
- **Empty/Healthy:** healthy = result rows for a valid query; empty = no in-window
  matches.
- **Shared-hosting limits:** MySQL scan cap. **VPS:** OpenSearch full-text speed.
- **Example:** Timeline mode on `106.222.*` → reconstruct the attacker's session;
  "Ask AI" to draft a query (requires `ANTHROPIC_API_KEY`).

## 10. Threat Intelligence (`/intel`)
- **Purpose:** IOC management + feed ingestion (IP/domain/url/hash) feeding the
  IOC matcher.
- **How it works:** IOCs in `iocs`; the matcher raises an alert when a known IOC
  recurs; feeds import on the worker (`Intel\FeedRunner`).
- **Workflow:** *Analyst* adds/blocks IOCs (also from the Alerts "Block IP"
  button); *Manager* curates feeds.
- **Empty/Healthy:** healthy = IOC list + enabled feeds with counts.
- **Dependencies:** worker for feed imports.
- **VPS:** high-volume commercial feeds, frequent refresh.
- **Example:** block a malicious IP → matcher auto-alerts on its next appearance.

## 11. SOAR / Playbooks (`/playbooks`)
- **Purpose:** automation — manual or on-alert playbooks that run response actions.
- **How it works:** `Modules\Playbooks\Engine` executes triggers/actions in the
  worker; builder defines trigger type + action steps.
- **Workflow:** *Engineer* builds playbooks; *Analyst* runs them on an alert.
- **Empty/Healthy:** healthy = defined playbooks with run history.
- **Dependencies:** worker for scheduled/triggered runs.
- **VPS:** richer integrations, parallel executions.
- **Example:** "On CRITICAL alert → enrich IP + isolate host + open case."

## 12. Endpoint / EDR (`/endpoints`)
- See `docs/ENDPOINT_REVIEW.md`. Manage EDR-agent hosts: isolate, release,
  collect artifacts, queue commands. **Empty (current):** no agents installed —
  expected onboarding state. **Healthy:** online agents, working isolate/collect.

## 13. Security Data Lake (`/datalake`)
- See `docs/DATALAKE_REVIEW.md`. Free-text/`field:value` search over `events`.
  **Backend = MySQL fallback (expected)**; OpenSearch is a VPS upgrade. New
  pre-search + no-match guidance states added.

## 14. Attack Surface (`/attack-surface`)
- See `docs/ATTACK_SURFACE_GUIDE.md`. External assets, open ports, vulns, exposure
  scoring. **Empty (current):** no external assets imported — run Nmap/Shodan/
  Censys. **Healthy:** scored surface map + vuln rollups.

## 15. Asset Inventory (`/assets`)
- **Purpose:** the system-of-record for hosts/assets feeding Endpoint, ASM, and
  the Network graph.
- **Data sources:** `assets` (+ ports/vulns/agents).
- **Workflow:** *Analyst* looks up an asset's context during an incident.
- **Empty/Healthy:** healthy = inventoried assets with metadata.
- **Example:** confirm whether an alerting host is a crown-jewel server.

## 16. Network Graph / Threat Map (`/network`, `/geomap`)
- **Purpose:** visualize attacker-IP → site connections (graph) and geographic
  origin (map).
- **How it works:** `GET /api/v1/assets?graph=1` (now with standardized window +
  **Custom Range**); geo via `api/v1/geo.php` (30-day window). Malicious nodes
  flagged by HIGH/CRITICAL event counts; de-overlapped markers on a world SVG.
- **Empty/Healthy:** healthy = nodes/edges for active attackers; map dots for
  locatable public IPs (private IPs aren't geolocatable).
- **VPS:** live streaming graph, richer geo enrichment.
- **Example:** cluster of one /24 hammering the site → block at IOC level.

## 17. Compliance (`/compliance`)
- **Purpose:** framework posture (e.g., control coverage scores) + exportable
  evidence via the Reports PDF.
- **Data sources:** detection coverage, controls mapping, audit evidence.
- **Workflow:** *Manager/Compliance* reviews scores; exports for auditors.
- **Empty/Healthy:** healthy = non-trivial scores once detections/controls are
  populated; low scores on a fresh tenant are expected.
- **Example:** produce a control-coverage report for a client audit.

## 18. Audit Log (`/admin/audit`)
- **Purpose:** tamper-evident record of every privileged action (HMAC chain).
- **How it works:** `GET /api/v1/admin/audit` with standardized time range
  (window/from/to) + chain verification + CSV export. **Healthy now** (205 rows,
  freshest today).
- **Workflow:** *Manager/Auditor* verifies the chain, exports evidence.
- **Example:** prove who acknowledged/closed an alert and when.

## 19. MSSP / Tenants (`/admin/tenants`)
- **Purpose:** multi-client management — per-tenant isolation, tiers, white-label
  branding (`brand.product_name` overrides the default "Spectranox" /
  "Security Operations" tagline; see `docs/BRANDING_UPDATE.md`).
- **Workflow:** *MSSP admin* provisions tenants, sets tiers, switches context.
- **Empty/Healthy:** healthy = multiple tenants with isolated data.
- **VPS:** more tenants, heavier per-tenant analytics.
- **Example:** onboard a new client tenant with its own branding.

## 20. AI Copilot (`/ai`)
- **Purpose:** natural-language SOC assistant — summarize alerts/cases, draft hunt
  queries, explain detections.
- **How it works:** calls the Anthropic API; **requires `ANTHROPIC_API_KEY`** in
  `.env` (currently unset → AI features return a clear "set API key" message
  rather than failing silently).
- **Empty/Healthy:** healthy once the key is set. **Dependency:** API key + egress.
- **VPS:** higher rate limits / background batch summarization.
- **Example:** "Summarize the top 5 open alerts" → drafted triage notes.

## 21. Reports (`/reports`)
- **Purpose:** PDF/exec reporting (period: 7d/30d/quarter/year) branded with the
  product name.
- **How it works:** server-side PDF (`new Pdf('Spectranox', …)`), tenant-scoped.
- **Workflow:** *Manager/MSSP* generates client/board reports.
- **Empty/Healthy:** healthy = populated metrics; sparse on a fresh tenant.
- **Example:** monthly client report bundle.

## 22. ATT&CK Matrix (`/attack`)
- **Purpose:** MITRE ATT&CK coverage/observed-technique heatmap.
- **Data sources:** detection technique mappings + observed event techniques.
- **Workflow:** *Engineer* spots coverage gaps; *Analyst* sees what's being seen.
- **Empty/Healthy:** healthy = highlighted tactics/techniques with hits.
- **Example:** identify an uncovered technique and author a detection for it.

## 23. Admin — Users / Settings / API Keys / Login History (`/admin/*`)
- **Users:** RBAC role management (analyst/responder/engineer/admin/super_admin).
- **Settings:** tenant config (timezone, auto-case threshold, etc.).
- **API Keys:** issue keys for sensors/EDR agents/integrations (per tenant).
- **Login History:** authentication audit for accounts.
- **Workflow:** *Admin* manages access; *MSSP* scopes keys per client.
- **Example:** create an API key → deploy the EDR agent/web sensor with it.

---

## Cross-cutting: what "healthy" looks like once cron + ingestion resume
1. `worker.log`/`queue.log` grow every minute; `job_queue` cycles.
2. `attack_chains` and `ueba_entity_scores` begin populating.
3. Dashboard counters/trends move; Hunt returns in-window results.
4. SLA sweep ages alerts; intel feeds import on schedule.

The **single owner action** that unlocks the analytics modules is scheduling the
worker cron (see `docs/PLATFORM_HEALTH_REVIEW.md` / `docs/OPERATIONAL_STATUS.md`).

## Mandatory artifacts
- **Impact Analysis:** onboarding/reference doc; no runtime change.
- **Compatibility Report:** documentation only — fully compatible.
- **Regression Risk:** none.
- **Migration Notes:** none.
- **Rollback:** delete `docs/PRODUCT_WALKTHROUGH.md`.
