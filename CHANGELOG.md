# Changelog

All notable changes to Spectranox during the roadmap (`tasks.txt`) execution.
Format loosely follows Keep a Changelog. Dates are absolute.

## [Unreleased]

### 2026-06-13 — Enterprise SOC/XDR Upgrade
- **Analysis phase:** full codebase inventory (19 modules, 47 tables, 399 detections,
  156 routes). Generated `docs/GAP_ANALYSIS.md` (per-task current state for all 19 tasks)
  and `docs/COMPETITOR_ANALYSIS.md` (capability map vs Sentinel/Splunk/CrowdStrike/Elastic/
  …). Strategy: upgrade-in-place, additive, off the ingestion hot path. `ROADMAP_STATUS.md`
  updated with the 19-task plan.
- **Task 1 (Detection Engine 3.0) — COMPLETE:** added YARA content detection — a pure-PHP
  YARA-lite engine (Detection\Yara: text/regex/hex strings, nocase/wide, any/all/N-of-them,
  boolean and/or/not + parens) with 8 production built-in rules (webshell, cmd-exec, mimikatz,
  PowerShell cradle, LOLBin, reverse-shell, encoded PHP), table yara_rules (mig 0011), wired
  into Engine::processEvent (source_type=yara). Verified STIX/TAXII already implemented
  (Intel/Stix+Taxii+FeedRunner) — gap analysis corrected. 8 new unit tests; suite 78/0.
- **Task 1 (Detection Engine 3.0) — increment 1:** detection-health analytics. New
  `Detection\Quality` service — layer classification + 0-100 quality score (tested-state,
  FP rate, ATT&CK mapping, performance, firing) + 0-100 alert-fatigue (30d volume vs analyst
  engagement). Migration 0010 (additive nullable columns); worker recomputes hourly
  (minute 50, off hot path); Quality/Fatigue/layer surfaced in the Detections list. Scored
  all 399 rules (avg Q 62.6). Backward-compatible, reversible.
- **Task 2 (OWASP Top 10 coverage) — COMPLETE:** A01–A10 coverage subsystem (not just tags).
  New `Detection\Owasp` — `classify()` maps a detection/alert/event to an OWASP category via
  priority-ordered sensor-action prefix (SSRF kept distinct from injection) → title-keyword
  hints (SQLi/T1190 disambiguated to A03, not A01) → MITRE technique fallback; benign → null.
  `coverage($tenantId)` counts production detections + 30d alerts/events per category and computes
  `coverage_pct` + per-category status (gap/covered/active-threat). New API `GET /api/v1/detections/owasp`,
  new `/owasp` dashboard (A01–A10 cards, gap warnings, ATT&CK chips, deep-links to Hunt/Detections/Alerts),
  sidebar nav entry. 6 new unit tests (`OwaspCoverageTest`, 26 assertions); suite **84/0/373**. Live
  coverage 8/10 — A02 (Crypto) & A04 (Insecure Design) flagged as real gaps. Database-free classifier,
  off the ingestion hot path, backward-compatible.
- **Task 3 (OWASP API Security Top 10 2023) — COMPLETE:** new API-attack detections + coverage subsystem.
  Web sensor (additive, no-FP verified) gains `api.graphql_introspection`, `api.mass_assignment`,
  `api.jwt_alg_confusion`, `api.graphql_batch` regex rules + a stateful `api.bola_enum`/`_high` object-id
  enumeration detector (`/api/*/{id}`, per-IP 10-min window, thresholds 40/120). New `Detection\OwaspApi`
  classifier (action → title → MITRE technique; classic injection intentionally excluded → null, keeping it
  distinct from the web Top 10) + `coverage($tenant)` with an `active_gap` status (attacked but unmapped).
  New API `GET /api/v1/detections/owasp-api`, `/owasp-api` dashboard (API1–API10 cards, gap/active·gap
  warnings, ATT&CK chips, Hunt/Detections/Alerts deep-links), sidebar nav. 7 new unit tests
  (`OwaspApiCoverageTest`, 34 assertions); suite **91/0/407**. Live coverage 3/10 — API2/API7/API8 covered
  by real techniques; API1/3/4/5/6/9/10 are honest detection-engineering gaps. Off the ingestion hot path.
- **Task 4 (Advanced Web Sensor 3.0 → v3.2) — COMPLETE:** evasion-resistant decoding + request
  fingerprinting in `agents/spectranox_sensor.php` (additive, off the SOC hot path). `spectra_decode_layers()`
  (recursive URL-decode + HTML-entity) and `spectra_b64_extract()` (base64 blob decode) feed a normalized
  `decoded` haystack scanned by every rule → catches double/triple-encoded, entity-encoded and base64-wrapped
  payloads the raw view missed (verified: double-encoded traversal, entity XSS, base64 PHP webshell; zero FP).
  `spectra_fingerprint()` ships a stable `client_fp` (method + header order + Accept/UA) for cross-IP bot
  correlation + `request.header_order`, and passes through JA3/JA4 TLS hashes when a fronting proxy injects
  them (true TLS JA3/JA4 = Requires fronting proxy). New fields ride into `events.raw` (no schema change).
  Validated via `php -l` + behavioral harness; SOC suite unaffected (91/0/407). Sensor → web/3.2.
- **Task 5 (UEBA + AI/ML) — COMPLETE:** audit confirmed the ML stack already exists (Isolation Forest,
  DBSCAN peer-outlier clustering, EWMA primitive, impossible-travel/new-country via RiskEngine+Geo →
  login_history → AccountTakeover, all worker-scheduled off the hot path) — gap analysis corrected. The one
  real gap closed this task: **adaptive EWMA baselines.** `Baseline::rebuild` folds each entity/feature's
  ordered 5-min bucket series through `UEBA\ML\TimeSeries` and persists the recency-weighted mean/variance
  into the previously-dormant `ueba_baselines.ewma_value`/`ewma_var` columns (no migration — columns existed
  in 0004). `Anomaly::score` now prefers the drift-aware EWMA z over the static z, cutting false positives on
  organic growth while still flagging spikes (both z values returned). 4 new unit tests (`Task5UebaEwmaTest`);
  live rebuild verified populating EWMA columns; suite **95/0/411**. Off the ingestion hot path.
- **Task 6 (Correlation Engine 3.0) — COMPLETE:** audit confirmed the 3-tier correlation stack already
  exists (`Correlation` event-stage patterns, `KillChain` alert-level attack stories over a 14-tactic ATT&CK
  kill-chain ordering with narrative timeline, `EntityGraph`, `CampaignDetector`, `ThreatActorTracker`),
  worker-scheduled off the hot path. Two in-place upgrades: **generic multi-stage progression detection**
  (`KillChain::progressionStages()` — longest non-decreasing-by-phase run of distinct tactics — emits a
  "Multi-Stage Attack Chain" story for novel ≥3-stage chains that match no named template), and an
  **alert→story back-link** (migration 0012 adds `alerts.correlation_id`; `upsertChain` stamps member alerts
  so the correlated story shows on the alert). 5 new unit tests (`Task6CorrelationTest`); live `detect()`
  error-free; suite **100/0/419**. Additive migration, off the ingestion hot path, backward-compatible.
- **Task 7 (Threat Intelligence Platform) — COMPLETE:** audit confirmed the provider/enrichment/scoring/aging
  stack already exists (AbuseIPDB/VirusTotal/GreyNoise/CIRCL/OTX/MISP/OpenCTI/STIX/TAXII, generic plain/csv/json
  fetchers, SSRF-guarded, worker-only). Real gap = no feeds configured. Seeded 4 free no-auth **global** feeds
  in `cli/seed.php` (abuse.ch Feodo C2, abuse.ch URLhaus, blocklist.de, CISA KEV). Added CISA KEV ingestion:
  migration 0013 (`cve` IOC kind + `kev` feed format) + `FeedRunner::parseKev()` (CVE IOCs, confidence 90,
  ransomware-linked → CRITICAL). Live run imported **34,689 real IOCs** (incl. 1,619 KEV CVEs), now matched
  locally against ingested events. 2 new unit tests; suite **102/0/428**. Additive migration, off the hot path.
- **Task 8 (Endpoint Security) — COMPLETE:** extended the existing Sigma detection content (no parallel
  engine — endpoint events run through the single `Detection\Engine`) with 5 MITRE-mapped, FP-guarded packs in
  `data_detections/builtin/`: LOLBin signed-binary proxy execution (T1218.*/T1047), scheduled-task persistence
  (T1053.005), defense-evasion/disable-tools/clear-logs/AMSI (T1562.001/T1070.001), registry-hive + NTDS
  credential dumping (T1003.002/.003), Linux reverse shell (T1059.004). **Root-cause engine fix:**
  `core/Sigma::evalCondition` did not understand `1 of them` / `N of them` (only `any/all of`), silently
  disabling every rule using it — including the production `credential_dump_lsass` and `lateral_psexec`, which
  now fire again. 6 new unit tests (`Task8EndpointTest`); suite **107/0/443**. Rules seeded production, off the hot path.
- **Task 9 (Cloud Security) — COMPLETE:** cloud ingestion already existed (`Integrations\Normalizer`:
  CloudTrail/Azure/GCP/M365); gap = no cloud rules + no K8s. Extended the Normalizer in place with a
  `k8s_audit` adapter and added 9 cloud detection packs (single `Detection\Engine`): AWS root usage / console
  login w/o MFA / IAM priv-esc (T1098) / logging-GuardDuty disabled (T1562.008) / S3 exposure (T1530) /
  security-group open to 0.0.0.0/0 (T1190); GCP IAM owner grant; Azure risky sign-in; K8s pod exec
  (T1609/T1610). **Engine fix:** `Sigma::haystackContains` now uses `JSON_UNESCAPED_SLASHES` so bare-string
  selectors containing `/` (CIDRs, GCP roles, URLs) match. 9 new end-to-end tests (`Task9CloudTest`); suite
  **117/0/469**. Rules seeded production, off the ingestion hot path.
- **Task 14 (AI Security) — COMPLETE:** no defensive AI-security existed (`core/AI` is the assistant copilot).
  Extended `Integrations\Normalizer` in place with an `llm_app` adapter (category `llm`; prompt/messages/
  tool_calls preserved in `events.raw`) and added 5 AI-security Sigma packs through the single `Detection\Engine`,
  mapped to OWASP LLM Top 10 + ATT&CK + MITRE ATLAS and gated to `category: llm`: prompt injection (LLM01),
  jailbreak (LLM01), system-prompt disclosure (LLM07), sensitive-data disclosure (LLM06/T1552), insecure
  tool/agent action (LLM08/T1059). 6 new end-to-end tests (`Task14AiSecurityTest`); suite **123/0/482**. Rules
  seeded production, off the ingestion hot path.
- **Task 13 (Risk Engine) — COMPLETE:** unified composite entity risk without a parallel scorer. New
  `UEBA\EntityRisk` aggregates (per scored user/host/ip) behavioral risk + open-alert pressure (severity-
  weighted) + ASM exposure + threat-intel hits + attack-chain membership into `composite_risk` (max-leaning
  blend + chain boost), persisted on `ueba_entity_scores` (`composite_risk`/`risk_signals`, migration 0014,
  additive). Worker-recomputed at minute 26 (after BehaviorScorer) and on `/ueba/recompute`; exposed at
  `GET /ueba/risk` (top-200 by composite). `RiskEngine` (login auth) and `BehaviorScorer` (behavioral) keep
  their existing roles. 4 new unit tests (`Task13RiskTest`); live run verified; suite **127/0/493**. Additive
  migration, off the ingestion hot path.
- **Task 10 (SOAR) — COMPLETE:** audit confirmed the playbook engine + 21 executing actions already exist
  (EDR isolate/kill via CommandQueue, block_ip, disable_user, Slack/Teams/email/webhook, AI triage, ticketing).
  Added the missing piece — **human approval gates**: a step with `requires_approval: true` pauses the run
  (`status=awaiting_approval`) until an authorized analyst approves; `Engine` resumes from the awaiting step
  (resume-safe via `steps_state`) or cancels on deny. Opt-in → existing playbooks unchanged. New API
  `GET /playbooks/approvals`, `POST /playbooks/{id}/approve|deny`; migrations 0015/0016 add `awaiting_step`/
  `approved_at`. 2 new unit tests + live pause→approve→resume / deny→cancel verified; suite **129/0/497**.
- **Task 12 (ASM 2.0) — COMPLETE:** ASM already had exposure scoring + vuln inventory + attack-surface graph
  + Nmap/Shodan/Censys. Added the missing **TLS certificate inventory + expiry monitoring + subdomain
  discovery** via one mechanism: `ASM\Certificates` fetches each external-facing asset's leaf cert over a
  guarded TLS handshake (`Ssrf::isPrivateIp` gate, worker minute 47) into the new `asm_certificates` table
  (migration 0017), classifying valid/expiring(≤30d)/expired/self_signed/unreachable; the cert SANs double as
  passive subdomain discovery. New API `GET /assets/certificates`, `POST /assets/scan-certs`. 4 new unit tests
  + live fetch verified (Let's Encrypt, Google Trust Services); suite **133/0/510**. Off the ingestion hot path.
- **Task 17 (MSSP Enhancements) — COMPLETE:** the MSSP stack already existed (TenantManager branding/quotas/
  billing/usage + super_admin fleet console). Enriched the fleet view in place — each client now carries the
  unified top entity risk (`composite_risk`), max asset exposure (ASM), a TLS-cert-expiring flag, and quota/
  usage burn (today's events vs `max_events_day` → `usage_pct`/`over_quota`). Fleet risk/level now computed by
  the new pure `TenantManager::fleetRisk()` so a quiet tenant with a high-risk entity or exposed asset still
  surfaces; totals gain `over_quota`/`certs_expiring`. 4 new unit tests (`Task17MsspFleetTest`); live fleet
  query verified; suite **137/0/518**. Operator-only, off the ingestion hot path.
- **Task 16 (SOC Metrics / Exec Dashboards) — COMPLETE:** the exec dashboard already had case MTTR + SLA.
  Extended `DashboardService::executive()` with MTTD (detection latency first_seen→created_at), alert MTTR
  (created_at→closed_at) and triage rate (% of 30d alerts moved beyond `open`), plus a new pure
  `Dashboard\Metrics` security-posture scorecard (0-100 + A–F grade) blending risk + SLA + responsiveness +
  triage + critical-backlog with a per-factor breakdown. Exec view renders the grade card + metrics row.
  5 new unit tests (`Task16MetricsTest`); live `executive()` verified (100/A); suite **142/0/530**.
- **Task 11 (Threat Hunting) — COMPLETE:** the 6-mode HuntEngine existed but hunting was ad-hoc. Added a
  saved-hunt library — `saved_hunts` table (migration 0018), `Hunt\Manager` (packs/save/get/delete/recordRun/
  seedBuiltins), and 8 curated builtin hunt packs seeded from `data_hunts/builtin/*.json` (T1110/T1059/T1003/
  T1218, web-injection, cloud-control-plane, failed-auth surge, IOC sweep) — each a one-click run using a real
  HuntEngine mode. New API `GET /hunt/packs`, `POST /hunt/save`, `POST /hunt/{id}/run` (reuses existing dispatch
  + records run), `DELETE /hunt/{id}`; hunt view gains a packs row. 2 new unit tests + live verified; suite **144/0/584**.
- **Task 15 (Zero Trust Analytics) — COMPLETE:** added `core/TrustScore` — a continuous per-identity trust
  score (0-100 + allow/step_up/deny) fusing MFA posture + latest login risk factors (`login_history`) + UEBA
  behavioural/ATO risk + privileged-role scrutiny. Reuses existing signals (no parallel scorer, no `EntityRisk`
  duplication); compute-on-read (no migration). Privileged identities held to a stricter bar. New API
  `GET /ueba/trust` (all users lowest-first) + `?key=<user>`. 5 new unit tests; live verified (admin w/o MFA →
  step_up, analyst → allow); suite **149/0/597**.
- **Task 18 (Performance & Scale) — COMPLETE (app-side):** migration 0019 adds hot-path composite indexes —
  `login_history(tenant,username,time)`, `alerts(tenant,severity,time)` + `alerts(tenant,mitre_tactic,last_seen)`,
  `events(tenant,mitre_technique,time)` + `events(tenant,category,time)` — all EXPLAIN-confirmed as range scans
  backing TrustScore/RiskEngine, KillChain, technique hunts and UEBA baselines. The worker's daily retention is
  now uniform + batched across every growth table including the previously-unpruned `login_history`
  (`RETENTION_LOGINS` default 180d), preventing table-lock on large backlogs. 2 regression tests; suite **151/0/603**.
- **Task 19 (Final Enterprise Review) — COMPLETE:** full validation (suite 151/0/603; all touched modules
  lint-clean; 19 migrations) + three final reports — `docs/FINAL_TRANSFORMATION_REPORT.md`,
  `docs/SECURITY_COVERAGE_REPORT.md`, `docs/ENTERPRISE_READINESS_REPORT.md`. **All 19 tasks of the Enterprise
  SOC/XDR upgrade are complete** (audit-first, extend-in-place, additive, off the hot path; no parallel engines).
  Platform at completion: 422 detections (56 production), 46,018 active IOCs (1,619 CISA KEV CVEs), 8 hunt packs,
  50 tables. Remaining: infrastructure provisioning (OpenSearch/Kafka) + security-hygiene owner actions (rotate
  `.env`/sensor key).

### 2026-06-12 — Post-deployment operations (live tuning / fixes / audits)
- **Cron is LIVE:** after switching to absolute-path hPanel commands
  (`/opt/alt/php81/usr/bin/php …/cli/worker.php`), the worker + queue now fire
  every minute (verified via per-minute `worker_cycle` app-log entries +
  `queue.log`). Noted a duplicate worker cron (runs 2×/min) to remove. →
  `docs/CRON_VERIFICATION_REPORT.md`, `docs/OPERATIONAL_STATUS.md`.
- **Alert/detection verification:** confirmed the 15 alerts / 343 events / 398
  detections are **real** (genuine attacks on jobifypl.pl, not seeded) — kept per
  owner. Fixed one misconfiguration: the "Uncategorized" catch-all mislabelled
  `bot.suspicious_ua` recon as HIGH T1190 exploitation. Added a dedicated recon
  rule (`sensor_recon_bot.yml`, T1595/LOW) and excluded `bot`/`recon`/`scan` from
  the catch-all (live DB + built-in source; routing dry-run validated). →
  `docs/ALERT_DETECTION_VERIFICATION.md`.
- **Security test (defensive):** OWASP-class review of the live tool. Found +
  fixed a **HIGH**: the `.git/` directory was reachable in the web root (not
  blocked by `.htaccess`), and the old `.env` is still in git history — added
  `RedirectMatch 404 ^/\.(git|svn|hg|bzr)` + a `.git` deny. Also confirmed
  parameterized SQL (whitelisted identifiers), no view XSS + strict CSP, Argon2id
  passwords, login rate-limit + lockout, hardened session cookies, full security
  headers, sensitive-file denies, enforced CSRF (API-key/read-only endpoints
  correctly exempt), tenant isolation; hardened one Low ACL nit (`correlation.php`
  IN-query tenant scope). **Recommend rotating secrets / purging `.env` from
  history before any remote push.** → `docs/SECURITY_TEST_REPORT.md`.
- **Bug fix (Alert status truncation):** `alerts.status` writes via
  `AlertManager::update()` had no enum validation, so an out-of-enum value (e.g.
  the legacy `status='ack'`) hit MySQL error 1265 “Data truncated” and the update
  silently failed. Added enum guards for `status`/`severity` (legacy `ack`→
  `triaged` alias; unknown values dropped, never truncated) and corrected the
  Alerts-list “Acknowledged” filter (`ack`→`triaged`). No data semantics changed;
  validated + reverted on live data. → `docs/ALERT_STATUS_ERROR_REPORT.md`.
- **Bug fix (Playbook run tenant):** running a GLOBAL playbook (`tenant_id IS
  NULL`) manually inserted `playbook_runs.tenant_id = NULL` (NOT NULL → 500),
  because the request tenant wasn't propagated to `Engine::enqueueRun()`. Added an
  optional `$tenantId` param + ordered fallback (`playbook → alert ctx → request →
  Tenant::current()`), passed `$tid` at the call site, and throw clearly if no
  tenant resolves. Backward compatible (optional param); validated + reverted. →
  `docs/PLAYBOOK_TENANT_ERROR_REPORT.md`.
- **Bug fix (Back button):** the header back arrow called `history.back()` (and
  `spxBack()` was referenced but **undefined**), so "Back" jumped to unrelated
  sections and restored arbitrary scroll positions (top/bottom). Defined
  `spxBack()` in `views/layouts/app.php` to navigate to the **logical parent**
  (`/alerts/{id}`→`/alerts`, `/admin/users`→`/admin`, top-level→`/dashboard`) via
  `location.assign`, which always loads fresh at the top. JS-only change.
- **Cron re-verification:** confirmed the worker/queue cron is **still not
  scheduled** — no `worker.log`/`queue.log`, a single manual `worker_cycle` at
  04:59:53 and none in the ~52 minutes since, `job_queue`/`attack_chains`/
  `ueba_entity_scores` all 0. Worker code is healthy (clean manual run). →
  `docs/CRON_VERIFICATION_REPORT.md`.
- **Git security:** added `.gitignore` (`.env`, `*.bak`, logs, cache, vendor, …)
  and `git rm --cached .env` (untracked secrets; file untouched on disk). No
  secret rotation. → `docs/GIT_SECURITY_REVIEW.md`.
- **Bug fix (Cases):** `Cases\Manager::create` null-safe title + `api/v1/cases.php`
  now handles `{from_alert}` (derives title/severity, links alert, returns id).
  Fixes the Alerts "Create case" button which fataled on `substr(null)`.
- **Cron status:** verified the worker/queue cron is **not scheduled** (no logs,
  analytics dormant). → `docs/OPERATIONAL_STATUS.md`.
- **Documentation index:** catalogued all 38 `.md` files into Core/User/Admin/
  Technical/Audit/Temporary, flagged archive candidates (nothing deleted). →
  `docs/DOCUMENTATION_INDEX.md`.
- **Alert Actions Audit (Task 4):** fixed the **Acknowledge** button (was a no-op
  — PATCHed invalid `status='ack'`). Added `AlertManager::acknowledge()` +
  `POST /api/v1/alerts/{id}/ack` (stamps acknowledged_at/by, open→triaged, audit,
  idempotent; dashboard counters move). Block-IP (IOC) verified working; Case
  button fix verified. → `docs/ALERT_ACTION_AUDIT.md`.
- **Branding (Task 2):** tagline "Unified SOC" → "Security Operations" (sidebar +
  login). Product name "Spectranox" + per-tenant MSSP branding unchanged. →
  `docs/BRANDING_UPDATE.md`.
- **Time Range Standardization (Task 3):** unified the interactive selectors on
  Hunt / Audit / Network to 1h·6h·12h·24h·7d·30d·60d·90d·180d + **Custom Range**
  (from–to). Added server-side `window`/`from`/`to` filtering to the audit
  endpoint (its dropdown was previously a no-op) and `from`/`to` to the network
  graph; all tenant-scoped and bound-parameterized. → `docs/TIME_RANGE_STANDARDIZATION.md`.
- **Endpoint / Data Lake / ASM reviews (Tasks 7/8/9):** documented each module's
  purpose, processing flow, empty/healthy states, shared-hosting limits and VPS
  upgrades. Confirmed Endpoint + ASM already ship strong empty states; added a
  pre-search guidance state + MySQL-fallback explainer to the Data Lake. Classified
  the live findings (stale agents = onboarding state; Data-Lake MySQL fallback =
  expected infra limitation, not a defect). →
  `docs/ENDPOINT_REVIEW.md`, `docs/DATALAKE_REVIEW.md`, `docs/ATTACK_SURFACE_GUIDE.md`.
- **Platform Health Review:** empirically validated every live finding (direct DB
  counts + a clean `cli/worker.php` run). Correlation (`attack_chains`=0) and UEBA
  (`ueba_entity_scores`=0) confirmed **BLOCKED by missing cron + stale ingestion**,
  not code defects (worker ran clean, exit 0). No code defects found. →
  `docs/PLATFORM_HEALTH_REVIEW.md`; cron re-verification appended to
  `docs/OPERATIONAL_STATUS.md`.
- **Product Walkthrough (Task 11):** all-module narrative guide (purpose, flow,
  data sources, workflows, empty/healthy states, hosting limits, VPS path, example
  investigations) for every surface. → `docs/PRODUCT_WALKTHROUGH.md`.
- **Final UX Audit (Task 10):** consolidated UX review — fixed dead/broken controls
  (ack, create-case, audit time filter, detection labels, threat map) and remaining
  non-blocking recommendations. → `docs/FINAL_UX_AUDIT.md`.
- **Documentation Consolidation (Task 1):** mapped canonical vs. archive-candidate
  docs; **deleted nothing**. → `docs/DOCUMENTATION_CONSOLIDATION.md`.
- **Bug fix (Audit Log columns):** the audit table's Actor/Target/Outcome/IP/Detail
  columns rendered blank — the template used field names (`actor`, `target_type`,
  `target_id`, `ip`, `outcome`, `metadata`, `hmac`) that didn't match the API
  columns. Aliased the `GET /api/v1/admin/audit` SELECT
  (`actor_label AS actor/actor_email`, `resource_type AS target_type`,
  `resource_id AS target_id`, `ip_address AS ip`, `result AS outcome`,
  `meta AS metadata`, `signature AS hmac`) and decoded `meta` JSON so the detail
  panel pretty-prints. Template untouched; verified against ~206 live rows.
- _(earlier this session)_ P0 noise reduction (`docs/NOISE_REDUCTION_REPORT.md`),
  Threat Map fix (`docs/THREAT_MAP_AUDIT.md`), security audit
  (`docs/SECURITY_AUDIT_FINAL.md`, `APP_DEBUG=false`), web-sensor analysis +
  detection rule delete, SOC quality review.

### 2026-06-11 — Task 19 (Documentation & README Modernization)

#### Added / Changed
- Modernized `README.md` with all 24 required sections (overview → changelog),
  an architecture diagram, a per-area docs index, and copy-paste API/install/
  Docker examples reflecting every delivered task.
- `docs/UPGRADING.md` — backup → migrate → verify → rollback procedure +
  migration map + behavior-change notes.

#### Milestone
- **All 18 defined roadmap tasks (1–11, 13–19) are application-side complete.**
  Infrastructure-dependent runtimes (OpenSearch, Redis/Kafka, ETW/eBPF) are
  delivered application-side and flagged Requires VPS/Container Infrastructure /
  host deployment. Test suite: 70 passing, 303 assertions.

### 2026-06-11 — Task 18 (Compliance & Governance)

#### Added
- `Modules\Compliance\Frameworks` — control mappings for ISO 27001, SOC 2,
  PCI DSS, HIPAA, NIST CSF (each control → satisfying signal).
- `Modules\Compliance\ReportEngine` — auto-assesses control signals against live
  state (MFA, audit-chain integrity, encryption, detection, retention, vuln
  mgmt, IOC, incident mgmt) into met/partial/gap + coverage % (pure `weight`/
  `coverage`).
- `api/v1/compliance.php` + routes: frameworks, report, summary.
- `tests/Task18ComplianceTest.php` (3), `docs/COMPLIANCE.md`.

#### Changed
- `views/compliance.php` — now driven by the live reporting engine (replaced the
  previous static placeholder scorecards/controls).

#### Compatibility
- No DB migration; reuses existing audit/evidence/report infrastructure.

### 2026-06-11 — Task 17 (Performance & Scale) — Redis/Kafka Require VPS/Container Infrastructure

#### Added
- `migrations/0009_task17_queue.sql` — `job_queue` (DB queue driver). Additive.
- `core/Queue.php` — driver-agnostic event queue: MySQL `job_queue` (atomic
  worker-cluster claim), Redis Streams + Kafka drivers (auto-fallback to db),
  exponential-backoff retries, dead-letter, and stale-claim recovery.
- `cli/queue_worker.php` — horizontal-scale cluster consumer (db or redis).
- docker-compose `scale` profile (Redis + scalable `queue-worker` replicas);
  `.env.example` `QUEUE_*`.
- `tests/Task17QueueTest.php` (3), `docs/PERFORMANCE-SCALE.md` (50M+/day guide).

#### Compatibility
- Additive migration; existing cron worker unchanged. Default `QUEUE_DRIVER=db`
  works anywhere; redis/kafka brokers Require VPS/Container Infrastructure and
  fall back to db when absent.

### 2026-06-11 — Task 16 (Security Hardening)

#### Added
- `core/Ssrf.php` — SSRF guard: blocks non-HTTP(S) schemes and hosts resolving
  to private/loopback/link-local/cloud-metadata addresses; `guardedCurl`
  disables redirects + pins protocols.
- `core/SecretScanner.php` + `cli/security_scan.php` — secret detection, PHP/
  extension dependency audit, and supply-chain reporting (CI/pre-commit gate).
- `docs/SECURITY-HARDENING.md` — controls + OWASP Top 10 (2021) attestation.
- `tests/Task16HardeningTest.php` (4).

#### Changed
- `modules/Intel/FeedRunner.php` — feed fetch now SSRF-guarded.
- `core/Webhook.php` — webhook URLs SSRF-validated; redirects disabled; HTTP/
  HTTPS only.

#### Compatibility
- No DB migration; additive controls only. Existing CSP/HSTS/CSRF/secure-cookie/
  prepared-statement protections unchanged.

### 2026-06-11 — Task 15 (Enterprise Integrations)

#### Added
- `Modules\Integrations\Normalizer` — unified ingestion framework with pure
  parsers for AWS CloudTrail, Azure sign-in, GCP audit, M365, Defender,
  CrowdStrike, Okta, Duo, Palo Alto, Fortinet, Check Point, and Cisco ASA →
  ECS-lite events (raw preserved).
- `api/v1/integrations.php` + routes: `ingest` (API-key, quota/usage-aware,
  feeds detection + data lake) and `catalog`.
- `tests/Task15IntegrationsTest.php` (6), `docs/INTEGRATIONS.md`.

#### Compatibility
- No DB migration (reuses the events schema; source tagged
  `integration:<vendor>`). No route/column removed. Live vendor-API polling is
  connection-config-dependent — point a shipper at the ingest endpoint.

### 2026-06-11 — Task 14 (MSSP Multi-Tenant Platform)

#### Added
- `migrations/0008_task14_mssp.sql` — `tenants` columns (`branding`, `quotas`,
  `billing_plan`, `billing`) + `tenant_usage` table. Additive.
- `Modules\MSSP\TenantManager` — branding, quotas (pure `checkQuota` + `enforce`),
  billing, and per-day usage metering (`recordUsage`/`usage`).
- `api/v1/mssp.php` + routes: overview, set_branding, set_quotas, set_billing.
- Live per-tenant branding in `views/layouts/app.php` (name, accent, logo, title).
- `tests/Task14MsspTest.php` (3), `docs/MSSP.md`.

#### Changed
- `api/v1/events.php` — enforce per-tenant `events_day` quota (429 on exceed)
  and record tenant usage. Both guarded (no-op/unlimited when unmigrated).

#### Compatibility / rollback
- Additive migration; existing tenant isolation/RBAC unchanged; defaults =
  Spectranox brand + unlimited quotas. Rollback: drop `tenant_usage` + the four
  `tenants` columns.

### 2026-06-11 — Task 13 (Enterprise Dashboard)

#### Added
- `Modules\Dashboard\DashboardService` — Executive/SOC/Threat/Compliance/MSSP
  metric builders (tenant-scoped; MSSP cross-tenant, super-admin only) + pure
  `riskScore`. New tables queried defensively.
- `api/v1/dashboard/variant` endpoint; `/dashboards` tabbed UI with 1-second
  live refresh and an ATT&CK heatmap.
- `tests/Task13DashboardTest.php` (2), `docs/DASHBOARDS.md`.

#### Compatibility
- No DB migration; the original `/dashboard` + stats endpoint unchanged. No
  route removed. Full WebSocket push would Require VPS/Container Infrastructure;
  1s polling meets the refresh criterion on any host.

### 2026-06-11 — Task 11 (Asset & Attack Surface Management)

#### Added
- `migrations/0007_task11_asm.sql` — `vulnerabilities` table + `assets` columns
  (`exposure_score`, `external_facing`, `open_ports`, `last_scanned_at`). Additive.
- `Modules\ASM`: `VulnManager` (vuln inventory, dedup), `Exposure` (pure 0–100
  exposure score + worker recompute), `AttackSurface` (org→assets→ports/vulns
  graph), `Nmap` (pure XML parser + import), `Shodan` + `Censys` connectors.
- Asset API: `attack-surface`, `exposure`, `import-scan`, `{id}/vulnerabilities`.
- `views/attacksurface.php` (`/attack-surface`) + nav; `.env.example`
  SHODAN/CENSYS keys.
- `tests/Task11AsmTest.php` (5), `docs/ASSET-ASM.md`.

#### Changed
- `cli/worker.php` — hourly exposure recompute (minute 45).

#### Compatibility / rollback
- Additive migration; existing asset/agent inventory unchanged. Rollback: drop
  `vulnerabilities` + the four `assets` columns.

### 2026-06-11 — Task 10 (Advanced Case Management)

#### Added
- `migrations/0006_task10_cases.sql` — `case_links` table + `cases.mitre_techniques`. Additive.
- `Modules\Cases\Manager`: `timeline` (reconstruct from case/alerts/events/notes/
  evidence) + pure `mergeTimeline`; `attackMapping` (aggregate + persist per-case
  ATT&CK); `linkCase`/`unlinkCase`/`links` (case-to-case relations).
- Case API: `/cases/{id}/timeline`, `/attack`, `/links`, `/link`, `/unlink`.
- `views/cases/show.php` — timeline panel, ATT&CK chip cloud, linked-cases panel.
- `tests/Task10CasesTest.php` (3), `docs/CASE-MANAGEMENT.md`.

#### Compatibility / rollback
- Additive migration; existing case lifecycle/SLA/notes/evidence/alert-linking
  unchanged. Rollback: drop `case_links` + `cases.mitre_techniques`.

### 2026-06-11 — Task 9 (SOAR Enterprise)

#### Added
- Visual playbook builder in `views/playbooks.php` — action palette (from the
  catalog), step configuration with `${alert.…}` interpolation hints, reorder,
  stop-on-failure, and a trigger/severity filter; emits the engine's `graph_json`.
- New response actions in `Modules\Playbooks\Actions`: `isolate_endpoint`,
  `quarantine_file`, `disable_user` (platform user store, audited), and
  `create_ticket`; plus `Actions::catalog()` (palette source of truth).
- `Modules\Ticketing\Jira` (REST v3) and `Modules\Ticketing\ServiceNow`
  (Table API) connectors with pure, tested payload builders.
- Playbook API: `catalog`, `show`, `update` (PUT), `toggle`, `delete`; routes.
- `tests/Task9SoarTest.php` (3), `docs/SOAR.md`.

#### Compatibility
- No DB migration; the engine, existing playbooks, and the alert trigger are
  unchanged. New actions are additive; no route removed.

### 2026-06-11 — Task 8 (Threat Hunting Platform)

#### Added
- `Modules\Hunt\HuntEngine` — five hunt modes: `sigma` (compile a pasted Sigma
  rule against recent events), `ioc` (hunt IOC values or the IOC database),
  `timeline` (chronological entity timeline), `attack` (technique/tactic →
  events + alerts), `entity` (activity profile + related entities + IOC match).
- `tests/Task8HuntTest.php` (2), `docs/THREAT-HUNTING.md`.

#### Changed
- `api/v1/hunt.php` — `mode` routing for the new hunt types; the default/absent
  mode keeps the original KQL-lite path unchanged.
- `views/hunt.php` — mode tabs (KQL/Sigma/IOC/Timeline/ATT&CK/Entity), a Sigma
  YAML textarea, an entity-type selector, and an entity profile card.

#### Compatibility
- No DB migration; no API/route removed. Existing KQL-lite hunts unchanged.

### 2026-06-11 — Task 7 (Threat Intelligence Platform)

#### Added
- `migrations/0005_task7_intel.sql` — `iocs.score/reputation/last_enriched_at/
  aged`, `intel_feeds.config`, extended `intel_feeds.format` ENUM, and
  `intel_enrichment_cache`. Additive (ENUM extension preserves existing values).
- Connectors: `Modules\Intel\GreyNoise`, `CIRCL` (hashlookup), `MISP`
  (restSearch), `OpenCTI` (GraphQL).
- `Modules\Intel\Stix` — shared STIX 2.x indicator-pattern parser; `Taxii` —
  TAXII 2.1 client (collections + object polling).
- `Modules\Intel\Enrichment` — provider reputation aggregation + caching +
  composite scoring; `IocScoring` — half-life aging + composite score; `Aging`
  — worker maintenance that retires stale/expired IOCs.
- `POST /api/v1/intel/enrich`; GreyNoise/CIRCL added to `/intel/lookup`.
- `tests/Task7IntelTest.php` (5) and `docs/THREAT-INTEL.md`.

#### Changed
- `modules/Intel/FeedRunner.php` — `taxii`/`misp_api`/`opencti` formats via
  per-feed `config`; STIX parsing now uses the shared `Stix` parser (removed the
  inline `parseStix2`).
- `api/v1/intel.php`, `config/routes.php`, `cli/worker.php` (IOC aging minute 35).

#### Compatibility / rollback
- Additive migration; existing AbuseIPDB/VT/OTX integrations and the file-feed
  runner are unchanged. Rollback: drop migration `0005` objects.

### 2026-06-11 — Task 6 (Endpoint Agent 2.0) — ETW/eBPF Require host deployment

#### Added
- `agents/endpoint/collectors_v2.py` — advanced, capability-gated collectors:
  Windows Sysmon (process/network/driver/image/registry/WMI/DNS), Security-log
  service install (7045) + scheduled task (4698), PowerShell script-block
  (4104), driver-diff, WMI persistence enumeration; Linux auditd execve/
  identity, privilege escalation (sudo + recent setuid), and eBPF execve snoop.
- `agents/endpoint/sysmon-config.xml` — minimal Sysmon baseline.
- Built-in Sigma rules: `win_service_install`, `win_driver_load_unsigned`,
  `win_wmi_persistence`, `linux_privesc_setuid`.
- `tests/Task6AgentTest.php` (5), `docs/ENDPOINT-AGENT.md`.

#### Changed
- `agents/endpoint/agent.py` — optional `collectors_v2` import + loop wiring,
  500-event batched posting, agent version 2.1.0. Base agent unchanged if v2 or
  a host facility is absent.
- `api/v1/agent.php` — data-lake write-through on the telemetry path (guarded;
  no-op unless `SEARCH_DRIVER=opensearch`).

#### Compatibility
- No DB migration; extended telemetry fields ride in `events.raw` (already
  Sigma-matchable). No API/route removed. ETW real-time consumers and eBPF
  require host-level facilities (Sysmon/auditd are the supported channels).

### 2026-06-11 — Task 5 (OpenSearch Security Data Lake) — Requires VPS/Container Infrastructure

#### Added
- `core/OpenSearch.php` — optional curl client (index/bulk/search), disabled
  unless `SEARCH_DRIVER=opensearch`; never throws (MySQL fallback).
- `Modules\Search\SearchService` — unified search facade with write-through
  indexing, a pure query-DSL builder, and a MySQL fallback (identical shape).
- `api/v1/search.php` + routes; `/datalake` UI (backend status + event search).
- `deploy/opensearch/` — hot/warm/cold ISM policy, compressed index template,
  provisioning README.
- docker-compose `datalake` profile (OpenSearch + Dashboards).
- `tests/Task5SearchTest.php` (4) and `docs/DATA-LAKE.md`.

#### Changed
- `api/v1/events.php` — write-through index each event to the data lake when
  enabled (guarded, non-fatal; MySQL write is unchanged and always happens).
- `.env.example` — `SEARCH_DRIVER` + `OPENSEARCH_*` (default `mysql`).

#### Compatibility
- No DB migration; no API/route removed. Default `SEARCH_DRIVER=mysql` means
  zero behavior change until an operator opts in. MySQL remains source of truth.

### 2026-06-11 — Task 4 (UEBA 2.0)

#### Added
- `migrations/0004_task4_ueba.sql` — `ueba_entity_scores`, `ueba_peer_groups`;
  additive `ueba_baselines.ewma_value`/`ewma_var`. Additive.
- `Modules\UEBA\ML\{IsolationForest,DBSCAN,TimeSeries}` — pure-PHP ML models
  (multivariate outliers, density clustering, adaptive EWMA spikes).
- `Modules\UEBA\BehaviorScorer` — population Isolation Forest + adaptive
  per-entity risk scoring with service-account classification.
- `Modules\UEBA\AccountTakeover` and `InsiderThreat` sub-scorers.
- `Modules\UEBA\PeerGroup` — role-based peer baselines + DBSCAN outlier flags.
- `api/v1/ueba.php` + routes (entities, entity, peer-groups, recompute) and the
  `/ueba` UI (risk leaderboard + peer outliers).
- `tests/Task4UebaTest.php` (5) and `docs/UEBA.md`.

#### Changed
- `cli/worker.php` — hourly UEBA scoring + peer-group analysis (minute 25),
  guarded.

#### Compatibility / rollback
- Additive migration; the legacy z-score anomaly path is unchanged. Rollback:
  drop migration `0004` objects — the scoring modules no-op gracefully.

### 2026-06-11 — Task 3 (Correlation Engine 2.0)

#### Added
- `migrations/0003_task3_correlation.sql` — `attack_chains`,
  `entity_relationships`, `campaigns`, `campaign_members`, `threat_actors`,
  `actor_sightings`. Additive.
- `Modules\Detection\KillChain` — ATT&CK-chain detection (ordered tactic
  subsequence per pivot entity) with attack-story generation.
- `Modules\Detection\EntityGraph` — co-occurrence relationship graph + pivot.
- `Modules\Detection\CampaignDetector` — union-find clustering of alerts that
  share infrastructure into campaigns.
- `Modules\Detection\ThreatActorTracker` — match alerts to actor profiles and
  record sightings (no fabricated indicators).
- `api/v1/correlation.php` + routes: chains, graph, campaigns, actors,
  sightings, recompute.
- `views/correlation.php` — Attack Stories / Campaigns / Threat Actors / Entity
  Graph console; Correlation nav entry.
- `tests/Task3CorrelationTest.php` (4) and `docs/CORRELATION-ENGINE.md`.

#### Changed
- `modules/Detection/Correlation.php` — `run()` now also drives the four new
  correlation stages per tenant, each guarded (no impact on existing event
  correlation or unmigrated installs).

#### Compatibility / rollback
- Additive migration; no API/route/column removed. Rollback: drop migration
  `0003` tables — the new stages no-op gracefully.

### 2026-06-11 — Task 2 (Detection Engine 2.0)

#### Added
- `migrations/0002_task2_detection_engine.sql` — `detection_versions`,
  `detection_simulations`, `detection_tests`; additive `detections` columns
  (`depends_on`, `perf_score`, `avg_eval_us`, `eval_samples`, `last_tested_at`,
  `test_status`). Fully backward compatible.
- `Modules\Detection\RuleTester` — regression testing framework with stored
  test cases and expected outcomes; `runAll` updates rule `test_status`.
- `Modules\Detection\PerformanceScorer` — per-rule health score (fidelity +
  productivity − eval-cost penalty); hourly worker recompute (minute 15).
- `Modules\Detection\Coverage` — ATT&CK detection-coverage matrix.
- `Modules\Detection\DependencyManager` — dependency validation (cycle
  detection), topological ordering, and evaluation-time prerequisite gating.
- Detection API actions: `versions`, `simulations`, `coverage`, `performance`,
  `recompute_perf`, `tests` (list/create), `run_tests`, `delete_test`,
  `set_dependencies`. Rule version snapshots on create/update.
- `views/detections/coverage.php` — ATT&CK coverage dashboard (`/detections/coverage`).
- `tests/Task2DetectionTest.php` — Sigma eval, cycle detection, topo order,
  performance scoring (6 tests).
- `docs/DETECTION-ENGINE.md`.

#### Changed
- `modules/Detection/Engine.php` — **simulation mode**: `shadow` rules now
  record would-fire matches to `detection_simulations` instead of creating
  alerts (previously shadow behaved like production); production rules gain a
  dependency gate and sampled eval-time measurement. All new behavior is
  guarded so unmigrated installs evaluate rules exactly as before.
- `api/v1/detections.php`, `config/routes.php`, `cli/worker.php`,
  `views/detections/index.php`.

#### Compatibility / rollback
- Additive migration; behavior change limited to `shadow` rules (now simulate).
  Rollback: drop migration `0002` tables/columns and the prior code path
  restores shadow-as-production behavior. No API/route/column removed.

### 2026-06-11 — Roadmap kickoff + Task 1 (Enterprise Auth & Session Security)

#### Added
- Project tracking: `PROJECT_STATE.md`, `ROADMAP_STATUS.md`, `CHANGELOG.md`.
- Migration framework: numbered files under `migrations/`, applied by
  `cli/migrate.php` after the idempotent `schema.sql`, tracked in a new
  `schema_migrations` table.
- `migrations/0001_task1_auth_session_security.sql` — new tables
  `auth_sessions`, `refresh_tokens`, `jwt_keys`, `login_history`,
  `webauthn_credentials`; additive `users` columns. Fully backward compatible
  (no drops/renames; existing login path unaffected).
- `core/SessionManager.php` — server-side session registry with device
  fingerprinting, concurrent-session limits, per-session revocation, and
  session-hijacking detection (fingerprint + IP binding).
- `core/RiskEngine.php` — GeoIP anomaly detection, impossible-travel
  (haversine speed) detection, and a risk score → allow/step-up/deny decision.
- `core/RefreshToken.php` — refresh-token issuance with rotation and
  token-family reuse detection.
- `core/JwtKeys.php` — JWT signing-key rotation (kid in header), with
  backward-compatible fallback to the existing `JWT_SECRET`.
- `core/Cbor.php` — minimal CBOR decoder for WebAuthn attestation parsing.
- `core/WebAuthn.php` — WebAuthn/passkey registration + assertion verification
  (ES256, `none`/`packed` attestation).
- API endpoints: session management (`/api/v1/sessions*`), token refresh
  (`/api/v1/auth/refresh`), WebAuthn ceremonies (`/api/v1/webauthn/*`).
- Tests: `tests/run.php` runner + `tests/Task1AuthTest.php` (TOTP, device
  fingerprint, haversine/impossible-travel, JWT sign/verify + key rotation,
  CBOR decode, base32 round-trip).

#### Changed
- `core/Auth.php` — integrates SessionManager, RiskEngine, JwtKeys, and login
  history recording into the existing login flow. Public method signatures
  preserved; MFA/TOTP/backup-code behavior unchanged for existing users.
- `config/routes.php` — registered new session/refresh/WebAuthn routes.
- `cli/migrate.php` — runs numbered migrations after schema load.

#### Compatibility
- No existing API, route, table, column, or workflow removed or renamed.
- New auth features are additive and gated; users without passkeys/refresh
  tokens continue to use the existing session+MFA flow unchanged.

#### Migration / rollback
- Apply: `php cli/migrate.php` (idempotent).
- Rollback: drop the five new tables and the two additive `users` columns; the
  prior login flow is fully restored (see `migrations/0001_*.sql` header).

#### Added (Task 1 UI — completes Task 1 to 100%)
- `views/security.php` — self-service **Account Security** page: add/remove
  passkeys via the browser WebAuthn API, list + revoke active sessions
  (and "sign out all other sessions"), and view personal sign-in activity.
- `views/admin/login_history.php` — admin **Security Events** console: every
  authentication outcome with risk score and contributing factors, filterable.
- `views/auth/login.php` — "Sign in with a passkey" button + assertion ceremony.
- `views/layouts/app.php` — nav entries: admin "Security Events" and a
  footer "Security" link (visible to all signed-in users).
- API: passkey `list`/`delete` (`/api/v1/webauthn/credentials*`), personal
  sign-in history (`/api/v1/sessions/history`), admin security events
  (`/api/v1/admin/login-history`).
- `core/DB.php` — non-fatal `available()` connectivity probe (additive) so
  rotation-aware subsystems degrade gracefully and remain unit-testable.

Task 1 is now **100% complete**: backend, WebAuthn/passkeys, session +
device + passkey management UI, security-event auditing UI, tests passing,
migration, and documentation all delivered.
