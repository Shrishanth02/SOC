# Spectranox — Project State

Living execution state for the roadmap in `tasks.txt`. Updated after every
implementation phase. See `ROADMAP_STATUS.md` for per-task completion % and
`CHANGELOG.md` for the chronological record.

Last updated: 2026-06-13

---

## Current task — Enterprise SOC/XDR Upgrade (19-task transformation)
Building on the complete baseline below, executing a 19-task upgrade-in-place
transformation toward a world-class enterprise SOC/XDR platform. Additive,
backward-compatible, off the ingestion hot path. See `ROADMAP_STATUS.md`
(19-task plan + per-task completion) and `docs/GAP_ANALYSIS.md`.

- ✅ **Task 1 — Detection Engine 3.0** — YARA-lite engine + 8 builtin rules
  (`yara_rules`, mig 0011, wired into `processEvent`), detection-quality +
  alert-fatigue + layer classification (`Detection/Quality`, mig 0010).
- ✅ **Task 2 — OWASP Top 10 coverage** — `Detection/Owasp` classifier (action/
  title/technique → A01–A10), `coverage($tenant)` report, `GET /api/v1/detections/owasp`,
  `/owasp` dashboard + nav, `OwaspCoverageTest` (6). Suite 84/0/373. Live coverage
  8/10 (A02/A04 real gaps).
- ✅ **Task 3 — OWASP API Top 10 (2023)** — new API-attack sensor detections
  (`api.graphql_introspection`/`mass_assignment`/`jwt_alg_confusion`/`graphql_batch` +
  stateful `api.bola_enum`), `Detection/OwaspApi` classifier + `coverage($tenant)` (injection
  excluded → null; `active_gap` status), `GET /api/v1/detections/owasp-api`, `/owasp-api`
  dashboard + nav, `OwaspApiCoverageTest` (7). Suite 91/0/407. Live coverage 3/10 (API1/3/4/5/6/9/10
  honest detection-engineering gaps).
- ✅ **Task 4 — Advanced Web Sensor 3.0 (v3.2)** — evasion-resistant decoding
  (`spectra_decode_layers` recursive URL + HTML-entity; `spectra_b64_extract` base64) feeding a
  normalized `decoded` haystack scanned by every rule, + request fingerprinting (`spectra_fingerprint`
  → `client_fp`, JA3/JA4 proxy pass-through). Fields ride into `events.raw` (no schema change).
  Validated via `php -l` + behavioral harness; suite 91/0/407.
- ✅ **Task 5 — UEBA + AI/ML** — ML stack verified already present (Isolation Forest,
  DBSCAN, EWMA primitive, impossible-travel via RiskEngine+Geo); real gap closed =
  adaptive EWMA baselines (`Baseline::rebuild` populates dormant `ueba_baselines.ewma_*`
  via `TimeSeries`; `Anomaly::score` prefers EWMA z to cut drift FPs). `Task5UebaEwmaTest` (4).
  No migration. Suite 95/0/411.
- ✅ **Task 6 — Correlation Engine 3.0** — 3-tier stack verified present (Correlation/
  KillChain/EntityGraph/CampaignDetector/ThreatActorTracker over 14-tactic ATT&CK ordering).
  Added: generic multi-stage progression detection (`KillChain::progressionStages`) for novel
  ≥3-stage chains + alert→story back-link (`alerts.correlation_id`, migration 0012, stamped by
  `upsertChain`). `Task6CorrelationTest` (5). Suite 100/0/419.
- ✅ **Task 7 — Threat Intelligence Platform** — provider/enrichment/scoring/aging stack
  verified present; real gap (no feeds configured) closed by seeding 4 free global feeds
  (abuse.ch Feodo/URLhaus, blocklist.de, CISA KEV) + CISA KEV ingestion (migration 0013
  `cve` kind/`kev` format, `FeedRunner::parseKev`). Live run imported 34,689 IOCs (1,619 KEV
  CVEs). `Task7IntelTest` +2. Suite 102/0/428.
- ✅ **Task 8 — Endpoint Security** — extended existing Sigma content with 5 MITRE-mapped
  packs (LOLBin proxy-exec, scheduled-task persistence, defense-evasion, registry-hive/NTDS
  credential dumping, Linux reverse shell). Root-cause engine fix: `core/Sigma::evalCondition`
  now supports `1 of them`/`N of them` (was only any/all) — revived dead production rules
  `credential_dump_lsass` + `lateral_psexec`. `Task8EndpointTest` (6). Suite 107/0/443.
- ✅ **Task 9 — Cloud Security** — extended `Integrations\Normalizer` with a `k8s_audit`
  adapter + 9 cloud Sigma packs (AWS root/MFA/IAM/logging/S3/SG, GCP IAM, Azure risky sign-in,
  K8s pod exec) through the single Detection\Engine. Engine fix: `Sigma::haystackContains`
  uses JSON_UNESCAPED_SLASHES (CIDR/role/URL substring matching). `Task9CloudTest` (9). Suite 117/0/469.
- ✅ **Task 14 — AI Security** — extended `Integrations\Normalizer` with an `llm_app` adapter
  (category `llm`) + 5 OWASP-LLM/ATT&CK/ATLAS-mapped Sigma packs (prompt injection, jailbreak,
  system-prompt leak, sensitive-data disclosure, insecure tool use) through the single Detection\Engine.
  `Task14AiSecurityTest` (6). Suite 123/0/482.
- ✅ **Task 13 — Risk Engine** — unified composite entity risk via new `UEBA\EntityRisk`
  (behavioral + alert pressure + ASM exposure + intel + attack-chain → `composite_risk` on
  `ueba_entity_scores`, migration 0014). Worker minute 26; `GET /ueba/risk`. `RiskEngine`/
  `BehaviorScorer` roles preserved. `Task13RiskTest` (4). Suite 127/0/493.
- ✅ **Task 10 — SOAR** — added human approval gates to the existing `Playbooks\Engine`
  (`requires_approval: true` → pause/resume; `GET /playbooks/approvals`, `POST /playbooks/{id}/approve|deny`;
  migrations 0015/0016). 21 existing actions verified. `Task10SoarTest` (2) + live flow. Suite 129/0/497.
- ✅ **Task 12 — ASM 2.0** — `ASM\Certificates`: TLS cert inventory + expiry monitoring +
  SAN-based subdomain discovery (guarded TLS fetch, `asm_certificates` migration 0017, worker
  minute 47, `GET /assets/certificates`). `Task12AsmCertTest` (4). Suite 133/0/510.
- ✅ **Task 17 — MSSP Enhancements** — enriched the super_admin fleet console with unified
  entity risk (composite_risk), asset exposure, cert-expiring flag, and quota/usage burn;
  new pure `TenantManager::fleetRisk()`/`usagePct()`. `Task17MsspFleetTest` (4). Suite 137/0/518.
- ✅ **Task 16 — SOC Metrics / Exec Dashboards** — added MTTD/alert-MTTR/triage-rate +
  `Dashboard\Metrics` posture scorecard (0-100, A–F) to the exec dashboard + UI grade card.
  `Task16MetricsTest` (5). Suite 142/0/530.
- ✅ **Task 11 — Threat Hunting** — saved-hunt library: `saved_hunts` (migration 0018),
  `Hunt\Manager`, 8 builtin packs (`data_hunts/builtin`), API `/hunt/packs|save|{id}/run|{id}`,
  view packs row. `Task11HuntPacksTest` (2). Suite 144/0/584.
- ✅ **Task 15 — Zero Trust Analytics** — `core/TrustScore`: continuous per-identity trust
  (MFA + login risk factors + UEBA composite/ATO + privilege → 0-100 + allow/step_up/deny),
  `GET /ueba/trust`. `Task15ZeroTrustTest` (5). Suite 149/0/597.
- ✅ **Task 18 — Performance & Scale (app-side)** — migration 0019 hot-path composite indexes
  (EXPLAIN-confirmed) + uniform batched retention across all growth tables incl. login_history.
  `Task18PerfTest` (2). Suite 151/0/603.
- ✅ **Task 19 — Final Enterprise Review** — full validation (151/0/603) + 3 reports
  (`FINAL_TRANSFORMATION_REPORT`, `SECURITY_COVERAGE_REPORT`, `ENTERPRISE_READINESS_REPORT`).

### 🏁 Enterprise SOC/XDR Upgrade — ALL 19 TASKS COMPLETE (2026-06-13)
Delivered audit-first, extend-in-place, additive, off the ingestion hot path; no parallel engines.
Final suite 151/0/603. Outstanding (owner/infra, not code): schedule the 1-min worker cron;
provision OpenSearch/Kafka for horizontal scale; rotate `.env` secrets + the sensor API key and
purge `.env` from git history before any public push; the spawned `alerts.acknowledged_at/by`
schema-drift follow-up.

### Prior baseline (tasks.txt roadmap) — COMPLETE
**ALL ROADMAP TASKS COMPLETE (application-side).** Tasks 1–11, 13–19 done
(roadmap has no Task 12). Infrastructure-dependent runtimes (OpenSearch, Redis/
Kafka, ETW/eBPF) are built application-side and marked Requires VPS/Container
Infrastructure / host deployment. Overall ~95%.

## Completed tasks
- **Task 19 — Documentation & README Modernization (100%).** Modernized README
  with all 24 required sections + per-area docs index, `docs/UPGRADING.md`, and
  17 per-feature docs. Every task ships its own doc.
- **Task 18 — Compliance & Governance (100%).** Control mappings for ISO 27001/
  SOC 2/PCI DSS/HIPAA/NIST CSF (`Modules\Compliance\Frameworks`) + a reporting
  engine (`ReportEngine`) auto-assessing controls into met/partial/gap +
  coverage %; `/api/v1/compliance/*`; engine-driven `/compliance` UI. Tests
  `tests/Task18ComplianceTest.php` (3), docs `docs/COMPLIANCE.md`. No migration.
- **Task 17 — Performance & Scale (app-side 100%; Redis/Kafka Require
  VPS/Container Infrastructure).** Driver-agnostic queue (`core/Queue.php`) with
  MySQL `job_queue` (atomic-claim worker cluster), Redis Streams + Kafka drivers
  with fallback, backoff/dead-letter/stale-claim recovery, `cli/queue_worker.php`,
  docker-compose `scale` profile. Migration `0009`, tests
  `tests/Task17QueueTest.php` (3), docs `docs/PERFORMANCE-SCALE.md`.
- **Task 16 — Security Hardening (100%).** SSRF protection (`core/Ssrf.php` on
  feed fetch + webhooks), secret detection (`core/SecretScanner.php` +
  `cli/security_scan.php`), dependency/extension audit, supply-chain reporting,
  OWASP Top 10 attestation. Tests `tests/Task16HardeningTest.php` (4), docs
  `docs/SECURITY-HARDENING.md`. No migration.
- **Task 15 — Enterprise Integrations (100%).** Unified ingestion framework
  (`Modules\Integrations\Normalizer`) with parsers for AWS/Azure/GCP/M365/
  Defender/CrowdStrike/Okta/Duo/Palo Alto/Fortinet/Check Point/Cisco ASA →
  ECS-lite; `/api/v1/integrations/ingest` + catalog. Tests
  `tests/Task15IntegrationsTest.php` (6), docs `docs/INTEGRATIONS.md`. No migration.
- **Task 14 — MSSP Multi-Tenant Platform (100%).** Per-tenant branding (live in
  layout), quotas (pure check + ingestion enforcement), billing, and per-day
  usage metering (`tenant_usage`) via `Modules\MSSP\TenantManager` +
  `/api/v1/mssp`. Migration `0008`, tests `tests/Task14MsspTest.php` (3), docs
  `docs/MSSP.md`.
- **Task 13 — Enterprise Dashboard (100%).** Executive/SOC/Threat/Compliance/
  MSSP variants (`Modules\Dashboard\DashboardService` + `/dashboard/variant`),
  tabbed `/dashboards` UI with 1s live refresh + ATT&CK heatmap. Tests
  `tests/Task13DashboardTest.php` (2), docs `docs/DASHBOARDS.md`. No migration.
- **Task 11 — Asset & Attack Surface Management (100%).** Vulnerability
  inventory (`VulnManager`), pure exposure scoring (`Exposure`, worker
  recompute), attack-surface graph (`AttackSurface`), Nmap/Shodan/Censys
  connectors; `/attack-surface` UI + ASM API. Migration `0007`, tests
  `tests/Task11AsmTest.php` (5), docs `docs/ASSET-ASM.md`.
- **Task 10 — Advanced Case Management (100%).** Timeline reconstruction
  (`Manager::timeline`/`mergeTimeline`), per-case ATT&CK mapping
  (`attackMapping` + `cases.mitre_techniques`), case-to-case linking
  (`case_links`); case-detail UI timeline + ATT&CK chips + linked cases.
  Migration `0006`, tests `tests/Task10CasesTest.php` (3), docs
  `docs/CASE-MANAGEMENT.md`.
- **Task 9 — SOAR Enterprise (100%).** Visual playbook builder (`/playbooks`),
  new response actions (isolate_endpoint, quarantine_file, disable_user,
  create_ticket), Jira + ServiceNow connectors (`Modules\Ticketing`), action
  catalog + playbook CRUD API. Tests `tests/Task9SoarTest.php` (3), docs
  `docs/SOAR.md`. No migration.
- **Task 8 — Threat Hunting Platform (100%).** `Modules\Hunt\HuntEngine` adds
  Sigma search, IOC hunt, timeline, ATT&CK hunt, and entity hunt; `/api/v1/hunt`
  mode routing (KQL default unchanged); `/hunt` UI mode tabs + entity profile.
  Tests `tests/Task8HuntTest.php` (2), docs `docs/THREAT-HUNTING.md`. No migration.
- **Task 7 — Threat Intelligence Platform (100%).** GreyNoise/CIRCL/MISP/
  OpenCTI connectors, shared STIX 2.x parser + TAXII 2.1 client, IOC enrichment
  with reputation aggregation + caching (`Enrichment` + `intel_enrichment_cache`),
  IOC scoring + half-life aging (`IocScoring`, `Aging` worker pass),
  `/api/v1/intel/enrich`, FeedRunner taxii/misp_api/opencti formats. Migration
  `0005`, tests `tests/Task7IntelTest.php` (5), docs `docs/THREAT-INTEL.md`.
- **Task 6 — Endpoint Agent 2.0 (app-side 100%; ETW/eBPF Require host
  deployment).** `agents/endpoint/collectors_v2.py` adds Windows Sysmon /
  Security / PowerShell / driver / WMI collectors and Linux auditd / privesc /
  eBPF collectors (capability-gated, defensive). Server telemetry preserves
  extra fields in `events.raw`; data-lake write-through added to the agent
  path. New built-in Sigma rules + Sysmon baseline config. Tests
  `tests/Task6AgentTest.php` (5), docs `docs/ENDPOINT-AGENT.md`. No DB migration.
- **Task 5 — OpenSearch Security Data Lake (app-side 100%, Requires
  VPS/Container Infrastructure).** `core/OpenSearch.php` client, unified
  `Modules\Search\SearchService` facade + MySQL fallback, ingestion
  write-through, `/api/v1/search` + `/datalake` UI, hot/warm/cold ISM policy +
  index template (`deploy/opensearch/`), docker-compose `datalake` profile.
  Migration: none (no relational schema change). Tests
  `tests/Task5SearchTest.php` (4), docs `docs/DATA-LAKE.md`.
- **Task 4 — UEBA 2.0 (100%).** Pure-PHP Isolation Forest / DBSCAN / EWMA
  models, `BehaviorScorer` adaptive risk, `AccountTakeover` + `InsiderThreat`
  detectors, `PeerGroup` DBSCAN outliers, `/ueba` UI + API, hourly worker job.
  Migration `0004`, tests `tests/Task4UebaTest.php` (5), docs `docs/UEBA.md`.
- **Task 3 — Correlation Engine 2.0 (100%).** Kill-chain/ATT&CK-chain attack
  stories (`KillChain`), entity relationship graph (`EntityGraph`), campaign
  detection (`CampaignDetector`), threat-actor tracking (`ThreatActorTracker`),
  `/correlation` UI + API, worker integration. Migration `0003`, tests
  `tests/Task3CorrelationTest.php` (4), docs `docs/CORRELATION-ENGINE.md`.
- **Task 2 — Detection Engine 2.0 (100%).** Simulation/shadow mode
  (`detection_simulations`), rule versioning (`detection_versions`), testing
  framework (`RuleTester` + `detection_tests`), dependency management with
  cycle detection + prerequisite gating (`DependencyManager`), performance
  scoring (`PerformanceScorer`, hourly worker job), ATT&CK coverage dashboard
  (`Coverage`, `/detections/coverage`). Migration `0002`, tests
  `tests/Task2DetectionTest.php` (6), docs `docs/DETECTION-ENGINE.md`.
- **Task 1 — Enterprise Authentication & Session Security (100%).** Backend:
  device fingerprinting, server-side session registry + concurrent-session
  control + revocation, hijack detection, refresh-token rotation with reuse
  detection, JWT key rotation, GeoIP + impossible-travel risk-based auth,
  WebAuthn/passkeys (ES256/RS256). UI: `/security` self-service page (passkeys,
  sessions, sign-in activity), passkey sign-in on `/login`, admin
  `/admin/login-history` Security Events console. Migration `0001`, tests in
  `tests/Task1AuthTest.php` (7/7), docs `docs/SECURITY-AUTH.md`.

## Partially completed tasks
All of Tasks 1–11, 13–19 have pre-existing baselines. Task 1 is being actively
hardened to enterprise grade this phase.

## Remaining tasks
Tasks 2–11, 13–19 per roadmap, plus completion of Task 1 UI surfaces.

---

## Architecture (as-is)
- PHP 8.1+ (runs on 8.5), no framework — custom PSR-4 core under
  `Spectranox\Core\*` and `Spectranox\Modules\*`.
- MySQL 8 / MariaDB 10.5+ via `core/DB.php` (prepared-statements only).
- Front controller `index.php` → `config/routes.php` → views / `api/v1/*`.
- Multi-tenant: scope held server-side in `core/Tenant.php`, never from query.
- Audit: append-only HMAC-chained log in `core/Audit.php`.
- Workers: single `cli/worker.php` invoked by cron each minute.
- Tests: plain PHP scripts (no PHPUnit). Runner added at `tests/run.php`.
- Migrations: `cli/migrate.php` loads idempotent `schema.sql`, then applies
  numbered files in `migrations/` tracked in `schema_migrations`.

## Files modified / added (Task 1 phase)
Added:
- `core/SessionManager.php`, `core/RiskEngine.php`, `core/RefreshToken.php`,
  `core/JwtKeys.php`, `core/Cbor.php`, `core/WebAuthn.php`.
- `api/v1/sessions.php` — list/revoke sessions + personal sign-in history.
- `api/v1/webauthn.php` — passkey register/authenticate/list/delete.
- `views/security.php` — self-service Account Security page.
- `views/admin/login_history.php` — admin Security Events console.
- `migrations/0001_task1_auth_session_security.sql`, `migrations/README.md`
- `tests/run.php`, `tests/Task1AuthTest.php`
- `docs/SECURITY-AUTH.md`
Modified:
- `core/Auth.php` — integrate SessionManager/RiskEngine/JwtKeys/refresh tokens,
  login-history recording; public signatures preserved.
- `core/DB.php` — added non-fatal `available()` probe + `connect()` (additive).
- `api/auth.php` — `refresh` action; `jwt` also issues a refresh token.
- `api/v1/admin.php` — `login_history` action (Security Events).
- `config/routes.php` — session/webauthn/refresh/security/login-history routes.
- `views/auth/login.php` — passkey sign-in button + ceremony JS.
- `views/layouts/app.php` — nav: admin "Security Events" + footer "Security".
- `cli/migrate.php` — runs numbered migrations after schema load.
- `.env.example` — `MAX_CONCURRENT_SESSIONS`, `JWT_KEY_ROTATION`.
- `README.md` — capability matrix updated with Task 1 auth features.

## Database migrations
- `0001_task1_auth_session_security.sql`: `auth_sessions`, `refresh_tokens`,
  `jwt_keys`, `login_history`, `webauthn_credentials`; additive `users` columns
  (`mfa_enforced`, `risk_baseline_cc`). All additive — no drops, no renames.
- `0002_task2_detection_engine.sql`: `detection_versions`,
  `detection_simulations`, `detection_tests`; additive `detections` columns
  (`depends_on`, `perf_score`, `avg_eval_us`, `eval_samples`, `last_tested_at`,
  `test_status`). All additive.

## Task 18 files
Added: `modules/Compliance/{Frameworks,ReportEngine}.php`,
`api/v1/compliance.php`, `tests/Task18ComplianceTest.php`, `docs/COMPLIANCE.md`.
Modified: `config/routes.php` (compliance endpoints), `views/compliance.php`
(engine-driven; replaced static placeholder data). No DB migration.

## Task 17 files
Added: `core/Queue.php`, `cli/queue_worker.php`,
`migrations/0009_task17_queue.sql`, `tests/Task17QueueTest.php`,
`docs/PERFORMANCE-SCALE.md`.
Modified: `docker-compose.yml` (`scale` profile: redis + queue-worker),
`.env.example` (QUEUE_*). Migration `0009`: `job_queue`.

## Task 16 files
Added: `core/Ssrf.php`, `core/SecretScanner.php`, `cli/security_scan.php`,
`tests/Task16HardeningTest.php`, `docs/SECURITY-HARDENING.md`.
Modified: `modules/Intel/FeedRunner.php` (SSRF-guarded fetch), `core/Webhook.php`
(SSRF guard + no redirects + protocol pin). No DB migration.

## Task 15 files
Added: `modules/Integrations/Normalizer.php`, `api/v1/integrations.php`,
`tests/Task15IntegrationsTest.php`, `docs/INTEGRATIONS.md`.
Modified: `config/routes.php` (integrations ingest/catalog). No DB migration
(reuses the events schema; source tagged `integration:<vendor>`).

## Task 14 files
Added: `modules/MSSP/TenantManager.php`, `api/v1/mssp.php`,
`migrations/0008_task14_mssp.sql`, `tests/Task14MsspTest.php`, `docs/MSSP.md`.
Modified: `api/v1/events.php` (events/day quota + usage metering, guarded),
`views/layouts/app.php` (live tenant branding), `config/routes.php`.
Migration `0008`: `tenants` branding/quotas/billing columns + `tenant_usage`.

## Task 13 files
Added: `modules/Dashboard/DashboardService.php`, `views/dashboards.php`,
`tests/Task13DashboardTest.php`, `docs/DASHBOARDS.md`.
Modified: `api/v1/dashboard.php` (variant action), `config/routes.php`
(`/dashboard/variant`, `/dashboards`), `views/layouts/app.php` (Dashboards nav).
No DB migration.

## Task 11 files
Added: `modules/ASM/{Exposure,VulnManager,Nmap,Shodan,Censys,AttackSurface}.php`,
`views/attacksurface.php`, `migrations/0007_task11_asm.sql`,
`tests/Task11AsmTest.php`, `docs/ASSET-ASM.md`.
Modified: `api/v1/assets.php` (vulnerabilities/exposure/attack_surface/
import_scan), `config/routes.php`, `cli/worker.php` (exposure recompute minute
45), `views/layouts/app.php` (Attack Surface nav), `.env.example` (SHODAN/
CENSYS keys). Migration `0007`: `vulnerabilities` + `assets` ASM columns.

## Task 10 files
Added: `migrations/0006_task10_cases.sql`, `tests/Task10CasesTest.php`,
`docs/CASE-MANAGEMENT.md`.
Modified: `modules/Cases/Manager.php` (timeline/mergeTimeline/attackMapping/
linkCase/unlinkCase/links), `api/v1/cases.php` (timeline/attack/links/link/
unlink), `config/routes.php`, `views/cases/show.php` (timeline + ATT&CK +
linked cases). Migration `0006`: `case_links`, `cases.mitre_techniques`.

## Task 9 files
Added: `modules/Ticketing/{Jira,ServiceNow}.php`, `tests/Task9SoarTest.php`,
`docs/SOAR.md`.
Modified: `modules/Playbooks/Actions.php` (isolate_endpoint, quarantine_file,
disable_user, create_ticket + `catalog()`), `api/v1/playbooks.php`
(catalog/show/update/toggle/delete), `config/routes.php`, `views/playbooks.php`
(visual builder). No DB migration.

## Task 8 files
Added: `modules/Hunt/HuntEngine.php`, `tests/Task8HuntTest.php`,
`docs/THREAT-HUNTING.md`.
Modified: `api/v1/hunt.php` (mode routing; KQL default preserved),
`views/hunt.php` (mode tabs, Sigma textarea, entity profile card). No DB migration.

## Task 7 files
Added: `modules/Intel/{Stix,Taxii,GreyNoise,CIRCL,MISP,OpenCTI,IocScoring,
Enrichment,Aging}.php`, `migrations/0005_task7_intel.sql`,
`tests/Task7IntelTest.php`, `docs/THREAT-INTEL.md`.
Modified: `modules/Intel/FeedRunner.php` (taxii/misp_api/opencti formats via
`config`; STIX via shared parser; removed inline parseStix2),
`api/v1/intel.php` (enrich action + GreyNoise/CIRCL in lookup),
`config/routes.php` (intel/enrich), `cli/worker.php` (IOC aging minute 35).
Migration `0005`: `iocs.score/reputation/last_enriched_at/aged`,
`intel_feeds.config`, extended `intel_feeds.format` ENUM, `intel_enrichment_cache`.

## Task 6 files
Added: `agents/endpoint/collectors_v2.py`, `agents/endpoint/sysmon-config.xml`,
`data_detections/builtin/{win_service_install,win_driver_load_unsigned,
win_wmi_persistence,linux_privesc_setuid}.yml`, `tests/Task6AgentTest.php`,
`docs/ENDPOINT-AGENT.md`.
Modified: `agents/endpoint/agent.py` (optional v2 import + loop wiring, batch
posting, version 2.1.0), `api/v1/agent.php` (data-lake write-through). No DB
migration (events.raw already carries extended fields).

## Task 5 files
Added: `core/OpenSearch.php`, `modules/Search/SearchService.php`,
`api/v1/search.php`, `views/datalake.php`, `deploy/opensearch/*`
(index template, ILM policy, README), `tests/Task5SearchTest.php`,
`docs/DATA-LAKE.md`.
Modified: `api/v1/events.php` (write-through index hook, guarded),
`config/routes.php`, `views/layouts/app.php` (Data Lake nav),
`docker-compose.yml` (`datalake` profile: opensearch + dashboards),
`.env.example` (SEARCH_DRIVER + OPENSEARCH_*). No DB migration.

## Task 4 files
Added: `modules/UEBA/ML/{IsolationForest,DBSCAN,TimeSeries}.php`,
`modules/UEBA/{BehaviorScorer,AccountTakeover,InsiderThreat,PeerGroup}.php`,
`api/v1/ueba.php`, `views/ueba.php`, `migrations/0004_*.sql`,
`tests/Task4UebaTest.php`, `docs/UEBA.md`.
Modified: `cli/worker.php` (hourly UEBA scoring minute 25),
`config/routes.php`, `views/layouts/app.php` (UEBA Risk nav).
Migration `0004`: `ueba_entity_scores`, `ueba_peer_groups`; additive
`ueba_baselines.ewma_value`/`ewma_var`.

## Task 3 files
Added: `modules/Detection/{KillChain,EntityGraph,CampaignDetector,
ThreatActorTracker}.php`, `api/v1/correlation.php`, `views/correlation.php`,
`migrations/0003_*.sql`, `tests/Task3CorrelationTest.php`,
`docs/CORRELATION-ENGINE.md`.
Modified: `modules/Detection/Correlation.php` (runs the four new stages,
guarded), `config/routes.php`, `views/layouts/app.php` (Correlation nav).
Migration `0003`: `attack_chains`, `entity_relationships`, `campaigns`,
`campaign_members`, `threat_actors`, `actor_sightings`.

## Task 2 files
Added: `modules/Detection/{RuleTester,PerformanceScorer,Coverage,
DependencyManager}.php`, `views/detections/coverage.php`,
`migrations/0002_*.sql`, `tests/Task2DetectionTest.php`,
`docs/DETECTION-ENGINE.md`.
Modified: `modules/Detection/Engine.php` (shadow simulation, dependency gate,
eval-time sampling — guarded), `api/v1/detections.php` (versions, simulations,
coverage, performance, tests, dependencies + version snapshots),
`config/routes.php`, `cli/worker.php` (hourly perf recompute),
`views/detections/index.php` (coverage link).

## APIs added
- `GET  /api/v1/sessions` — list caller's active sessions.
- `POST /api/v1/sessions/{id}/revoke` — revoke a session.
- `POST /api/v1/sessions/revoke-others` — revoke all but current.
- `POST /api/v1/auth/refresh` — rotate refresh token, issue new JWT.
- `POST /api/v1/webauthn/register/options` + `/register/verify`.
- `POST /api/v1/webauthn/auth/options` + `/auth/verify`.
All require existing auth (session or bearer) except webauthn auth options,
which are pre-auth by design and rate-limited.

## Security changes
- Sessions bound to device fingerprint + IP; mismatch ⇒ revoke + audit.
- Risk-based auth can force step-up MFA or deny on impossible travel.
- JWT key rotation enables compromise recovery without invalidating config.
- Refresh-token reuse detection revokes the entire token family.

## Known issues / limitations
- WebAuthn attestation verification supports `none` and `packed` (self) only;
  full FIDO metadata chain validation is out of scope this phase.
- DB-backed integration tests cannot run in this dev box (no local MySQL);
  unit tests (TOTP, fingerprint, haversine, JWT, CBOR, key rotation) do run.
- Impossible-travel uses external GeoIP (ipwho.is/ip-api) with on-disk cache;
  offline installs degrade to "unknown" geo (fails open, logged).

## Infrastructure requirements
- Task 1: none beyond existing MySQL + PHP. Optional Redis for session store.
- Tasks 5/17: OpenSearch, Kafka/Redis Streams — **Requires VPS/Container Infra.**
- Task 6: ETW/eBPF collectors — host-level agent deployment.

## Next actions
All roadmap tasks (1–11, 13–19) are application-side complete, and the
2026-06-12 post-deployment live-ops roadmap is complete (see ROADMAP_STATUS.md /
CHANGELOG.md). Recommended follow-ups for a production go-live (not roadmap
items): run the full [DEPLOYMENT_TEST_PLAN.md](DEPLOYMENT_TEST_PLAN.md) against a
real MySQL stack (migrations + DB-backed integration paths), exercise WebAuthn in
a browser, and, for scale targets, stand up OpenSearch + Redis/Kafka and the
worker cluster.

### ⚠ Outstanding owner action (unblocks live analytics)
The worker/queue **cron is not scheduled**, so Correlation (`attack_chains`),
UEBA (`ueba_entity_scores`), and `job_queue` stay empty (validated 2026-06-12 —
worker code runs clean, exit 0; the blocker is scheduling + stalled ingestion,
not a code defect). Add in hPanel (every minute):
`* * * * * cd <app> && /usr/bin/php cli/worker.php >> storage/logs/worker.log 2>&1`
See `docs/PLATFORM_HEALTH_REVIEW.md` and `docs/OPERATIONAL_STATUS.md`.
