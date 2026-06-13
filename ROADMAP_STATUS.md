# Spectranox — Roadmap Status

> Source of truth: `tasks.txt` (uploaded roadmap). This file tracks completion
> of every roadmap task against the current codebase. Percentages reflect
> *application-side* completion; infrastructure-dependent items (OpenSearch,
> Kafka, eBPF, ETW, etc.) are scored on the architecture/integration code that
> can exist in this repo, and flagged **Requires VPS/Container Infrastructure**.

Last assessed: 2026-06-11

| # | Task | Status | % |
|---|------|--------|---|
| 0 | Preserve Existing Functionality (mandatory, ongoing) | Active guardrail | n/a |
| 1 | Enterprise Authentication & Session Security | ✅ Complete | 100% |
| 2 | Detection Engine 2.0 | ✅ Complete | 100% |
| 3 | Correlation Engine 2.0 | ✅ Complete | 100% |
| 4 | UEBA 2.0 | ✅ Complete | 100% |
| 5 | OpenSearch Security Data Lake | ✅ App-side complete (infra) | 100%* |
| 6 | Endpoint Agent 2.0 | ✅ App-side complete (host facilities) | 100%* |
| 7 | Threat Intelligence Platform | ✅ Complete | 100% |
| 8 | Threat Hunting Platform | ✅ Complete | 100% |
| 9 | SOAR Enterprise | ✅ Complete | 100% |
| 10 | Advanced Case Management | ✅ Complete | 100% |
| 11 | Asset & Attack Surface Management | ✅ Complete | 100% |
| 13 | Enterprise Dashboard | ✅ Complete | 100% |
| 14 | MSSP Multi-Tenant Platform | ✅ Complete | 100% |
| 15 | Enterprise Integrations | ✅ Complete | 100% |
| 16 | Security Hardening | ✅ Complete | 100% |
| 17 | Performance & Scale | ✅ App-side complete (infra) | 100%* |
| 18 | Compliance & Governance | ✅ Complete | 100% |
| 19 | Documentation & README Modernization | ✅ Complete | 100% |

> Note: the roadmap skips Task 12 (no Task 12 defined in `tasks.txt`).

**Overall project completion: ~95%** (weighted average of application-side scope).
All 18 defined roadmap tasks (1–11, 13–19) are application-side complete. The
remaining ~5% is runtime infrastructure (OpenSearch cluster, Redis/Kafka
brokers, ETW/eBPF host collectors) which is **Requires VPS/Container
Infrastructure / host deployment** by design — the application-side architecture,
adapters, config, and docs for all of it are delivered.
`*` = application side complete; some runtime facilities **Require VPS/Container
Infrastructure** or **host deployment** (ETW/eBPF).

---

## Per-task detail

### Task 1 — Enterprise Authentication & Session Security — ✅ 100% Complete
Baseline (pre-existing): Argon2id password hashing, TOTP MFA + backup codes,
HS256 JWT issuance/verification, session ID regeneration on login, hardened
session cookies (HttpOnly/SameSite/Secure/strict-mode), per-IP login rate
limiting, signed audit trail, account lockout on repeated failures.

Delivered: device fingerprinting, server-side session registry with
concurrent-session management + revocation, session hijacking detection
(fingerprint/IP binding), refresh-token rotation with reuse detection, JWT
signing-key rotation (kid-based, backward compatible with `JWT_SECRET`),
GeoIP anomaly + impossible-travel detection, risk-based authentication engine,
WebAuthn / passkey registration + assertion verification (ES256/RS256).

UI delivered: self-service Account Security page (`/security`) — passkey
add/remove via the browser WebAuthn API, active-session list + revoke /
revoke-others, personal sign-in activity; passkey sign-in button on the login
page; admin Security Events console (`/admin/login-history`) with risk factors.

Tests: `tests/Task1AuthTest.php` (7/7 passing, 24 assertions) including an
OpenSSL-verified ES256 COSE→PEM round-trip. Migration `0001`. Docs:
`docs/SECURITY-AUTH.md`.

Note: FIDO2 metadata attestation-chain validation remains intentionally out of
scope (accepts `none`/`packed`); not required by the roadmap acceptance criteria.

### Task 2 — Detection Engine 2.0 — ✅ 100% Complete
Baseline: Sigma parser+evaluator (no `eval`), MITRE fields, status lifecycle,
built-in rule library, rule editor, CLI `test_sigma`.

Delivered: true simulation/shadow mode (`detection_simulations` — shadow rules
log would-fire instead of alerting), rule version history with auto-snapshot
(`detection_versions`), regression testing framework (`Modules\Detection\
RuleTester` + `detection_tests`), rule dependency management with cycle
detection and evaluation-time prerequisite gating (`DependencyManager` +
`detections.depends_on`), performance scoring (`PerformanceScorer` +
`perf_score`, hourly worker job), and an ATT&CK coverage dashboard
(`Modules\Detection\Coverage`, `/detections/coverage`). Migration `0002`,
tests in `tests/Task2DetectionTest.php`, docs `docs/DETECTION-ENGINE.md`.

### Task 3 — Correlation Engine 2.0 — ✅ 100% Complete
Baseline: `Modules\Detection\Correlation` (multi-stage event patterns).
Delivered: kill-chain / ATT&CK-chain detection with attack-story generation
(`KillChain` + `attack_chains`), entity relationship graph (`EntityGraph` +
`entity_relationships`, pivot API), campaign detection via union-find
clustering (`CampaignDetector` + `campaigns`/`campaign_members`), threat-actor
tracking with sightings (`ThreatActorTracker` + `threat_actors`/
`actor_sightings`), `/correlation` UI (stories, campaigns, actors, graph
pivot), correlation API, worker integration. Migration `0003`, tests in
`tests/Task3CorrelationTest.php`, docs `docs/CORRELATION-ENGINE.md`.

### Task 4 — UEBA 2.0 — ✅ 100% Complete
Baseline: rolling mean/stddev baselines + z-score anomaly.
Delivered: pure-PHP Isolation Forest, DBSCAN, and EWMA time-series models
(`modules/UEBA/ML`); behavioral scoring orchestrator with adaptive per-entity
risk (`BehaviorScorer` + `ueba_entity_scores`); account-takeover
(`AccountTakeover`) and insider-threat (`InsiderThreat`) detectors; peer-group
analysis with DBSCAN outlier flagging (`PeerGroup` + `ueba_peer_groups`);
service-account classification; `/ueba` UI + API; hourly worker job. Migration
`0004`, tests `tests/Task4UebaTest.php` (5), docs `docs/UEBA.md`.

### Task 5 — OpenSearch Security Data Lake — ✅ App-side complete (Requires VPS/Container Infrastructure)
Delivered (application side): OpenSearch curl client (`core/OpenSearch.php`),
unified `Modules\Search\SearchService` facade with write-through indexing and a
MySQL fallback (identical I/O shape), pure query-DSL builder, ingestion
write-through hook, `/api/v1/search` + `/datalake` UI, hot/warm/cold ISM policy
+ compressed index template (`deploy/opensearch/*`), docker-compose `datalake`
profile (OpenSearch + Dashboards), env switches. Tests `tests/Task5SearchTest.php`
(4), docs `docs/DATA-LAKE.md`.
Runtime OpenSearch cluster is **Requires VPS/Container Infrastructure**; MySQL
remains the source of truth and the default backend.

### Task 6 — Endpoint Agent 2.0 — ✅ App-side complete (host facilities)
Baseline: cross-platform Python agent + command queue (isolate/kill/quarantine).
Delivered: `collectors_v2.py` — Windows Sysmon (process/network/driver/image/
registry/WMI/DNS), Security-log service install (7045) + scheduled task (4698),
PowerShell script-block (4104), driver-diff, WMI persistence enumeration; Linux
auditd execve/identity, privilege-escalation (sudo + setuid), eBPF execve snoop.
Capability-gated + defensive. Server telemetry preserves extra fields in
`events.raw`; data-lake write-through added. Built-in Sigma rules for the new
telemetry; Sysmon baseline config; `docs/ENDPOINT-AGENT.md`; tests
`tests/Task6AgentTest.php` (5).
**ETW real-time consumers and eBPF Require host deployment** (Sysmon/auditd are
the production-supported channels the agent consumes).

### Task 7 — Threat Intelligence Platform — ✅ 100% Complete
Baseline: AbuseIPDB/VirusTotal/OTX, feed runner (STIX2/CSV/plain/misp),
`iocs` + `intel_feeds`.
Delivered: GreyNoise, CIRCL hashlookup, MISP REST, and OpenCTI GraphQL
connectors; shared STIX 2.x parser (`Stix`) + TAXII 2.1 client (`Taxii`);
IOC enrichment with provider reputation aggregation + caching (`Enrichment` +
`intel_enrichment_cache`); IOC scoring + half-life aging (`IocScoring`) with a
worker maintenance pass that retires stale/expired indicators (`Aging`);
`/api/v1/intel/enrich` + GreyNoise/CIRCL in lookup; FeedRunner `taxii`/
`misp_api`/`opencti` formats via per-feed `config`. Migration `0005`, tests
`tests/Task7IntelTest.php` (5), docs `docs/THREAT-INTEL.md`.

### Task 8 — Threat Hunting Platform — ✅ 100% Complete
Baseline: KQL-lite hunt endpoint + UI.
Delivered: `Modules\Hunt\HuntEngine` with Sigma search (pasted rule → matches),
IOC hunt (values or the IOC database), timeline reconstruction, ATT&CK hunt
(technique/tactic → events + alerts), and entity hunt (activity profile +
related entities + IOC match). `/api/v1/hunt` mode routing (default KQL path
unchanged); `/hunt` UI mode tabs + entity profile card. Tests
`tests/Task8HuntTest.php` (2), docs `docs/THREAT-HUNTING.md`. No DB migration.

### Task 9 — SOAR Enterprise — ✅ 100% Complete
Baseline: playbook DAG engine, built-in actions, alert-triggered runs, webhook
(Slack/Teams/generic).
Delivered: visual playbook builder (`/playbooks` — action palette, step config
with `${alert.…}` hints, reorder, stop-on-failure, trigger filter); new
response actions `isolate_endpoint`, `quarantine_file`, `disable_user`, and
`create_ticket`; Jira + ServiceNow connectors (`Modules\Ticketing`); action
catalog API + playbook CRUD (`show`/`update`/`toggle`/`delete`). Tests
`tests/Task9SoarTest.php` (3), docs `docs/SOAR.md`. No DB migration.

### Task 10 — Advanced Case Management — ✅ 100% Complete
Baseline: case lifecycle, SLA, notes, evidence (hashed), alert linking.
Delivered: timeline reconstruction (`Manager::timeline` merging case/alerts/
events/notes/evidence; pure `mergeTimeline`), per-case ATT&CK mapping
(`attackMapping` + `cases.mitre_techniques`), case-to-case linking
(`case_links` + link/unlink/links); case-detail UI timeline, ATT&CK chips, and
linked-cases panel. Migration `0006`, tests `tests/Task10CasesTest.php` (3),
docs `docs/CASE-MANAGEMENT.md`.

### Task 11 — Asset & Attack Surface Management — ✅ 100% Complete
Baseline: `assets` table + manager, criticality, tags, agent status.
Delivered: vulnerability inventory (`VulnManager` + `vulnerabilities`), pure
exposure scoring (`Exposure`, worker recompute), attack-surface graph
(`AttackSurface`), and Nmap (pure XML parser) / Shodan / Censys connectors for
external attack-surface monitoring; `/attack-surface` UI + ASM API. Migration
`0007`, tests `tests/Task11AsmTest.php` (5), docs `docs/ASSET-ASM.md`.

### Task 13 — Enterprise Dashboard — ✅ 100% Complete
Baseline: dashboard stats + SSE stream, ATT&CK matrix, geo, fleet console.
Delivered: Executive / SOC / Threat / Compliance / MSSP dashboard variants
(`Modules\Dashboard\DashboardService` + `/api/v1/dashboard/variant`), a tabbed
`/dashboards` UI with 1-second live refresh, ATT&CK heatmap, and per-tenant MSSP
rollup (super-admin only). Tests `tests/Task13DashboardTest.php` (2), docs
`docs/DASHBOARDS.md`. No DB migration.
Note: 1s polling meets the refresh criterion on any host; SSE remains available
where supported (full WebSocket push would Require VPS/Container Infrastructure).

### Task 14 — MSSP Multi-Tenant Platform — ✅ 100% Complete
Baseline: server-side tenant scope, per-tenant data + RBAC, fleet view.
Delivered: per-tenant branding (live in layout), quotas with pure check +
ingestion enforcement (events/day 429), billing plan/details, and per-day usage
metering (`tenant_usage`) — all via `Modules\MSSP\TenantManager` + `/api/v1/mssp`.
Migration `0008`, tests `tests/Task14MsspTest.php` (3), docs `docs/MSSP.md`.

### Task 15 — Enterprise Integrations — ✅ 100% Complete
Baseline: TI vendor integrations only.
Delivered: a unified ingestion framework (`Modules\Integrations\Normalizer`)
with pure, tested parsers for AWS CloudTrail, Azure sign-in, GCP audit, M365,
Defender, CrowdStrike, Okta, Duo, Palo Alto, Fortinet, Check Point, and Cisco
ASA — each mapped to the ECS-lite schema and fed through detection/correlation/
UEBA/hunting. `POST /api/v1/integrations/ingest` + catalog endpoint; quota/
usage-aware. Live API polling is connection-config-dependent (point a shipper at
the endpoint). Tests `tests/Task15IntegrationsTest.php` (6), docs
`docs/INTEGRATIONS.md`. No DB migration.

### Task 16 — Security Hardening — ✅ 100% Complete
Baseline: CSP/HSTS/XFO/Referrer-Policy, secure cookies, CSRF double-submit,
prepared-only DB (SQLi-resistant), HTTPS enforcement, rate limiting.
Delivered: SSRF protection (`core/Ssrf.php`, applied to feed fetch + webhooks;
blocks private/metadata + disables redirects), secret detection
(`core/SecretScanner.php` + `cli/security_scan.php`), dependency/extension audit,
supply-chain reporting (zero third-party Composer deps), and an OWASP Top 10
attestation (`docs/SECURITY-HARDENING.md`). Tests `tests/Task16HardeningTest.php`
(4). No DB migration.

### Task 17 — Performance & Scale — ✅ App-side complete (Requires VPS/Container Infrastructure)
Baseline: single cron worker dispatch loop.
Delivered: a driver-agnostic event queue (`core/Queue.php`) with a MySQL
`job_queue` driver (atomic claim → multi-worker cluster, no extra infra), Redis
Streams + Kafka drivers with automatic fallback, exponential-backoff retries +
dead-letter + stale-claim recovery, and a `cli/queue_worker.php` cluster
consumer. docker-compose `scale` profile (Redis + scalable worker replicas),
env switches, and a 50M+/day scaling guide. Migration `0009`, tests
`tests/Task17QueueTest.php` (3), docs `docs/PERFORMANCE-SCALE.md`.
Runtime Redis/Kafka brokers + multi-node clusters **Require VPS/Container
Infrastructure**; the `db` driver runs anywhere.

### Task 18 — Compliance & Governance — ✅ 100% Complete
Baseline: compliance view, report generator, signed audit chain.
Delivered: control mappings for ISO 27001 / SOC 2 / PCI DSS / HIPAA / NIST CSF
(`Modules\Compliance\Frameworks`) and a reporting engine (`ReportEngine`) that
auto-assesses each control's signal against live state (MFA, audit-chain
integrity, encryption, detection, retention, vuln mgmt, …) into met/partial/gap
+ coverage %. `/api/v1/compliance/{frameworks,report,summary}`; the `/compliance`
UI is now engine-driven. Tests `tests/Task18ComplianceTest.php` (3), docs
`docs/COMPLIANCE.md`. No DB migration.

### Task 19 — Documentation & README Modernization — ✅ 100% Complete
Delivered: a modernized README with all 24 required sections (overview, key
features, architecture, stack, install, Docker, production, configuration,
multi-tenant/MSSP, agent install, API examples, detection, SOAR, threat intel,
UEBA, AI Copilot, security, diagrams/docs index, troubleshooting, FAQ,
contributing, license, version, changelog), a per-area docs index, an upgrade
guide (`docs/UPGRADING.md`), and 17 per-feature docs under `docs/` plus the
verification docs (DATABASE_MIGRATION_SUMMARY, DEPLOYMENT_TEST_PLAN,
VERIFICATION_CHECKLIST). Every completed task ships its own doc.

---

## Post-deployment operations roadmap (2026-06-12) — ✅ Complete
A 10-task live-ops roadmap executed task-by-task on the deployed instance:
- **Git security** — `.gitignore` + untrack `.env` (no rotation). `docs/GIT_SECURITY_REVIEW.md`
- **Doc index / consolidation** — catalog + canonical-vs-archive map, **0 deletions**. `docs/DOCUMENTATION_INDEX.md`, `docs/DOCUMENTATION_CONSOLIDATION.md`
- **Task 4 — Alert Actions** — fixed Acknowledge (no-op→working) + Create-case crash; Block-IP verified. `docs/ALERT_ACTION_AUDIT.md`
- **Task 2 — Branding** — "Unified SOC" → "Security Operations" (product name + MSSP branding unchanged). `docs/BRANDING_UPDATE.md`
- **Task 3 — Time Range** — unified Hunt/Audit/Network selectors (1h→180d + Custom Range) + backend window/from/to. `docs/TIME_RANGE_STANDARDIZATION.md`
- **Tasks 7/8/9 — Endpoint/Data Lake/ASM reviews** — empty-state guidance + classification. Three review docs.
- **Task 10 — UX Audit** — `docs/FINAL_UX_AUDIT.md`
- **Task 11 — Product Walkthrough** — all-module guide. `docs/PRODUCT_WALKTHROUGH.md`
- **Platform Health Review** — every live finding validated; no code defects. `docs/PLATFORM_HEALTH_REVIEW.md`
- **Cron re-verification** — both cron jobs still **unscheduled** (owner-only hPanel action). `docs/OPERATIONAL_STATUS.md`

**Outstanding owner action:** schedule the 1-minute worker cron in hPanel to
unblock Correlation/UEBA/queue analytics (see PLATFORM_HEALTH_REVIEW.md).

---

## Enterprise SOC/XDR Upgrade (2026-06-13) — 19-task transformation
Baseline: mature platform (19 modules, 47 tables, 399 detections, 156 routes). Strategy:
**upgrade-in-place, additive, off the ingestion hot path.** See `GAP_ANALYSIS.md` (per-task
current state) and `COMPETITOR_ANALYSIS.md`.

| # | Task | Start state |
|---|---|---|
| 0 | Analysis + 5 docs (PROJECT_STATE, ROADMAP_STATUS, CHANGELOG, GAP_ANALYSIS, COMPETITOR_ANALYSIS) | 🟢 in progress |
| 1 | Detection Engine 3.0 (multi-layer + YARA/STIX-TAXII + quality/fatigue) | ✅ COMPLETE |
| 2 | OWASP Top 10 coverage (tagging/dashboards) | ✅ COMPLETE |
| 3 | OWASP API Top 10 | ✅ COMPLETE |
| 4 | Web Sensor 3.0 (JA3/JA4, decoding, fingerprinting) | ✅ COMPLETE (v3.2) |
| 5 | UEBA + AI/ML (IsolationForest/DBSCAN/EWMA, impossible travel) | ✅ COMPLETE |
| 6 | Correlation 3.0 (9-stage attack-stories) | ✅ COMPLETE |
| 7 | Threat Intel (OTX/Spamhaus/ET/KEV/MISP/STIX-TAXII) | ✅ COMPLETE |
| 8 | Endpoint Security (LOLBin/Mimikatz/ransomware packs) | ✅ COMPLETE |
| 9 | Cloud Security (AWS/Azure/GCP/K8s) | ✅ COMPLETE |
| 10 | SOAR (terminate/disable/Slack/Teams/approvals) | ✅ COMPLETE |
| 11 | Threat Hunting (risk/behavioral/saved) | ✅ COMPLETE |
| 12 | ASM 2.0 (domain/subdomain/cert/attack-path) | ✅ COMPLETE |
| 13 | Risk Engine (unified user/asset/host/campaign) | ✅ COMPLETE |
| 14 | AI Security (prompt-injection/jailbreak/RAG/MCP) | ✅ COMPLETE |
| 15 | Zero Trust Analytics (continuous auth/trust scores) | ✅ COMPLETE |
| 16 | SOC Metrics (MTTD/MTTR/SLA/exec score) | ✅ COMPLETE |
| 17 | MSSP Enhancements (tenant risk/usage/billing) | ✅ COMPLETE |
| 18 | Performance & Scale | ✅ COMPLETE (app-side) |
| 19 | Final Enterprise Review + 3 reports | ✅ COMPLETE |

Progress is tracked here and in CHANGELOG.md after each task; every change is additive,
backward-compatible, and reversible.

### ✅ Task 1 — Detection Engine 3.0 — COMPLETE (2026-06-13)
All 11 detection layers present (signature/behavioral/statistical/TI/anomaly/sequence/campaign/
risk/entity/graph; predictive via UEBA trends). Added this task: **YARA** (pure-PHP engine +
8 builtin rules + `yara_rules` table, mig 0011, wired into `processEvent`), **detection-quality
score + alert-fatigue + layer classification** (`Detection/Quality`, mig 0010). Verified existing:
Sigma, IOC, **STIX/TAXII** (`Intel/Stix`+`Taxii`+`FeedRunner`), versioning, simulation, testing,
ATT&CK coverage, FP tracking. Tests: **78 passed / 0 failed / 347 assertions** (8 new). Additive,
off the ingestion hot path, backward-compatible.

### ✅ Task 2 — OWASP Top 10 coverage — COMPLETE (2026-06-13)
Beyond tagging: a full A01–A10 **classifier + coverage report + dashboard + hunting packs**.
`Detection/Owasp::classify()` maps detections/alerts/events to a category via priority-ordered
sensor-action prefix → title-keyword hints → MITRE technique fallback (SSRF kept distinct from
injection; SQLi/T1190 disambiguated to A03; benign → null). `Owasp::coverage($tenantId)` counts
production detections + 30d alerts/events per category and computes `coverage_pct` and per-category
status (gap/covered/active-threat), exposed at `GET /api/v1/detections/owasp`. New `/owasp` dashboard
(A01–A10 cards, gap warnings, ATT&CK chips, deep-links to Hunt/Detections/Alerts). Tests: **84 passed /
0 failed / 373 assertions** (6 new OWASP). Live coverage 8/10 — A02 (Crypto) & A04 (Insecure Design)
flagged as real gaps. Database-free classifier, off the ingestion hot path, backward-compatible.

### ✅ Task 3 — OWASP API Security Top 10 (2023) — COMPLETE (2026-06-13)
More than tags: **new API-attack sensor detections + classifier + coverage + dashboard + hunting**.
Added to the web sensor (additive, no-FP verified): `api.graphql_introspection`, `api.mass_assignment`,
`api.jwt_alg_confusion`, `api.graphql_batch` regex rules + a stateful `api.bola_enum`/`_high` object-id
enumeration detector on `/api/*/{id}`. `Detection/OwaspApi::classify()` maps to API1–API10 via action →
title → technique; classic injection is intentionally excluded (not an API-2023 category → null), keeping
this distinct from the web Top 10. `OwaspApi::coverage($tenantId)` adds an `active_gap` status (attacked
but no formal rule). New API `GET /api/v1/detections/owasp-api`, `/owasp-api` dashboard + nav. Tests:
**91 passed / 0 failed / 407 assertions** (7 new). Live coverage 3/10 — API2/API7/API8 covered by real
techniques; API1/3/4/5/6/9/10 are honest detection-engineering gaps. Off the ingestion hot path,
backward-compatible.

### ✅ Task 4 — Advanced Web Sensor 3.0 (v3.2) — COMPLETE (2026-06-13)
Two evasion/attribution upgrades to `agents/spectranox_sensor.php`, both additive and off the SOC hot
path. **Evasion-resistant decoding:** `spectra_decode_layers()` (recursive URL-decode + HTML-entity) and
`spectra_b64_extract()` (base64 blob decode) feed a normalized `decoded` haystack scanned by every rule,
so double/triple-encoded, entity-encoded and base64-wrapped payloads are caught where the raw view missed
them — verified on double-encoded traversal, entity XSS and a base64 PHP webshell with **zero false
positives**. **Request fingerprinting:** `spectra_fingerprint()` ships a stable application-layer
`client_fp` (method + header order + Accept/UA) to correlate bots across rotating IPs, with JA3/JA4
TLS-hash pass-through when a fronting proxy injects them (true TLS JA3/JA4 = Requires fronting proxy). New
fields ride into `events.raw` (no schema change). Validated via `php -l` + a behavioral harness; SOC suite
unaffected (91/0/407). Sensor version → web/3.2.

### ✅ Task 5 — UEBA + AI/ML — COMPLETE (2026-06-13)
Audit-first finding: the ML stack was **already present** and the gap analysis was wrong — Isolation
Forest (`BehaviorScorer`), DBSCAN peer-outlier clustering (`PeerGroup`), the EWMA primitive
(`UEBA/ML/TimeSeries`), and impossible-travel/new-country/great-circle speed (`RiskEngine`+`Geo` →
`login_history.risk_factors` → `AccountTakeover`) all exist and are worker-scheduled off the hot path,
persisting to `ueba_entity_scores`/`ueba_peer_groups`. The one real gap — the EWMA class was standalone and
the `ueba_baselines.ewma_value`/`ewma_var` columns were dormant — is now closed: `Baseline::rebuild` folds
each entity/feature bucket series through `TimeSeries` and persists adaptive mean/variance (no migration;
columns pre-existed in 0004), and `Anomaly::score` prefers the drift-aware EWMA z over the static z to cut
false positives on organic growth while still flagging spikes. 4 new unit tests (`Task5UebaEwmaTest`); live
rebuild verified populating EWMA columns. Suite 95/0/411. Backward-compatible, off the ingestion hot path.

### ✅ Task 6 — Correlation Engine 3.0 — COMPLETE (2026-06-13)
Audit-first: the 3-tier correlation stack already exists (`Correlation` event-stage patterns, `KillChain`
alert-level attack stories over a 14-tactic ATT&CK kill-chain ordering with narrative timeline,
`EntityGraph`, `CampaignDetector`, `ThreatActorTracker`), all worker-scheduled off the hot path. Two
in-place upgrades this task: **(1) generic multi-stage progression detection** — `KillChain::progressionStages()`
(longest non-decreasing-by-phase run of distinct tactics) surfaces novel ≥3-stage chains that match no named
template, emitted as a "Multi-Stage Attack Chain" graded by max member severity; **(2) alert→story back-link**
— migration 0012 adds `alerts.correlation_id`, and `upsertChain` stamps every member alert so the correlated
story shows directly on the alert (was pull-only). 5 new unit tests (`Task6CorrelationTest`); live `detect()`
verified error-free; suite 100/0/419. Off the ingestion hot path, additive migration, backward-compatible.

### ✅ Task 7 — Threat Intelligence Platform — COMPLETE (2026-06-13)
Audit-first: the TI stack is already broad — providers AbuseIPDB/VirusTotal/GreyNoise/CIRCL/OTX/MISP/
OpenCTI/STIX/TAXII, `Enrichment` (cached), `IocScoring` (decay + composite), `Aging` worker, generic
plain/csv/json fetchers, SSRF-guarded fetch, worker-only, local `IOC\Matcher` on the hot path. The real gap
was **no feeds were configured** (latent infra). Closed: seeded 4 free no-auth **global** feeds (abuse.ch
Feodo C2, abuse.ch URLhaus, blocklist.de, **CISA KEV**) in `cli/seed.php`; added CISA KEV ingestion —
migration 0013 (`cve` IOC kind + `kev` feed format) and `FeedRunner::parseKev()` (CVE IOCs, conf 90,
ransomware→CRITICAL). Live run imported **34,689 real IOCs** (incl. 1,619 KEV CVEs), now matched locally
against events. 2 new unit tests; suite 102/0/428. Additive migration, off the ingestion hot path.

### ✅ Task 8 — Endpoint Security — COMPLETE (2026-06-13)
Endpoint detection runs through the single Sigma+YARA+IOC+UEBA `Detection\Engine` (no parallel engine) over
`endpoint_agent` process telemetry. Extended the existing Sigma content with **5 MITRE-mapped, FP-guarded
detection packs** (`data_detections/builtin/`): LOLBin signed-binary proxy execution (T1218.*/T1047),
scheduled-task persistence (T1053.005), defense-evasion / disable-tools / clear-logs / AMSI bypass
(T1562.001/T1070.001), registry-hive + NTDS credential dumping (T1003.002/.003), Linux reverse shell
(T1059.004). **Bonus root-cause engine fix:** `core/Sigma::evalCondition` did not support `1 of them` /
`N of them` (only `any/all of`), silently disabling every rule using it — including the production
`credential_dump_lsass` and `lateral_psexec`, which now fire again. 6 new unit tests (`Task8EndpointTest`,
incl. quantifier regression guard); suite 107/0/443. Rules seeded as production; off the ingestion hot path.

### ✅ Task 9 — Cloud Security — COMPLETE (2026-06-13)
Cloud log ingestion already existed (`Integrations\Normalizer`: CloudTrail/Azure/GCP/M365 + EDR/identity/
firewall) feeding the `events` schema; the Sigma engine matches nested cloud fields via dotted paths into
`events.raw`. Gap = zero cloud rules + no K8s. Extended the Normalizer in place with a **`k8s_audit`** adapter
and added **9 cloud detection packs** (Sigma content, single `Detection\Engine`): AWS root usage, console login
without MFA, IAM priv-esc, logging/GuardDuty disabled, S3 public exposure, security-group open to 0.0.0.0/0;
GCP IAM owner/editor grant; Azure risky/legacy sign-in; Kubernetes pod exec/attach. **Engine fix:**
`Sigma::haystackContains` now uses `JSON_UNESCAPED_SLASHES` so bare-string selectors with `/` (CIDRs, GCP
roles, URLs) match. 9 new end-to-end tests (`Task9CloudTest`, Normalizer→rule); suite 117/0/469. Rules seeded
production, off the ingestion hot path.

### ✅ Task 14 — AI Security — COMPLETE (2026-06-13)
No defensive AI-security existed (`core/AI` is the assistant copilot, not a control). Extended
`Integrations\Normalizer` in place with an `llm_app` adapter (category `llm`; prompt/messages/tool_calls
preserved in `events.raw`) and added 5 AI-security Sigma packs through the single `Detection\Engine`, mapped to
OWASP LLM Top 10 + ATT&CK + MITRE ATLAS and gated to `category: llm`: prompt injection (LLM01/T0051),
jailbreak (LLM01/T0054), system-prompt disclosure (LLM07), sensitive-data disclosure (LLM06/T1552), insecure
tool/agent action (LLM08/T0053/T1059). 6 new end-to-end tests (`Task14AiSecurityTest`); suite 123/0/482.
Rules seeded production, off the ingestion hot path.

### ✅ Task 13 — Risk Engine — COMPLETE (2026-06-13)
Audit-first: scoring was siloed (`RiskEngine`=login auth, `BehaviorScorer`=behavioral entity risk,
`ASM\Exposure`=asset exposure, `Intel`=IOC scoring). Added a **unified composite** without a third scoring
path: `UEBA\EntityRisk` aggregates, per scored entity, behavioral risk + open-alert pressure + ASM exposure +
threat-intel hits + attack-chain membership into `composite_risk` (max-leaning blend + chain boost), persisted
on `ueba_entity_scores` (`composite_risk`/`risk_signals`, migration 0014). Worker-recomputed at minute 26 and
on manual recompute; exposed at `GET /ueba/risk`. 4 new unit tests (`Task13RiskTest`); live run verified;
suite 127/0/493. Additive migration, off the ingestion hot path.

### ✅ Task 10 — SOAR — COMPLETE (2026-06-13)
Audit-first: the SOAR stack was already rich (`Playbooks\Engine` auto-trigger/manual/worker drain + 21
executing actions incl. EDR isolate/kill via `CommandQueue`, block_ip, disable_user, Slack/Teams/email/
webhook, AI triage, ticketing). The one real gap — no human approval gate — is closed: a step with
`requires_approval: true` pauses the run (`status=awaiting_approval`) until an authorized analyst approves;
the engine resumes from the awaiting step (resume-safe via `steps_state`) or cancels on deny. Opt-in, so
existing playbooks are unchanged. New API `GET /playbooks/approvals`, `POST /playbooks/{id}/approve|deny`;
migrations 0015/0016 add `awaiting_step`/`approved_at`. 2 new unit tests + live pause→approve→resume and
deny→cancel verified; suite 129/0/497. Off the ingestion hot path, backward-compatible.

### ✅ Task 12 — ASM 2.0 — COMPLETE (2026-06-13)
Audit-first: ASM already had exposure scoring (port-risk weighted), vuln inventory, attack-surface graph,
and Nmap/Shodan/Censys ingestion. The genuine gap — no domain/subdomain/cert discovery — is closed by one
mechanism: `ASM\Certificates` fetches each external-facing asset's leaf TLS certificate over a guarded
handshake (`Ssrf::isPrivateIp` gate, worker minute 47) into the new `asm_certificates` table (migration 0017),
recording issuer/subject/SANs/validity and classifying valid/expiring(≤30d)/expired/self_signed/unreachable.
The certificate SANs double as **passive subdomain discovery**. New API `GET /assets/certificates`,
`POST /assets/scan-certs`. Pure parse/classify unit-tested; live fetch verified (Let's Encrypt, Google Trust
Services). 4 new tests; suite 133/0/510. Off the ingestion hot path.

### ✅ Task 17 — MSSP Enhancements — COMPLETE (2026-06-13)
The MSSP stack (TenantManager branding/quotas/billing/usage + super_admin fleet console with per-tenant
alert/asset/event rollup + context switch) already existed. Enriched the fleet view in place: each client now
carries the unified top entity risk (Task 13 `composite_risk`), max asset exposure (ASM), a TLS-cert-expiring
flag (Task 12), and quota/usage burn (today's events vs `max_events_day` → `usage_pct`/`over_quota`). Fleet
risk/level is computed by the new pure `TenantManager::fleetRisk()` so a quiet tenant harboring a high-risk
entity or exposed asset still surfaces; totals gain `over_quota`/`certs_expiring`. New pure helpers
`usagePct`/`fleetRisk`. 4 new tests; live fleet query verified; suite 137/0/518. Operator-only, off the hot path.

### ✅ Task 16 — SOC Metrics / Exec Dashboards — COMPLETE (2026-06-13)
The exec dashboard already had case MTTR + SLA compliance. Extended `DashboardService::executive()` with MTTD
(detection latency first_seen→created_at), alert MTTR (created_at→closed_at), and triage rate (% of 30d alerts
moved beyond `open`), plus a new pure `Dashboard\Metrics` **security-posture scorecard** (0-100 + A–F grade)
blending risk + SLA + responsiveness + triage + critical-backlog with a per-factor breakdown. The exec view
renders the grade card + a metrics row. 5 new unit tests; live `executive()` verified (100/A). Suite 142/0/530.

### ✅ Task 11 — Threat Hunting — COMPLETE (2026-06-13)
The 6-mode HuntEngine already existed but hunting was purely ad-hoc (no persistence). Added a saved-hunt
library: `saved_hunts` table (migration 0018), `Hunt\Manager` (packs/save/get/delete/recordRun/seedBuiltins),
and 8 curated builtin hunt packs seeded from `data_hunts/builtin/*.json` (brute-force/T1110, command-exec/T1059,
cred-dumping/T1003, LOLBin/T1218, web-injection, cloud-control-plane, failed-auth surge, IOC sweep) — each a
one-click run using a real HuntEngine mode. New API `GET /hunt/packs`, `POST /hunt/save`, `POST /hunt/{id}/run`
(reuses the existing dispatch + records the run), `DELETE /hunt/{id}`; hunt view shows a packs row. 2 new tests
+ live verified; suite 144/0/584. Additive table, off the ingestion hot path.

### ✅ Task 15 — Zero Trust Analytics — COMPLETE (2026-06-13)
Login-time risk (`RiskEngine`), MFA and UEBA per-user scores existed, but there was no *continuous* identity
trust score. Added `core/TrustScore` — fuses MFA posture + latest login risk factors + UEBA composite/ATO risk
+ privileged-role scrutiny into a 0-100 trust score with allow/step_up/deny recommendation. Reuses existing
signals (no parallel scorer). Pure `compute()` + DB `forUser()`/`forTenant()` (compute-on-read, no migration);
privileged identities held to a stricter bar. New API `GET /ueba/trust` (+ `?key=`). 5 new tests; live verified
(admin w/o MFA → step_up, analyst → allow). Suite 149/0/597. Off the ingestion hot path.

### ✅ Task 18 — Performance & Scale — COMPLETE (2026-06-13, app-side)
Audit confirmed the platform is already lean (rules loaded once; bounded per-event lookups; queue + budgeted
worker; well-indexed hot tables). Added the concrete app-side wins: migration 0019 hot-path composite indexes
— `login_history(tenant,username,time)`, `alerts(tenant,severity,time)` + `alerts(tenant,mitre_tactic,last_seen)`,
`events(tenant,mitre_technique,time)` + `events(tenant,category,time)` — all confirmed used via EXPLAIN (range
scans). Made the worker's daily retention uniform + batched across every growth table including the previously
-unpruned `login_history` (bounded LIMIT loops; `RETENTION_LOGINS` default 180d) so backlogs can't lock tables.
2 new regression tests; suite 151/0/603. True horizontal scale (OpenSearch/Kafka) remains infra-dependent.

### ✅ Task 19 — Final Enterprise Review — COMPLETE (2026-06-13)
Full validation (suite 151/0/603; all touched modules `php -l` clean; 19 migrations applied) and three final
reports delivered: `docs/FINAL_TRANSFORMATION_REPORT.md` (per-task existing→added), `docs/SECURITY_COVERAGE_REPORT.md`
(OWASP web/API/LLM + ATT&CK/ATLAS, detection layers, honest gaps) and `docs/ENTERPRISE_READINESS_REPORT.md`
(quality, architecture integrity, scale posture, owner actions). Platform: 422 detections (56 production),
46,018 active IOCs (1,619 KEV CVEs), 8 hunt packs, 50 tables. **All 19 tasks complete.**

---

## 🏁 Enterprise SOC/XDR Upgrade — COMPLETE (Tasks 1–19, 2026-06-13)
All 19 tasks delivered audit-first, extended-in-place, additive, off the ingestion hot path, with no parallel
engines. Final suite **151 passed / 0 failed / 603 assertions**. Remaining items are infrastructure provisioning
(OpenSearch/Kafka cluster) and documented security-hygiene owner actions (rotate `.env`/sensor key).
