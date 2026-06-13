# Gap Analysis — Enterprise SOC/XDR Upgrade

_Spectranox · 2026-06-13 · current state vs. the 19-task enterprise mission_

Legend: **✅ Done** (production) · **🟡 Partial** (exists, needs upgrade) · **🔴 Missing** (build new).
Guiding rule: **upgrade in place, no duplicates, additive, off the ingestion hot path.**

## Current platform baseline (verified)
- 19 modules · 47 DB tables · 9 migrations · 156 routes · 399 detection rules (33 production).
- Detection module (11): `Engine, Correlation, Coverage, DependencyManager, EntityGraph, KillChain, PerformanceScorer, RuleTester, Scoring, ThreatActorTracker, CampaignDetector`.
- Core security: `RiskEngine, Sigma, AI, Geo, OpenSearch, Queue, Ssrf, SecretScanner, WebAuthn, SessionManager, RateLimit, Audit (HMAC chain)`.
- Ingestion hot path (`Detection\Engine::processEvent`) = **local-only** (IOC + Sigma + UEBA anomaly), **no external calls** — must stay that way.

## Per-task gap map

### Task 1 — Detection Engine 3.0  → ✅ COMPLETE (2026-06-13)
- ✅ Sigma (`core/Sigma`, 399 rules), IOC (`IOC/Matcher`), behavioral/anomaly (`UEBA`), statistical (UEBA EWMA), TI (`Intel`), sequence (`KillChain`), campaign (`CampaignDetector`), risk-based (`Scoring`), entity-centric (`EntityGraph`), correlation (`Correlation`).
- ✅ Rule versioning (`detection_versions`), simulation (`detection_simulations`), testing (`RuleTester`/`detection_tests`), perf/health (`PerformanceScorer`, `perf_score`), ATT&CK coverage (`Coverage`), FP rate (`fp_rate`).
- ✅ **STIX/TAXII** — VERIFIED already implemented (`Intel/Stix::extractIocs` parses STIX-2 patterns; `Intel/Taxii::poll` polls TAXII-2.1 collections; `FeedRunner` dispatches `stix2`/`taxii`/`misp`/`opencti`). _(Gap analysis corrected — these were not missing.)_
- ✅ **YARA** — NEW pure-PHP YARA-lite engine (`Detection/Yara`): text/regex/hex strings, `nocase`/`wide`, `any|all|N of them`, boolean `and/or/not` + parens. 8 production built-in rules (`data_detections/yara/builtin.yar`: webshell, cmd-exec, mimikatz, PowerShell cradle, LOLBin, reverse-shell, encoded PHP). Wired into `Engine::processEvent` (content layer) → alerts `source_type=yara`. `yara_rules` table (migration 0011). 8 unit tests + e2e verified (no FPs on benign).
- ✅ **Detection-quality score + alert-fatigue + layer classification** — `Detection/Quality` (migration 0010), worker-recomputed, surfaced in the Detections list.
- 🟡 **Predictive** layer — addressed at a basic level via UEBA risk trends; deepened in Task 5 (UEBA ML).

### Task 2 — OWASP Top 10 (web) → ✅ COMPLETE (2026-06-13)
- ✅ Injection/XSS/SSRF/path/auth detections in the sensor + Sigma (pre-existing).
- ✅ **A01–A10 classifier** — `Detection/Owasp::classify()` maps a detection/alert/event to an OWASP category from (1) web-sensor action prefix (priority-ordered so `ssrf.*`→A10 is not swallowed by injection), (2) title keyword hints (disambiguates the broad T1190 technique, e.g. SQLi alert→A03 not A01), (3) MITRE technique exact/base fallback. Unknown/benign → `null` (no forced mapping).
- ✅ **Coverage report** — `Owasp::coverage($tenantId)` counts production detections, 30-day alerts and events per category; computes `coverage_pct`, `covered/total`, and per-category `status` (gap / covered / active-threat). Exposed at `GET /api/v1/detections/owasp`.
- ✅ **Dashboard** — `/owasp` (nav: OWASP Top 10) — A01–A10 cards with status, detection/alert/event counts, coverage-gap warnings, ATT&CK technique chips, and deep-links to Threat Hunting (pre-filled `hunt` query) + filtered Detections + Alerts.
- ✅ **Hunting packs** — each category carries a `hunt` KQL-style query surfaced as a one-click Hunt link.
- Tests: 6 unit tests (`OwaspCoverageTest`, 26 assertions) — classify by action / ssrf-vs-injection / title-disambiguation / technique-fallback / unknown-null / all-ten-well-formed. Live coverage verified 8/10 (A02 Crypto, A04 Insecure-Design flagged as genuine gaps). Database-free classifier, off the ingestion hot path.

### Task 3 — OWASP API Top 10 (2023) → ✅ COMPLETE (2026-06-13)
- ✅ **API-specific sensor detections (new)** — added to `agents/spectranox_sensor.php` (additive `$RULES` + one stateful detector): `api.graphql_introspection` (API9 schema recon), `api.mass_assignment` (API3, privilege fields set truthy in body/params; JSON + form, no-FP verified), `api.jwt_alg_confusion` (API2, jku/x5u/kid key-injection), `api.graphql_batch` (API4, batched-query resource consumption), and `api.bola_enum`/`api.bola_enum_high` (API1, stateful object-id enumeration on `/api/*/{id}` per-IP/10-min window, thresholds 40/120).
- ✅ **API1–API10 classifier** — `Detection/OwaspApi::classify()` maps detections/alerts/events via action prefix → title hints → MITRE technique. Classic injection is **intentionally excluded** (not an API-2023 category) and classifies to null, keeping this view distinct from the web Top 10.
- ✅ **Coverage report + API** — `OwaspApi::coverage($tenant)` (production detections + 30d alerts/events per category, `active_gap` status when attacked-but-unmapped); `GET /api/v1/detections/owasp-api`.
- ✅ **Dashboard + hunting** — `/owasp-api` (nav: OWASP API Top 10) — API1–API10 cards, gap / active·gap warnings, ATT&CK chips, one-click Hunt + Detections/Alerts deep-links.
- Tests: 7 unit tests (`OwaspApiCoverageTest`, 34 assertions). Live coverage 3/10 (API2/API7/API8 covered by real techniques; API1/3/4/5/6/9/10 are honest gaps where formal detection rules are still needed). Suite 91/0/407. Database-free classifier, off the ingestion hot path.

### Task 4 — Web Sensor 3.0 → ✅ COMPLETE (2026-06-13, v3.2)
- ✅ 90+ rules incl. new API-attack signals (Task 3), stateful brute/cred-stuffing/BOLA, MITRE-mapped, HMAC-signed.
- ✅ **Evasion-resistant decoding** — `spectra_decode_layers()` recursively URL-decodes (defeats double/triple-encoding, e.g. `%252e%252e`) + HTML-entity decodes (`&#x3c;`/`&lt;`); `spectra_b64_extract()` decodes long base64 blobs (defeats base64-wrapped webshells/serialized payloads). All rules now also scan this normalized `decoded` haystack. Verified: double-encoded traversal, entity-encoded XSS and base64 PHP-webshell are now caught where the raw view missed them — **no false positives** on benign/base64 tokens.
- ✅ **Request fingerprinting** — `spectra_fingerprint()` ships a stable application-layer client fingerprint (`client_fp`: hash of method + header order + Accept/UA) to correlate bot infrastructure across rotating IPs, plus `request.header_order`. **JA3/JA4 TLS** hashes are passed through when a fronting proxy/CDN injects them (`X-JA3-Hash`/`X-JA4`/`CF-JA3-Hash`) — true TLS-layer JA3/JA4 computation remains **Requires fronting proxy** (PHP auto_prepend cannot read the ClientHello on shared hosting). New fields ride into `events.raw` (no schema change).
- 🟡 Deferred to later tasks: MFA-fatigue / session-hijack / business-logic abuse (UEBA Task 5 + Correlation Task 6).

### Task 5 — UEBA + AI/ML → ✅ COMPLETE (2026-06-13)
- ✅ **VERIFIED already implemented (gap analysis corrected — these were NOT missing):** Isolation Forest (`UEBA/ML/IsolationForest`, used by `BehaviorScorer`, 80 trees), DBSCAN (`UEBA/ML/DBSCAN`, used by `PeerGroup` for peer-outlier detection), EWMA primitive (`UEBA/ML/TimeSeries`), impossible-travel + new-country + great-circle speed (`core/RiskEngine` via `core/Geo` lat/lon, writing `login_history.risk_factors`, consumed by `UEBA/AccountTakeover`), per-entity risk/behavior/ATO/insider/peer-outlier scores persisted in `ueba_entity_scores`, peer baselines in `ueba_peer_groups`. Worker-scheduled (Baseline min 5; BehaviorScorer+PeerGroup min 25), all off the ingestion hot path.
- ✅ **NEW this task — adaptive EWMA baselines:** `Baseline::rebuild` now folds each entity/feature's ordered 5-min bucket series through `TimeSeries` and persists the recency-weighted mean/variance into the previously-dormant `ueba_baselines.ewma_value`/`ewma_var` columns (no migration — columns pre-existed in mig 0004). `Anomaly::score` now computes both the static z and the EWMA z and **prefers the adaptive EWMA deviation**, so gradual organic growth no longer false-positives while sudden spikes still flag (z_static/z_ewma both returned for transparency). 4 new unit tests (`Task5UebaEwmaTest`). Live baseline rebuild verified populating the EWMA columns. Suite 95/0/411.

### Task 6 — Correlation Engine 3.0 → ✅ COMPLETE (2026-06-13)
- ✅ **VERIFIED already implemented:** 3-tier correlation — `Correlation` (event-stage patterns → alerts), `KillChain` (alert-level attack stories across a **14-tactic ATT&CK kill-chain ordering** with narrative timeline → `attack_chains`), `EntityGraph` (co-occurrence graph → `entity_relationships`), `CampaignDetector` (union-find IOC clustering → `campaigns`/`campaign_members`), `ThreatActorTracker` (attribution → `actor_sightings`). All worker-scheduled (Correlation every minute), off the ingestion hot path.
- ✅ **NEW — generic multi-stage progression detection:** `KillChain::progressionStages()` (longest non-decreasing-by-phase run of distinct tactics) surfaces **novel** attack chains that match none of the 5 named templates but still progress through ≥3 ordered kill-chain stages on one pivot — emitted as a "Multi-Stage Attack Chain" story graded by max member severity. Previously such chains produced no story.
- ✅ **NEW — alert→story back-link:** migration `0012` adds `alerts.correlation_id` (+ index); `KillChain::upsertChain` stamps every member alert with its chain id, so an analyst sees the correlated attack story directly on the alert (was pull-only via `attack_chains.alert_ids`). 5 new unit tests (`Task6CorrelationTest`). Live `detect()` verified error-free; suite 100/0/419.
- _(Spawned follow-up: `alerts.acknowledged_at`/`acknowledged_by` schema drift — pre-existing, tracked separately.)_

### Task 7 — Threat Intel Platform → ✅ COMPLETE (2026-06-13)
- ✅ **VERIFIED already implemented:** providers AbuseIPDB, VirusTotal, GreyNoise, CIRCL, **OTX**, **MISP** (API + JSON export), **STIX/TAXII** (`Stix`/`Taxii`), OpenCTI; `Enrichment` (provider-routed, 6h-cached); `IocScoring` (exponential confidence decay + composite score); `Aging` worker (retires stale IOCs); generic `plain`/`csv`/`json` fetchers; `iocs` store with `score`/`reputation`/`aged`; SSRF-guarded fetch; worker-only (off hot path); local `IOC\Matcher` on the hot path.
- ✅ **NEW — active feed coverage:** the infra was latent (no feeds configured). Seeded 4 free, no-auth **global** feeds in `cli/seed.php` (worker-pulled): abuse.ch Feodo Tracker C2 IPs, abuse.ch URLhaus malicious URLs, blocklist.de attacker IPs, and the **CISA KEV catalog**. Live run imported **34,689 real IOCs** (incl. 1,619 KEV CVEs) — now matched locally against ingested events.
- ✅ **NEW — CISA KEV ingestion:** migration `0013` adds a `cve` IOC kind + `kev` feed format; `FeedRunner::parseKev()` parses the KEV JSON into CVE IOCs (confidence 90; ransomware-linked → CRITICAL). 2 new unit tests; verified against the live CISA catalog (1,619 CVEs).
- 🟡 Spamhaus DROP / Emerging Threats deferred — they publish CIDR ranges, which the value-based IOC matcher doesn't model (would need CIDR-IOC support); abuse.ch + blocklist.de cover the same IP-reputation need with parseable formats.

### Task 8 — Endpoint Security → ✅ COMPLETE (2026-06-13)
- ✅ **VERIFIED already implemented:** `agents/endpoint/` (Python collector → `endpoint_agent` telemetry: process_name/parent_process/command_line/file_hash…), `EDR` command queue + isolate, `Assets` heartbeat/registration; detection runs through the single Sigma+YARA+IOC+UEBA `Detection\Engine` (no parallel engine). Existing process rules: LSASS dumping, psexec lateral, office-macro children, encoded PowerShell, shadow-copy ransomware; persistence rules: registry-Run, service install, WMI; YARA: Mimikatz/PowerShell-cradle/certutil LOLBin.
- ✅ **NEW — 5 endpoint detection packs** (extended the existing Sigma content, `data_detections/builtin/`, all MITRE-mapped, false-positive-guarded): LOLBin signed-binary proxy execution (mshta/regsvr32/rundll32/installutil/cmstp/msbuild/wmic — T1218.*/T1047), scheduled-task persistence (T1053.005), defense-evasion (disable Defender / clear logs / AMSI bypass — T1562.001/T1070.001), registry-hive + NTDS credential dumping (T1003.002/.003), Linux reverse/interactive shell (T1059.004).
- ✅ **ENGINE FIX (root cause):** the Sigma condition evaluator did not understand `1 of them` / `N of them` (only `any/all of`), so every rule using `1 of them` was **silently dead** — including the production `credential_dump_lsass` and `lateral_psexec`. Unified the quantifier handler in `core/Sigma::evalCondition` (numeric/any/all); both previously-dead rules now fire. 6 new unit tests (`Task8EndpointTest`, incl. quantifier regression guard); suite 107/0/443. Rules seeded as production.

### Task 9 — Cloud Security → ✅ COMPLETE (2026-06-13)
- ✅ **VERIFIED already implemented:** cloud log ingestion (`Integrations\Normalizer` — `aws_cloudtrail`, `azure_signin`, `gcp_audit`, `m365` + EDR/identity/firewall vendors) via `POST /api/v1/integrations`, normalizing into the `events` schema; the Sigma engine matches nested cloud fields via dotted paths into `events.raw`. Gap = **zero cloud detection rules** + no K8s ingestion.
- ✅ **NEW — Kubernetes ingestion:** extended `Normalizer` (in place, not a new module) with a `k8s_audit` adapter (verb:subresource action, sourceIPs, user, responseStatus → category `cloud`).
- ✅ **NEW — 9 cloud detection packs** (Sigma content, run through the single `Detection\Engine`): AWS root-account usage (T1078.004), console login without MFA, IAM privilege escalation (T1098), logging/GuardDuty disabled (T1562.008), S3 public-exposure change (T1530), security-group opened to 0.0.0.0/0 (T1190); GCP IAM owner/editor grant (T1098); Azure risky/legacy-auth sign-in (T1078.004); Kubernetes exec/attach into pod (T1609/T1610).
- ✅ **ENGINE FIX:** `Sigma::haystackContains` now uses `JSON_UNESCAPED_SLASHES`, so bare-string selectors containing `/` (CIDRs `0.0.0.0/0`, GCP `roles/owner`, URLs, paths) match correctly — previously they never did. 9 new end-to-end tests (`Task9CloudTest`: Normalizer → rule); suite 117/0/469. Rules seeded production, off the ingestion hot path.

### Task 10 — SOAR → ✅ COMPLETE (2026-06-13)
- ✅ **VERIFIED already implemented (gap analysis corrected):** `Playbooks\Engine` (auto-trigger on alert, manual run, worker drain) + 21 executing `Actions` — incl. `isolate_endpoint`/`kill_process`/`quarantine_file` (via `EDR\CommandQueue` → agent), `block_ip`/`unblock_ip`, `disable_user`, `notify_slack`/`notify_teams`/`notify_email`/`notify_webhook`, enrichment, AI triage, ticketing, case ops. Recorded in `playbook_runs`.
- ✅ **NEW — human approval gates for destructive steps:** a step opting in with `requires_approval: true` pauses the run (`status=awaiting_approval`) until an authorized analyst approves; `Engine` resumes from the awaiting step (resume-safe via `steps_state`) on approve, or cancels on deny. Backward-compatible (existing playbooks without the flag run unchanged). New API: `GET /playbooks/approvals`, `POST /playbooks/{id}/approve|deny` (perm `playbook.run`, tenant-scoped). Migrations 0015/0016 add `awaiting_step`/`approved_at` (reused existing `approval_state`/`approved_by`).
- 2 new unit tests (`Task10SoarTest`, pure gate logic) + live end-to-end flow verified (pause→approve→resume→succeeded; deny→cancelled). Suite 129/0/497. Off the ingestion hot path.

### Task 11 — Threat Hunting → ✅ COMPLETE (2026-06-13)
- ✅ **VERIFIED already implemented:** `Hunt\HuntEngine` 6-mode hunting (KQL-lite/Sigma/IOC/Timeline/ATT&CK/Entity) over events+alerts, KQL parser, AI NL-hunt assistant, CSV export. Gap = no persistence (purely ad-hoc).
- ✅ **NEW — saved hunts + curated packs:** `saved_hunts` table (migration 0018; builtin global + tenant-scoped), `Hunt\Manager` (packs/save/get/delete/recordRun/seedBuiltins). 8 builtin hunt packs seeded from `data_hunts/builtin/*.json` (same pattern as detections/playbooks): Brute-Force (T1110), Command Execution (T1059), Credential Dumping (T1003), LOLBin Proxy (T1218), Web Injection, Cloud Control-Plane Risk, Failed-Auth Surge, Active IOC Sweep — each a one-click run using a real HuntEngine mode.
- ✅ **API + UI:** `GET /hunt/packs`, `POST /hunt/save`, `POST /hunt/{id}/run` (reuses the existing mode dispatch + records the run), `DELETE /hunt/{id}`; hunt view shows a one-click "Hunt packs" row.
- 2 new unit tests (`Task11HuntPacksTest`, 54 assertions validating every pack is runnable) + live verified (8 packs, attack pack executes, re-seed idempotent). Suite 144/0/584. Off the ingestion hot path.

### Task 12 — ASM 2.0 → ✅ COMPLETE (2026-06-13)
- ✅ **VERIFIED already implemented:** `ASM\Exposure` (per-asset score w/ port-risk weighting, worker min 45), `ASM\VulnManager`, `ASM\AttackSurface` (org→asset→port→vuln graph), `ASM\Nmap`/`Shodan`/`Censys` ingestion; `assets`/`vulnerabilities` tables.
- ✅ **NEW — TLS certificate inventory + expiry monitoring + subdomain discovery:** `ASM\Certificates` fetches each external-facing asset's leaf cert over a guarded TLS handshake (`Ssrf::isPrivateIp` gate; worker min 47) and records issuer/subject/SANs/validity into the new `asm_certificates` table (migration 0017). Classifies `valid`/`expiring`(≤30d)/`expired`/`self_signed`/`unreachable`. The cert's **SANs double as passive subdomain discovery**. Pure `parseCert`/`daysToExpiry`/`classify` are unit-tested; live fetch verified against real hosts (Let's Encrypt, Google Trust Services). New API `GET /assets/certificates`, `POST /assets/scan-certs`.
- 4 new unit tests (`Task12AsmCertTest`); suite 133/0/510. Off the ingestion hot path.

### Task 13 — Risk Engine → ✅ COMPLETE (2026-06-13)
- ✅ **VERIFIED division of labor (no parallel scorer):** `core/RiskEngine` = login/auth risk only (GeoIP, impossible-travel → `login_history`); `UEBA\BehaviorScorer` = behavioral entity risk (IsolationForest+ATO+insider) → `ueba_entity_scores`; `ASM\Exposure` = per-asset exposure; `Intel` = IOC scoring. These were siloed.
- ✅ **NEW — unified composite entity risk:** `UEBA\EntityRisk` aggregates, per scored entity (user/host/ip), behavioral risk + open-alert pressure (severity-weighted) + ASM exposure + threat-intel hits + attack-chain membership into one `composite_risk` (max-leaning weighted blend + chain boost). Persisted on `ueba_entity_scores` (`composite_risk`, `risk_signals` — migration 0014, additive). Worker-recomputed at minute 26 (after BehaviorScorer); also on manual `/ueba/recompute`. Exposed at `GET /ueba/risk` (top-200 by composite). Extends the existing UEBA store/endpoint — not a third scoring path.
- 4 new unit tests (`Task13RiskTest`, pure composite math); live run verified (alert pressure → composite). Suite 127/0/493. Off the ingestion hot path.

### Task 14 — AI Security → ✅ COMPLETE (2026-06-13)
- ✅ `core/AI` (Anthropic copilot) is the *assistant* feature (with PII redaction + budget); it is not a defensive control. No defensive AI-security existed.
- ✅ **NEW — LLM-app telemetry ingestion:** extended `Integrations\Normalizer` in place with an `llm_app` adapter (category `llm`; prompt/messages/tool_calls preserved in `events.raw`) — ingested via the existing `POST /api/v1/integrations`. No new module/engine.
- ✅ **NEW — 5 AI-security detection packs** (Sigma content through the single `Detection\Engine`, mapped to OWASP LLM Top 10 + ATT&CK + MITRE ATLAS, gated to `category: llm` to avoid FPs on general traffic): prompt injection (LLM01 / ATLAS T0051), jailbreak (LLM01 / T0054), system-prompt disclosure (LLM07), sensitive-data disclosure (LLM06 / T1552), insecure tool/agent action (LLM08 / T0053 / T1059).
- 6 new end-to-end tests (`Task14AiSecurityTest`: Normalizer→rule); suite 123/0/482. Rules seeded production, off the ingestion hot path.

### Task 15 — Zero Trust Analytics → ✅ COMPLETE (2026-06-13)
- ✅ **VERIFIED already implemented:** login-time `RiskEngine::assess()` (impossible-travel/new-country/new-device/failures → `login_history.risk_factors`, action allow/step_up/deny), `SessionManager`/`WebAuthn`, MFA enforcement, UEBA per-user scores. Gap = no *continuous* per-identity trust score.
- ✅ **NEW — continuous trust scoring:** `core/TrustScore` fuses MFA posture + latest login risk factors (`login_history`) + UEBA behavioural risk (`composite_risk`/`ato_score`) + privileged-role scrutiny into a 0-100 **trust score** with an allow/step_up/deny recommendation. Reuses existing signals (no parallel scorer, no duplication of `EntityRisk`). Pure `compute()` + DB-backed `forUser()`/`forTenant()` (compute-on-read, no migration). Privileged identities (super_admin/tenant_admin/engineer) held to a stricter bar (step-up <90 vs <70).
- ✅ **API:** `GET /ueba/trust` (all users, lowest-trust first) and `GET /ueba/trust?key=<user>` (one identity with factor breakdown).
- 5 new unit tests (`Task15ZeroTrustTest`); live verified (admin w/o MFA → step_up via privileged bar; analyst → allow). Suite 149/0/597. Off the ingestion hot path.

### Task 16 — SOC Metrics & Exec Dashboards → ✅ COMPLETE (2026-06-13)
- ✅ **VERIFIED already implemented:** 5 dashboard variants (exec/soc/threat/compliance/mssp) in `Dashboard\DashboardService`; the exec variant already computed case MTTR + SLA compliance.
- ✅ **NEW — full SOC KPI set + executive scorecard:** extended `executive()` with **MTTD** (detection latency `first_seen`→`created_at`, minutes), **alert MTTR** (`created_at`→`closed_at`, hours), and **triage rate** (% of 30d alerts moved beyond `open`). Added `Dashboard\Metrics` — a pure, tested **security-posture scorecard** (0-100 + A–F grade) blending risk (30) + SLA (25) + responsiveness/MTTR (20) + triage (15) + critical-backlog (10), returned with a per-factor breakdown.
- ✅ **UI:** `views/dashboards.php` exec tab now shows the posture grade card (color-graded A–F) + a metrics row (MTTD / alert MTTR / triage rate / case MTTR / SLA).
- 5 new unit tests (`Task16MetricsTest`, pure scorecard math); live `executive()` verified (score 100/A with factor breakdown). Suite 142/0/530. Tenant-scoped, off the ingestion hot path.

### Task 17 — MSSP Enhancements → ✅ COMPLETE (2026-06-13)
- ✅ **VERIFIED already implemented:** `MSSP\TenantManager` (branding/quotas/billing + `enforce`/`recordUsage` writing `tenant_usage`), `super_admin`-only fleet console (`/api/v1/fleet`) with per-tenant alert/asset/event rollup + tenant-context switch; operator/home tenant excluded from client lists.
- ✅ **NEW — enriched fleet posture:** `fleet.php` now folds in the **unified entity risk** (Task 13 `ueba_entity_scores.composite_risk`), **max asset exposure** (ASM), **TLS-cert-expiring** flag (Task 12), and **quota/usage burn** (today's `tenant_usage.events` vs `tenants.quotas.max_events_day` → `usage_pct`/`over_quota`). Fleet risk/level is now computed by `TenantManager::fleetRisk()` so a *quiet* tenant that nonetheless harbors a high-risk entity or exposed asset still surfaces (previously only alert counts drove risk). Totals gain `over_quota` + `certs_expiring`. New pure helpers `usagePct()`/`fleetRisk()`.
- 4 new unit tests (`Task17MsspFleetTest`); live fleet query verified (composite risk/exposure/usage resolve per tenant). Suite 137/0/518. Operator-only, off the ingestion hot path.

### Task 18 — Performance & Scale → ✅ COMPLETE (2026-06-13)
- ✅ **VERIFIED already solid:** `Queue` (db/redis/kafka), self-budgeted worker (45s deadline guard, per-tenant correlation cursor), OpenSearch write-through fallback, `PerformanceScorer` (per-rule eval-cost sampling). Hot path lean — `Detection\Engine` loads Sigma/YARA rules once in the constructor; per-event work is bounded single-entity lookups (IOC via `idx_iocs_lookup`, UEBA baseline via unique key). Hot tables already well-indexed (events: tenant+time/sev/src_ip/user/action; alerts: tenant+status, +correlation from 0012).
- ✅ **NEW — hot-path composite indexes (migration 0019):** added `login_history(tenant_id,username,occurred_at)` (TrustScore/RiskEngine), `alerts(tenant_id,severity,created_at)` + `alerts(tenant_id,mitre_tactic,last_seen)` (fleet/dashboard + KillChain), `events(tenant_id,mitre_technique,occurred_at)` + `events(tenant_id,category,occurred_at)` (technique hunts + UEBA baselines). `EXPLAIN` confirms each is used (range scans, not full-table).
- ✅ **NEW — uniform batched retention:** the worker's daily prune now covers **every** growth table (events/alerts/audit_log + the previously-unpruned `login_history`) with bounded `LIMIT` batch loops, so a large backlog can't lock a table or blow the worker budget (`RETENTION_LOGINS` default 180d). 
- 2 new regression tests (`Task18PerfTest`, assert indexes exist); suite 151/0/603. _(True horizontal scale — OpenSearch cluster/Kafka — remains Requires VPS/Container Infrastructure, app-side adapters present.)_

### Task 19 — Final Enterprise Review → 🔴 (do last)
- 🔴 Security/architecture/detection/scale/MSSP/perf/UX review + 3 reports.

## Execution principle (applies to every task)
1. **Hot path untouched** — all heavy work (enrichment, ML, correlation, TI feeds) runs in the **worker (cron)**, never inline in `processEvent`.
2. **Additive migrations only** — new tables/nullable columns, guarded for unmigrated installs; backups + `php -l` per change.
3. **Upgrade existing modules** — extend `Detection/*`, `UEBA/*`, `Intel/*`; never duplicate.
4. **Per task:** Impact / Compatibility / Regression / Migration / Rollback, commit, update docs.
