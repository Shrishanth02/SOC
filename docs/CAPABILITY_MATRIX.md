# Spectranox — Capability Matrix (Independent Verification)

**Verified:** 2026-06-13 · **Suite:** 151 passed / 0 failed / 603 assertions · **Migrations:** 0001–0019 applied · **Modules:** 20 · **Routes:** 171 · **API files:** 28 · **Views:** 23.
Method: each row cross-checked against committed files, migrations, routes, tests, and live DB. Status reflects code present + tested; "live N/M" reflects current data.

| # | Task / Capability | Status | Evidence (files · migration · API/route · UI · test) | Test coverage |
|---|---|---|---|---|
| 1 | Detection Engine 3.0 (YARA + quality/fatigue) | ✅ Verified | `modules/Detection/{Yara,Quality}.php`, `data_detections/yara/builtin.yar` (8 rules); mig `0010`,`0011`; `DetectionEngine3Test` | 8 tests |
| 2 | OWASP Top 10 (2021) | ✅ Verified | `modules/Detection/Owasp.php`; route `/owasp` + `/api/v1/detections/owasp`; `views/owasp.php`; `OwaspCoverageTest` (6) | live 8/10 |
| 3 | OWASP API Top 10 (2023) | ✅ Verified | `modules/Detection/OwaspApi.php` + 5 `api.*` sensor signals; `/owasp-api`; `views/owasp_api.php`; `OwaspApiCoverageTest` (7) | 7 tests |
| 4 | Web Sensor 3.2 (decode + fingerprint) | ✅ Verified | `agents/spectranox_sensor.php` (v3.2 header, `spectra_decode_layers`/`b64_extract`/`fingerprint`) | behavioral harness |
| 5 | UEBA + AI/ML (EWMA baselines) | ✅ Verified | `modules/UEBA/{Baseline,Anomaly,ML/*}.php`; mig `0004` (ewma cols); `Task5UebaEwmaTest` (4), `Task4UebaTest` | IF/DBSCAN/EWMA |
| 6 | Correlation 3.0 (multi-stage + back-link) | ✅ Verified | `modules/Detection/KillChain.php` (`progressionStages`); mig `0012` (`alerts.correlation_id`); `Task6CorrelationTest` (5) | 5 tests |
| 7 | Threat Intel Platform (feeds + KEV) | ✅ Verified | `modules/Intel/FeedRunner.php` (`parseKev`); mig `0013` (`cve` kind/`kev` fmt); 4 global feeds; `Task7IntelTest` (7) | live 46,018 IOCs |
| 8 | Endpoint Security (5 packs) | ✅ Verified | `data_detections/builtin/{lolbin,sched_task,defense_evasion,registry_hive,linux_revshell}.yml`; `core/Sigma.php` fix; `Task8EndpointTest` (6) | 6 tests |
| 9 | Cloud Security (AWS/GCP/Azure/K8s) | ✅ Verified | 9 `cloud_*.yml`; `Integrations/Normalizer.php` (`k8sAudit`); `core/Sigma.php` slash fix; `Task9CloudTest` (9) | 9 tests |
| 10 | SOAR (21 actions + approval gates) | ✅ Verified | `modules/Playbooks/{Engine,Actions}.php`; mig `0015`,`0016`; `/playbooks/approvals|{id}/approve|deny`; `Task10SoarTest` (2) | 2 + live flow |
| 11 | Threat Hunting (saved + 8 packs) | ✅ Verified | `modules/Hunt/Manager.php`; mig `0018`; `data_hunts/builtin/*.json` (8); `/hunt/packs|save|{id}/run`; `Task11HuntPacksTest` (2) | 8 packs validated |
| 12 | ASM 2.0 (TLS certs + subdomains) | ✅ Verified | `modules/ASM/Certificates.php`; mig `0017` (`asm_certificates`); `/assets/certificates|scan-certs`; `Task12AsmCertTest` (4) | 4 + live fetch |
| 13 | Risk Engine (unified composite) | ✅ Verified | `modules/UEBA/EntityRisk.php`; mig `0014` (`composite_risk`); `/ueba/risk`; `Task13RiskTest` (4) | 4 + live |
| 14 | AI Security (LLM detections) | ✅ Verified | `Integrations/Normalizer.php` (`llm_app`); 5 `llm_*.yml`; `Task14AiSecurityTest` (6) | 6 tests |
| 15 | Zero Trust Analytics (trust score) | ✅ Verified | `core/TrustScore.php`; `/ueba/trust`; `Task15ZeroTrustTest` (5) | 5 + live |
| 16 | SOC Metrics / Exec scorecard | ✅ Verified | `modules/Dashboard/{Metrics,DashboardService}.php`; `views/dashboards.php`; `Task16MetricsTest` (5) | 5 tests |
| 17 | MSSP Enhancements (fleet enrich) | ✅ Verified | `modules/MSSP/TenantManager.php` (`fleetRisk`/`usagePct`); `api/v1/fleet.php`; `Task17MsspFleetTest` (4) | 4 tests |
| 18 | Performance & Scale (indexes + retention) | ✅ Verified | mig `0019` (5 indexes, EXPLAIN-confirmed); `cli/worker.php` batched retention; `Task18PerfTest` (2) | 2 tests |
| 19 | Final Enterprise Review | ✅ Verified | `docs/{FINAL_TRANSFORMATION,SECURITY_COVERAGE,ENTERPRISE_READINESS}_REPORT.md` + this matrix | n/a |

**Operational status:** all capabilities present in code and unit/integration-tested. Live analytics require the **1-minute worker cron** to be scheduled on the host (correlation, UEBA, intel feeds, ASM cert scan, retention). Optional provider/AI features require API keys; the platform degrades gracefully without them.
