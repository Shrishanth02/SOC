# Spectranox — Feature Inventory (Verified 2026-06-13)

## Modules (20 · `modules/`)
Alerts, ASM, Assets, Cases, Compliance, Dashboard, Detection, EDR, Hunt, Integrations, Intel, IOC, MSSP,
Playbooks, Reports, Response, Search, Ticketing, UEBA — plus `core/` services (Auth, RiskEngine, TrustScore,
Sigma, Geo, Ssrf, Queue, Crypto, AI, DB, Http).

## API endpoints (28 files · `api/v1/`)
admin, agent, ai, alerts, assets, attack_matrix, cases, clients, compliance, correlation, dashboard,
detections, events, fleet, geo, hunt, integrations, intel, iocs, mssp, playbooks, reports, search, sessions,
ueba, webauthn (+ `_normalize`, `_disable_sse` internals). Total **171 routes** in `config/routes.php`.
Notable additions this engagement: `/detections/owasp`, `/detections/owasp-api`, `/ueba/risk`, `/ueba/trust`,
`/assets/certificates`, `/assets/scan-certs`, `/playbooks/approvals`, `/playbooks/{id}/approve|deny`,
`/hunt/packs`, `/hunt/save`, `/hunt/{id}/run`.

## Dashboards / UI pages (23 views · `views/`)
dashboard, dashboards (exec/soc/threat/compliance/mssp variants + posture scorecard), alerts (in dashboard),
assets, attack (ATT&CK matrix), attacksurface, compliance, correlation, datalake, endpoints, fleet (MSSP),
geomap (threat map), hunt (6 modes + packs row), intel, network, **owasp**, **owasp_api**, playbooks, reports,
security, ueba, ai. Error pages: 404, 500.

## Detection categories (56 production detections)
process (17), cloud (12), web (10), llm (5), authentication (4), network (3), persistence (1), service (1),
wmi (1), driver (1), linux/product-scoped (1). Plus YARA content layer (8 builtin rules) and IOC layer (46,018
indicators). Detection content: 40 builtin Sigma YAML files in `data_detections/builtin/`.

## Hunt packs (8 builtin · `data_hunts/builtin/`)
brute_force (T1110), command_execution (T1059), credential_dumping (T1003), lolbin_proxy (T1218),
web_injection, cloud_control_plane, failed_auth_surge, active_ioc_sweep. Modes: kql, sigma, ioc, timeline,
attack, entity. One-click run via `/hunt/{id}/run`.

## SOAR actions (~21 · `modules/Playbooks/Actions.php` catalog)
**Enrichment:** enrich_ip, enrich_hash, enrich_url. **AI:** ai_summarize, ai_triage.
**Response:** block_ip, unblock_ip, isolate_endpoint, kill_process, quarantine_file, disable_user.
**Notify:** notify_slack, notify_teams, notify_email, notify_webhook. **Ticketing:** create_ticket.
**Case/IOC:** open_case, close_alert, add_ioc. **Control:** human approval gates (`requires_approval`).

## Intel feeds (4 global · seeded)
abuse.ch Feodo Tracker C2 (plain), abuse.ch URLhaus (plain), blocklist.de attackers (plain), CISA KEV (kev).
Providers (key-gated): AbuseIPDB, VirusTotal, GreyNoise, CIRCL, OTX, MISP, OpenCTI, STIX/TAXII.

## Scoring & analytics services
- `Detection\Quality` (quality/fatigue/layer), `Detection\Coverage` (ATT&CK), `Detection\Owasp`/`OwaspApi`.
- `UEBA\BehaviorScorer` (IsolationForest+ATO+insider), `UEBA\PeerGroup` (DBSCAN), `UEBA\Baseline` (EWMA), `UEBA\Anomaly`, `UEBA\EntityRisk` (composite_risk).
- `core\RiskEngine` (login risk), `core\TrustScore` (Zero-Trust identity trust).
- `Dashboard\Metrics` (MTTD/MTTR/triage + posture scorecard A–F).
- `ASM\Exposure` (asset exposure), `ASM\Certificates` (TLS inventory), `ASM\VulnManager`, `ASM\AttackSurface`.
- `MSSP\TenantManager` (branding/quota/billing/usage + fleetRisk/usagePct).

## Worker jobs (`cli/worker.php`, minute-gated)
correlation (every min), UEBA baseline (5), behavior+peer (25), entity-risk (26), perf (15), IOC aging (35),
intel feeds (5), ASM exposure (45), ASM cert scan (47), detection quality (50), retention (daily 02:10).

## Database (50 tables, 19 migrations)
Core: tenants, users, events, alerts, detections, iocs, assets, cases, audit_log, login_history, auth_sessions.
Added/extended: yara_rules, ueba_baselines/entity_scores/peer_groups, attack_chains, entity_relationships,
campaigns, threat_actors, intel_feeds, intel_enrichment_cache, vulnerabilities, asm_certificates, playbooks/
playbook_runs, saved_hunts, tenant_usage, notification_channels, agent_commands.
