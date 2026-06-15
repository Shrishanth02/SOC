<?php
/**
 * build_phase6_docx.php — generates the two Phase 6 executive guides:
 *   docs/ARCHITECTURE_REFERENCE_GUIDE.docx
 *   docs/OPERATIONAL_PROCEDURES_GUIDE.docx
 * Pure PHP via ooxml_lib.php. Content grounded in verified source evidence.
 */
declare(strict_types=1);
require __DIR__ . '/ooxml_lib.php';

const V = '1.0';
const D = '2026-06-15';

// shared cover builder
function cover(array &$body, string $title, string $sub): void {
    $body[] = text('', ['before'=>2200]);
    $body[] = p(run('SPECTRANOX', ['bold'=>true,'sz'=>48,'color'=>'1F3864']), ['align'=>'center']);
    $body[] = p(run($title, ['bold'=>true,'sz'=>40,'color'=>'2E75B6']), ['align'=>'center','before'=>240]);
    $body[] = p(run($sub, ['sz'=>26,'color'=>'404040']), ['align'=>'center','before'=>120]);
    $body[] = p(run('Enterprise SOC / XDR Platform', ['italic'=>true,'sz'=>22,'color'=>'595959']), ['align'=>'center','before'=>120]);
    $body[] = text('', ['before'=>600]);
    $body[] = p(run('CONFIDENTIAL', ['bold'=>true,'sz'=>22,'color'=>'C00000']), ['align'=>'center']);
    $body[] = p(run('Version '.V.'   ·   '.D, ['sz'=>20,'color'=>'595959']), ['align'=>'center','before'=>140]);
    $body[] = p(run('All figures verified from source / live database — no estimates.', ['italic'=>true,'sz'=>18,'color'=>'808080']), ['align'=>'center','before'=>120]);
}

// ============================================================
// 1) ARCHITECTURE REFERENCE GUIDE
// ============================================================
$b = [];
cover($b, 'Architecture Reference Guide', 'Platform Architecture, Components & Data Flow');

$b[] = pageBreak();
$b[] = h1('1. Platform Overview');
$b[] = text('Spectranox is a converged, multi-tenant SOC / XDR platform that unifies SIEM, EDR, SOAR, threat intelligence, UEBA and attack-surface management on a single PHP/MySQL stack. It ingests events from web sensors, endpoint agents and cloud/identity/network integrations, evaluates them through one detection engine, and drives the full alert-to-incident workflow.');
$b[] = h3('Verified scale (2026-06-15)');
$b[] = tableX(['Metric','Value'],[
  ['Code modules','19 (modules/)'],
  ['Documented platform surfaces','26'],
  ['HTTP routes','183 registrations (config/routes.php)'],
  ['Detections (DB)','423 (57 production, 366 shadow)'],
  ['Sigma rule files','41 (data_detections/builtin)'],
  ['YARA rules','8 (yara_rules / builtin.yar)'],
  ['Builtin playbooks','4 (data_playbooks/builtin)'],
  ['Hunt packs','9 (data_hunts/builtin)'],
  ['Automated test results','151 passed / 0 failed / 609 assertions'],
  ['Migrations','19'],
  ['Database tables','49 application + schema_migrations = 50'],
  ['IOCs loaded / tenants','289,574 / 2'],
],[4000,5360]);

$b[] = pageBreak();
$b[] = h1('2. Technology Stack');
$b[] = tableX(['Layer','Technology','Notes'],[
  ['Language','PHP 8.1 (/opt/alt/php81)','strict_types throughout.'],
  ['Web server','LiteSpeed (Hostinger, CloudLinux)','auto_prepend web sensor at the edge app layer.'],
  ['Datastore','MySQL / InnoDB','single-node; authoritative event + state store.'],
  ['Search (optional)','OpenSearch','auto-detected; MySQL fallback if absent.'],
  ['Frontend','Server-rendered PHP + Alpine.js + Chart.js + Tailwind','no SPA build step.'],
  ['Background','cron.php worker + job_queue (DB-backed)','recompute, playbooks, feeds, notifications, retention.'],
],[1900,3400,4060]);

$b[] = pageBreak();
$b[] = h1('3. Component Architecture');
$b[] = text('A single front controller dispatches every request through a config-driven router into either a view handler or an API handler. Cross-cutting services live in core/; business logic lives in modules/.');
$b[] = tableX(['Component','Path','Responsibility'],[
  ['Front controller','index.php','Bootstrap, routing, error handling.'],
  ['Bootstrap','config/bootstrap.php','Env, autoload, DB, security headers (HSTS/CSP/etc.).'],
  ['Router','config/routes.php + core/Http','Maps 183 routes to file/closure handlers; auth + prefix groups.'],
  ['Core services','core/','Auth, Crypto, Csrf, DB, Ssrf, Audit, AI, Geo, RiskEngine, TrustScore, Sigma, WebAuthn, Queue, OpenSearch.'],
  ['Modules','modules/','19 domains: Alerts, ASM, Assets, Cases, Compliance, Dashboard, Detection, EDR, Hunt, Integrations, Intel, IOC, MSSP, Playbooks, Reports, Response, Search, Ticketing, UEBA.'],
  ['Detection engine','modules/Detection/Engine.php','Single pipeline: IOC + Sigma + YARA-lite + UEBA per event.'],
  ['Agents','agents/spectranox_sensor.php','Drop-in web sensor (WAF/telemetry), v3.3.'],
  ['Views','views/','Server-rendered UI + layouts/app.php navigation + RBAC gating.'],
],[2100,2600,4660]);

$b[] = pageBreak();
$b[] = h1('4. Data Model');
$b[] = text('49 application tables (plus the schema_migrations tracking table) grouped by domain. All operational tables are tenant-scoped.');
$b[] = h3('4.1 Core operational');
$b[] = bullet('Identity/tenancy: tenants, tenant_usage, users, sessions, auth_sessions, refresh_tokens, webauthn_credentials, jwt_keys, login_history.');
$b[] = bullet('Detection/alerting: detections, detection_versions, detection_simulations, detection_tests, yara_rules, alerts, events.');
$b[] = bullet('Incident: cases, case_alerts, case_notes, case_evidence, case_links.');
$b[] = bullet('Correlation: attack_chains, entity_relationships, campaigns, campaign_members, threat_actors, actor_sightings.');
$b[] = bullet('UEBA: ueba_baselines, ueba_entity_scores, ueba_peer_groups.');
$b[] = bullet('Intel/assets: iocs, intel_feeds, intel_enrichment_cache, blocklist, assets, asm_certificates, vulnerabilities.');
$b[] = bullet('Automation/ops: playbooks, playbook_runs, agent_commands, job_queue, rate_limits, notification_channels, notifications_queue, api_keys, audit_log, system_settings, ai_usage.');
$b[] = h3('4.2 Schema management');
$b[] = text('Base schema in schema.sql (25 tables); 19 additive migrations add 24 more. All migrations are additive (no destructive DROP/RENAME of existing objects). schema_migrations tracks applied versions.');

$b[] = pageBreak();
$b[] = h1('5. Request & Detection Data Flow');
$b[] = h3('5.1 Ingestion path');
$b[] = num('A sensor/agent/integration POSTs events with an X-API-Key (rate-limited 6000/min/key, per-tenant daily quota).');
$b[] = num('The event is normalised (ECS-lite) — Integrations\\Normalizer for vendor sources; the sensor ships pre-shaped telemetry.');
$b[] = num('The event is inserted into events and (if OpenSearch present) indexed for search.');
$b[] = num('Detection\\Engine::processEvent evaluates IOC + Sigma + YARA-lite + UEBA against the event.');
$b[] = num('A match creates/correlates an alert (1-hour dedup window on tenant+detection+primary entity).');
$b[] = num('CRITICAL alerts trigger the auto-triage playbook, which opens a case.');
$b[] = h3('5.2 Detection pipeline (single engine)');
$b[] = bullet('Rules are loaded once in the engine constructor (no per-event reload) — hot path stays lean.');
$b[] = bullet('IOC stage: IOC\\Matcher checks src_ip/dst_ip/file_hash/user/url/path against enabled IOCs.');
$b[] = bullet('Sigma stage: compiled Sigma rules (core/Sigma) evaluate; shadow rules write simulations instead of alerts.');
$b[] = bullet('YARA-lite stage: 8 builtin rules for content patterns.');
$b[] = bullet('UEBA stage: behavioural risk contributes to alert risk/confidence.');
$b[] = bullet('No external network calls occur on the ingest hot path (enrichment is worker-side).');

$b[] = pageBreak();
$b[] = h1('6. Multi-Tenancy & RBAC');
$b[] = bullet('Every operational query is tenant-scoped (tenant_id referenced across 78 files); the operator/home tenant is excluded from client views.');
$b[] = bullet('Cross-tenant access (fleet console, tenant switch, MSSP config) is restricted to super_admin (403 otherwise).');
$b[] = bullet('9 roles (super_admin 100 … viewer 10); capabilities enforced server-side via Auth::require(), not UI-only.');
$b[] = bullet('Per-tenant branding, quotas and usage metering via MSSP\\TenantManager.');

$b[] = pageBreak();
$b[] = h1('7. Security Architecture');
$b[] = tableX(['Control','Implementation'],[
  ['Passwords','Argon2id (core/Crypto).'],
  ['Encryption at rest','AES-256-GCM; API keys stored encrypted + Argon2id secret hash.'],
  ['CSRF','Token enforced on all state-changing endpoints.'],
  ['SSRF','core/Ssrf blocks private/reserved/loopback for outbound feed/enrichment calls.'],
  ['Audit integrity','Append-only audit_log with HMAC signature chain (verifyChain).'],
  ['Strong auth','WebAuthn/passkeys, rotating refresh tokens, login-risk scoring.'],
  ['SQLi','Parameterised statements; KQL-lite hunt parser uses a column allow-list.'],
  ['Headers','HSTS, CSP, X-Frame-Options DENY, X-Content-Type-Options, Referrer-Policy, Permissions-Policy.'],
],[2600,6760]);
$b[] = text('Open item: secrets remain in git history (commit 0683805) pending rotation + purge. See SECURITY_FINDINGS_REPORT.md (F-SEC-01).', ['italic'=>true,'color'=>'595959']);

$b[] = pageBreak();
$b[] = h1('8. Integration & Background Processing');
$b[] = bullet('Ingestion framework normalises 14 vendor sources (AWS CloudTrail, Azure, GCP, M365, K8s, LLM-app, Defender, CrowdStrike, Okta, Duo, Palo Alto, Fortinet, Check Point, Cisco ASA).');
$b[] = bullet('Ticketing (Jira, ServiceNow) exposed as SOAR create_ticket actions (TLS-verified).');
$b[] = bullet('Worker (cron.php) drains job_queue: correlation/UEBA recompute, playbook execution, intel-feed refresh, notifications, retention pruning.');
$b[] = bullet('Health endpoints: /healthz (liveness), /readyz (readiness).');
$b[] = text('Operational dependency: the per-minute worker must be host-scheduled; if it is not, recompute/playbooks/feeds/notifications lag (see OPERATIONAL_PROCEDURES_GUIDE.docx).', ['italic'=>true,'color'=>'595959']);

$b[] = pageBreak();
$b[] = h1('9. Deployment Topology');
$b[] = bullet('Single-node shared hosting (Hostinger Business, LiteSpeed/CloudLinux, PHP 8.1, MySQL).');
$b[] = bullet('Web root blocks access to sensitive files/dirs (.env, /core, /config, /modules, /storage, etc.).');
$b[] = bullet('Optional scale-out adapters (OpenSearch/Redis/Kafka) exist in code but require VPS/container infrastructure — NOT running on the reviewed host.');
$b[] = bullet('Client sites deploy the drop-in web sensor (auto_prepend) with a per-client ingest API key.');

ooxml_write_docx(
  dirname(__DIR__).'/ARCHITECTURE_REFERENCE_GUIDE.docx',
  $b,
  'Spectranox — Architecture Reference Guide',
  'Version '.V.'  ·  '.D,
  'Spectranox Enterprise SOC / XDR'
);

// ============================================================
// 2) OPERATIONAL PROCEDURES GUIDE
// ============================================================
$o = [];
cover($o, 'Operational Procedures Guide', 'Run-the-Platform SOPs for SOC & Administrators');

$o[] = pageBreak();
$o[] = h1('1. Purpose & Audience');
$o[] = text('This guide defines the standard operating procedures for running the Spectranox platform: daily SOC operations, background processing, onboarding, sensor/key management, detection and intel lifecycle, monitoring, backup/retention, upgrades and key rotation. It complements the SOC Analyst Runbook (alert-to-incident workflow) and the per-module guides.');
$o[] = bullet('Audience: SOC analysts/leads (operations), tenant_admin / super_admin (administration), MSSP delivery.');

$o[] = pageBreak();
$o[] = h1('2. Daily / Shift Operations');
$o[] = num('Confirm platform health: /healthz and /readyz return OK; worker is draining job_queue.');
$o[] = num('Review the Alerts queue: clear unacknowledged CRITICAL/HIGH first; acknowledge to start SLA.');
$o[] = num('Review open and overdue Cases (SLA deadline past) on the Executive dashboard.');
$o[] = num('Clear the SOAR Approvals queue (gated destructive actions).');
$o[] = num('Scan Security Events (login_history) for risky sign-ins (impossible travel, new country/device).');
$o[] = num('Shift handover: document open investigations, in-progress cases and pending approvals.');

$o[] = pageBreak();
$o[] = h1('3. Worker / Cron Operations (critical)');
$o[] = text('Many features depend on the per-minute worker. If it is not scheduled, correlation/UEBA recompute, playbooks, intel-feed refresh, notifications and retention all stall.');
$o[] = bullet('Schedule cron.php to run every minute in hPanel (open item — NOT yet scheduled on the reviewed host; see SECURITY_FINDINGS_REPORT.md F-SEC-02).');
$o[] = bullet('Monitor job_queue depth; a growing backlog indicates a stalled or under-scheduled worker.');
$o[] = bullet('Verify recompute freshness by spot-checking Correlation/UEBA views after enabling the cron.');

$o[] = pageBreak();
$o[] = h1('4. Client / Tenant Onboarding (MSSP)');
$o[] = num('Create the client tenant (Admin > Clients).');
$o[] = num('Set branding (product name, colour, logo), quotas (daily events) and billing metadata.');
$o[] = num('Mint a UNIQUE ingest API key for the client (Admin > API Keys) — never shared across clients.');
$o[] = num('Deploy the web sensor (and/or endpoint agents / cloud forwarders) with that key.');
$o[] = num('Confirm events arrive (Data Lake, tenant-scoped) and detections fire end-to-end.');
$o[] = num('Set the per-client escalation/notification contacts and SLA per contract.');

$o[] = pageBreak();
$o[] = h1('5. Sensor & API Key Management');
$o[] = h3('5.1 Web sensor (v3.3)');
$o[] = bullet('Deploy agents/spectranox_sensor.php as an auto_prepend on the client site; embed the ingest key in the deployed config (not in source control).');
$o[] = bullet('DoS thresholds are configurable: SPECTRA_DOS_PER_MIN (default 100), SPECTRA_DOS_SEVERE (default 500); 60s window, IPv6 collapsed to /64.');
$o[] = h3('5.2 API key rotation');
$o[] = num('Create the new key and deploy it to the client FIRST.');
$o[] = num('Verify ingestion on the new key (accepted > 0).');
$o[] = num('Only then disable/delete the old key (avoids an ingestion outage).');
$o[] = bullet('An empty/placeholder key yields 401s and silent data loss — always verify after any change.');

$o[] = pageBreak();
$o[] = h1('6. Detection & Intel Lifecycle');
$o[] = h3('6.1 Detections');
$o[] = num('Author/edit a rule (draft) and add positive + negative test cases.');
$o[] = num('Run it in shadow on live traffic; review simulations and false-positive rate.');
$o[] = num('Promote to production only after regression tests pass.');
$o[] = bullet('Use retired (not delete) to disable rules and keep history; deleting global rules is super_admin-only.');
$o[] = h3('6.2 Threat intel');
$o[] = bullet('Schedule feed refresh via the worker; review feed health (last_status, ioc_count).');
$o[] = bullet('Set expiry on time-bound IOCs; prune expired/low-value indicators.');
$o[] = bullet('Provider enrichment requires API keys; without them, lookups use local data and fail gracefully.');

$o[] = pageBreak();
$o[] = h1('7. Incident Response (reference)');
$o[] = text('Follow the SOC Analyst Runbook (13 phases). Incidents are managed as Cases (NIST IR lifecycle: new -> triaged -> investigating -> containing -> eradicating -> recovering -> closed). Case SLA is set at creation by severity: CRITICAL 2h, HIGH 8h, MEDIUM 24h, LOW 72h, INFO 168h.');
$o[] = bullet('Gate destructive containment (block_ip, isolate_endpoint, disable_user, kill_process) behind SOC Lead approval for production assets.');
$o[] = bullet('Preserve volatile evidence before isolation; hash and attach evidence in-platform (chain of custody).');

$o[] = pageBreak();
$o[] = h1('8. Monitoring, Backup & Retention');
$o[] = bullet('Liveness/readiness: monitor /healthz and /readyz; alert on failures.');
$o[] = bullet('Back up the database (including audit_log and the case evidence store /storage/evidence) on a schedule; test restores.');
$o[] = bullet('Retention pruning runs batched (bounded LIMIT loops) via the worker across events/alerts/audit_log/login_history — keep the worker scheduled.');
$o[] = bullet('Keep secrets in environment configuration (.env), never in system_settings or source control.');

$o[] = pageBreak();
$o[] = h1('9. Upgrades & Migrations');
$o[] = num('Back up the database before upgrading.');
$o[] = num('Pull the new release; run pending migrations (additive, tracked in schema_migrations).');
$o[] = num('Run the test suite (php tests/run.php) — expect 151 passed / 0 failed.');
$o[] = num('Verify health endpoints and a sample detection end-to-end.');
$o[] = bullet('Migrations are additive only; no destructive DROP/RENAME of existing objects.');

$o[] = pageBreak();
$o[] = h1('10. Troubleshooting (common operational issues)');
$o[] = tableX(['Symptom','Likely cause','Resolution'],[
  ['No alerts after a sensor change','Empty/invalid API key (401) or syntax error in sensor config.','Verify the full prefix.secret key; re-deploy; confirm accepted > 0.'],
  ['Correlation/UEBA stale; playbooks not firing','Worker/cron not scheduled.','Schedule cron.php per-minute; watch job_queue drain.'],
  ['Notifications/tickets not sent','Channel/integration credentials missing.','Configure Slack/Teams/webhook/Jira/ServiceNow.'],
  ['AI Copilot not responding','LLM provider key unset.','Configure the AI key; features fail closed without it.'],
  ['Search slow','Running on MySQL at scale.','Configure OpenSearch; narrow time ranges.'],
  ['DoS not auto-escalating','web_dos is high; auto-case fires on CRITICAL only.','Add a playbook trigger for abuse.dos_severe (F-1).'],
],[2900,3100,3360]);

$o[] = pageBreak();
$o[] = h1('11. Open Operational Items');
$o[] = bullet('Schedule the per-minute worker cron (F-SEC-02) — required for full functionality.');
$o[] = bullet('Rotate secrets and purge .env from git history (F-SEC-01) — requires approval (history rewrite).');
$o[] = bullet('Delete the 2 __approval_smoke__ orphan playbooks (F-SEC-03) — requires approval (data deletion).');
$o[] = bullet('Optionally close F-1 (DoS -> case/auto-response), wire audit UI controls, and complete partial report templates.');

ooxml_write_docx(
  dirname(__DIR__).'/OPERATIONAL_PROCEDURES_GUIDE.docx',
  $o,
  'Spectranox — Operational Procedures Guide',
  'Version '.V.'  ·  '.D,
  'Spectranox Enterprise SOC / XDR'
);

echo "WROTE ARCHITECTURE_REFERENCE_GUIDE.docx (".count($b)." blocks)\n";
echo "WROTE OPERATIONAL_PROCEDURES_GUIDE.docx (".count($o)." blocks)\n";
