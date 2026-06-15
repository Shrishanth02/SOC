<?php
/**
 * Module data — Operations & response modules:
 * Data Lake, SOAR, Playbooks, Attack Surface Management, Endpoint Security,
 * Cloud Security, AI Security.
 */
declare(strict_types=1);

return [

// ───────────────────────── DATA LAKE ─────────────────────────
[
 'name' => 'Data Lake',
 'subtitle' => 'Security Event Search & Retention',
 'meta' => [
   ['Primary route', '/datalake'],
   ['UI view', 'views/datalake.php'],
   ['API', 'GET/POST /search; GET /search/status'],
   ['Module classes', 'modules/Search/SearchService.php; core/OpenSearch.php'],
   ['DB tables', 'events (primary store); OpenSearch index (optional)'],
   ['Backends', 'MySQL events table (always); OpenSearch (optional, auto-detected)'],
   ['Permissions', 'authenticated; tenant-scoped'],
 ],
 'sections' => [
  'Overview' => [
    ['p',"The Data Lake is the searchable store of normalised security events. Every ingested event (from web/endpoint sensors and integrations) lands in the events table and, if OpenSearch is configured, is mirrored to an index for faster full-text search. The search UI provides a single query surface over that store."],
    ['note',"Backend selection is automatic: if OpenSearch is reachable it is used, otherwise the platform falls back to the MySQL events table. /search/status reports which backend is active."],
  ],
  'Architecture' => [
    ['t',['Component','Responsibility'],[
      ['SearchService.php','Query parsing/execution; indexEvent() on ingestion; backend abstraction.'],
      ['core/OpenSearch.php','Optional OpenSearch client (index, search, health).'],
      ['events table','Authoritative MySQL store of normalised events.'],
      ['views/datalake.php','Search UI with field filters and time range.'],
    ],[3000,6360]],
  ],
  'Data Flow' => [
    ['n',[
      "Sensors/integrations POST events; each event is normalised and inserted into the events table.",
      "If OpenSearch is configured, SearchService::indexEvent mirrors the event to the index.",
      "A search query is parsed and executed against the active backend, tenant-scoped.",
      "Results return as a table for review or pivoting into hunts/alerts.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "Data Lake is under Operations in the sidebar.",
      "Enter a query and time range; refine with field filters.",
    ]],
  ],
  'User Guide' => [
    ['n',[
      "Open Data Lake.",
      "Enter search terms / field filters and choose a time range.",
      "Run the search and review the event table.",
      "Pivot interesting events into a hunt or attach context to an alert/case.",
    ]],
  ],
  'Analyst Guide' => [
    ['b',[
      "Use the Data Lake for free-form retrospective search when a hunt mode is too structured.",
      "Confirm the active backend via search status when results seem slow or incomplete.",
      "Widen the time range to chase dwell time; events are retained per the retention policy.",
    ]],
  ],
  'Administrator Guide' => [
    ['b',[
      "OpenSearch is optional; without it, search runs on MySQL. Configure OpenSearch for scale/performance.",
      "Event retention is governed by configuration; size the events table and any index accordingly.",
      "Use /search/status to confirm the backend after configuration changes.",
    ]],
  ],
  'Best Practices' => [
    ['b',[
      "Always bound searches by time range to control cost.",
      "Prefer field filters over broad text matches for precision and speed.",
      "Adopt OpenSearch for large event volumes.",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Symptom','Likely cause','Resolution'],[
      ['Search slow','Running on MySQL at scale.','Configure OpenSearch; narrow the time range.'],
      ['Index out of date','OpenSearch indexing lag or disabled.','Check /search/status; verify the indexer is running.'],
      ['No results','Window too narrow or wrong field.','Widen the window; verify field names.'],
    ],[2600,3400,3360]],
  ],
  'Security Considerations' => [
    ['b',[
      "Searches are tenant-scoped; a tenant cannot read another tenant's events.",
      "Raw event payloads may contain sensitive data; access is limited to authenticated tenant users.",
      "Queries are parameterised; OpenSearch queries are constructed server-side.",
    ]],
  ],
  'Operational Procedures' => [
    ['b',[
      "Monitor events table growth and OpenSearch health.",
      "Apply retention pruning per policy to manage storage.",
    ]],
  ],
  'Common Mistakes' => [
    ['b',[
      "Running unbounded searches that scan the whole table.",
      "Assuming OpenSearch is active when the install fell back to MySQL.",
      "Forgetting retention limits the searchable window.",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["Do I need OpenSearch?","No; search works on MySQL. OpenSearch is an optional performance/scale backend."],
      ["How do I know which backend is active?","Query /search/status."],
      ["How long are events kept?","Per the configured retention policy."],
    ]],
  ],
 ],
],

// ───────────────────────── SOAR ─────────────────────────
[
 'name' => 'SOAR',
 'subtitle' => 'Security Orchestration, Automation & Response',
 'meta' => [
   ['Implemented by', 'Playbooks engine + Response module + Ticketing integrations'],
   ['Routes', 'Managed through /playbooks (see the Playbooks module)'],
   ['Module classes', 'modules/Playbooks/Engine.php; modules/Response/IPBlocker.php; modules/Ticketing/Jira.php, ServiceNow.php; core/AI.php, Webhook.php, Mail.php'],
   ['DB tables', 'playbooks, playbook_runs, blocklist, agent_commands'],
   ['Action count', '21 actions across enrichment, AI, containment, case, IOC and notification'],
   ['Permissions', 'playbook.run; destructive actions support human approval gates'],
 ],
 'sections' => [
  'Overview' => [
    ['p',"SOAR is the automation and response capability of the platform. It is delivered by the Playbooks engine (rule-driven automation), the Response module (containment actions) and Ticketing integrations. Playbooks react to alerts/cases and execute a sequence of actions, with human-approval gates on destructive steps."],
    ['h3','Action catalogue (21 actions)'],
    ['b',[
      "Enrichment: enrich_ip, enrich_hash, enrich_url.",
      "AI: ai_summarize, ai_triage.",
      "Containment: block_ip, unblock_ip, isolate_endpoint, kill_process, quarantine_file, disable_user.",
      "Case/IOC: open_case, close_alert, add_ioc.",
      "Notification/ticketing: notify_slack, notify_teams, notify_email, notify_webhook, create_ticket.",
    ]],
  ],
  'Architecture' => [
    ['t',['Component','Responsibility'],[
      ['Playbooks/Engine.php','Trigger matching, step sequencing, approval gating, run logging.'],
      ['Response/IPBlocker.php','Adds/removes IPs from the blocklist (block_ip/unblock_ip).'],
      ['agent_commands','Queues EDR actions (isolate, kill, quarantine) for endpoint agents.'],
      ['Ticketing/Jira.php, ServiceNow.php','create_ticket action to external ITSM.'],
      ['core/AI.php','ai_summarize / ai_triage (requires AI key).'],
    ],[3000,6360]],
  ],
  'Data Flow' => [
    ['n',[
      "An alert or case triggers a playbook whose conditions match (e.g. severity = CRITICAL).",
      "The engine executes the steps in order; destructive steps pause at an approval gate.",
      "A SOC Lead approves/denies; on approval the action runs (block IP, isolate host, etc.).",
      "Containment actions either update the blocklist or queue an agent_command for the endpoint agent.",
      "Every run and step is recorded in playbook_runs and the audit log.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "SOAR is operated through the Playbooks (Automation) entry in the sidebar.",
      "Pending approvals are listed via the playbooks approvals endpoint.",
    ]],
  ],
  'User Guide' => [
    ['p',"SOAR is configured and run from the Playbooks module. See the Playbooks module document for creating triggers, ordering actions, and approving runs."],
  ],
  'Analyst Guide' => [
    ['b',[
      "Use enrichment/AI actions to accelerate triage automatically.",
      "Route destructive containment through approval gates; do not bypass them.",
      "After automated containment, verify the action took effect (blocklist entry / agent command result).",
    ]],
  ],
  'Administrator Guide' => [
    ['b',[
      "The auto-triage playbook fires only on CRITICAL alerts and opens a case; keep the worker running so it executes.",
      "Configure notification/ticketing credentials (Slack/Teams/email/webhook/Jira/ServiceNow) for those actions to work.",
      "AI actions require the AI key (see AI Security); without it they no-op or fail gracefully.",
    ]],
  ],
  'Best Practices' => [
    ['b',[
      "Gate every destructive action (block, isolate, disable, kill) behind human approval for production assets.",
      "Keep playbooks small and composable; log every run for audit.",
      "Test playbooks against sample alerts before enabling them on live traffic.",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Symptom','Likely cause','Resolution'],[
      ['Playbook never fires','Worker not running, or trigger conditions unmet.','Verify the worker and the trigger criteria.'],
      ['Containment action stuck','Awaiting approval, or agent offline.','Approve the gate; confirm the endpoint agent is connected.'],
      ['Notification not sent','Channel credentials missing.','Configure Slack/Teams/email/webhook credentials.'],
      ['AI action no-op','AI key not configured.','Set the AI key (AI Security module).'],
    ],[2600,3400,3360]],
  ],
  'Security Considerations' => [
    ['b',[
      "Destructive actions require playbook.run plus an approval gate, preventing unilateral high-impact changes.",
      "Outbound webhooks/notifications are subject to SSRF protections where applicable.",
      "All runs are tenant-scoped and audit-logged.",
    ]],
  ],
  'Operational Procedures' => [
    ['b',[
      "Review the approvals queue each shift.",
      "Audit playbook_runs periodically for unexpected automation.",
      "Re-test playbooks after changing detection content or integrations.",
    ]],
  ],
  'Common Mistakes' => [
    ['b',[
      "Enabling auto-containment without approval gates on production assets.",
      "Assuming notifications/tickets work without configuring credentials.",
      "Forgetting that AI actions require a configured key.",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["How many actions are available?","21, spanning enrichment, AI, containment, case/IOC and notification/ticketing."],
      ["Where is SOAR configured?","Through the Playbooks module."],
      ["Are destructive actions automatic?","They can be automated but support human-approval gates, which should be used for high-impact actions."],
    ]],
  ],
 ],
],

// ───────────────────────── PLAYBOOKS ─────────────────────────
[
 'name' => 'Playbooks',
 'subtitle' => 'Automation Rules & Approvals',
 'meta' => [
   ['Primary route', '/playbooks'],
   ['UI view', 'views/playbooks.php'],
   ['API', 'GET /playbooks, /catalog, /approvals, /{id}; POST /playbooks, /{id}/run, /approve, /deny, /toggle; PUT/DELETE /{id}'],
   ['Module classes', 'modules/Playbooks/Engine.php; data_playbooks/builtin/*'],
   ['DB tables', 'playbooks, playbook_runs'],
   ['Permissions', 'gated to responder, engineer, analyst_l3, tenant_admin, super_admin'],
 ],
 'sections' => [
  'Overview' => [
    ['p',"Playbooks are the automation rules that drive SOAR. Each playbook has a trigger (event type + conditions), an ordered list of actions, and optional approval gates. The catalogue lists the 21 available actions; builtin playbooks (e.g. auto-triage) ship with the platform."],
  ],
  'Architecture' => [
    ['t',['Component','Responsibility'],[
      ['Engine.php','Evaluates triggers, executes steps, enforces approval gates, records runs.'],
      ['playbooks','Definitions (trigger, steps, enabled flag, tenant scope).'],
      ['playbook_runs','Execution history with per-step results and approval state.'],
      ['data_playbooks/builtin/*','Shipped playbook definitions seeded at install.'],
    ],[3000,6360]],
  ],
  'Data Flow' => [
    ['n',[
      "An alert/case event is evaluated against enabled playbooks for the tenant.",
      "A matching playbook runs; a run record is created in playbook_runs.",
      "Steps execute in order; a destructive step pauses pending approval.",
      "On approve/deny the run continues or halts; results are logged per step.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "Automation (Playbooks) is under Operations, visible to responder/engineer/analyst_l3/tenant_admin/super_admin.",
      "Use the catalogue to see available actions; use Approvals to action pending gates.",
    ]],
  ],
  'User Guide' => [
    ['n',[
      "Open Automation (Playbooks).",
      "Create a playbook: choose a trigger and conditions, add ordered actions, mark destructive steps as gated.",
      "Enable it (toggle); test with a sample run.",
      "Monitor runs and clear approvals from the Approvals view.",
    ]],
  ],
  'Analyst Guide' => [
    ['b',[
      "Use playbooks to automate repetitive enrichment and notification.",
      "Approve/deny gated runs promptly with justification.",
      "Review run history when an automated action has an unexpected effect.",
    ]],
  ],
  'Administrator Guide' => [
    ['b',[
      "Playbooks require the worker to evaluate triggers; ensure it runs.",
      "Tenant-scope playbooks appropriately; builtin ones are seeded idempotently.",
      "Remove test/smoke playbooks from production tenants.",
    ]],
  ],
  'Best Practices' => [
    ['b',[
      "Keep one trigger per playbook and compose small actions.",
      "Always gate destructive actions; require SOC Lead approval for crown-jewel assets.",
      "Disable rather than delete while iterating, so run history is preserved.",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Symptom','Likely cause','Resolution'],[
      ['Playbook not triggering','Disabled, conditions unmet, or worker down.','Enable it; check conditions; verify the worker.'],
      ['Run stuck','Pending approval.','Approve/deny in the Approvals view.'],
      ['Action fails','Missing integration credentials.','Configure the action target (Slack/Jira/etc.).'],
    ],[2600,3400,3360]],
  ],
  'Security Considerations' => [
    ['b',[
      "Access is RBAC-gated (responder and above); run/approve/deny require CSRF.",
      "Approval gates prevent unilateral destructive automation.",
      "All runs and approvals are audit-logged and tenant-scoped.",
    ]],
  ],
  'Operational Procedures' => [
    ['b',[
      "Review enabled playbooks and the approvals queue each shift.",
      "Audit playbook_runs for unexpected automation.",
    ]],
  ],
  'Common Mistakes' => [
    ['b',[
      "Leaving smoke/test playbooks enabled in production.",
      "Omitting approval gates on destructive actions.",
      "Deleting a playbook and losing its run history.",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["Who can manage playbooks?","responder, engineer, analyst_l3, tenant_admin and super_admin."],
      ["What is the auto-triage playbook?","A builtin playbook that fires on CRITICAL alerts and opens a case."],
      ["Can I see what actions exist?","Yes, via the catalogue endpoint (21 actions)."],
    ]],
  ],
 ],
],

// ───────────────────────── ATTACK SURFACE MANAGEMENT ─────────────────────────
[
 'name' => 'Attack Surface Management',
 'subtitle' => 'External Exposure, Assets, Certificates & Vulnerabilities',
 'meta' => [
   ['Primary routes', '/attack-surface; /assets'],
   ['UI views', 'views/attacksurface.php, views/assets.php'],
   ['API', 'GET /assets, /assets/attack-surface, /assets/certificates, /assets/{id}/vulnerabilities; POST /assets/scan-certs, /exposure, /import-scan, /{id}/vulnerabilities'],
   ['Module classes', 'modules/ASM/SurfaceScanner.php, CertScanner.php, ExposureScorer.php, ScanImporter.php'],
   ['DB tables', 'assets, asm_certificates, vulnerabilities'],
   ['Permissions', 'authenticated; tenant-scoped'],
 ],
 'sections' => [
  'Overview' => [
    ['p',"Attack Surface Management (ASM) inventories assets, measures external exposure, tracks TLS certificates and records vulnerabilities. It computes an exposure score per asset and can import external scan results (e.g. Nmap/CSV) to enrich the inventory."],
  ],
  'Architecture' => [
    ['t',['Component','Responsibility'],[
      ['SurfaceScanner.php','Builds the attack-surface view from assets and exposure data.'],
      ['CertScanner.php','Scans/records TLS certificates (asm_certificates), flags expiry.'],
      ['ExposureScorer.php','Computes a per-asset exposure score from open services/exposure signals.'],
      ['ScanImporter.php','Imports external scan output and creates/updates assets + vulnerabilities.'],
    ],[3000,6360]],
  ],
  'Data Flow' => [
    ['n',[
      "Assets are inventoried (manually, via agents, or via scan import).",
      "Certificate and exposure scans populate asm_certificates and exposure scores.",
      "Imported scan results add vulnerabilities linked to assets.",
      "The attack-surface view aggregates exposure, certs and vulns for prioritisation.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "Attack Surface is under Operations; Assets has its own primary entry.",
      "Drill from an asset into its certificates and vulnerabilities.",
    ]],
  ],
  'User Guide' => [
    ['n',[
      "Open Attack Surface to see exposed assets ranked by exposure.",
      "Review certificates for upcoming expiry.",
      "Import a scan (scan-certs / import-scan) to enrich the inventory.",
      "Open an asset to view and add vulnerabilities.",
    ]],
  ],
  'Analyst Guide' => [
    ['b',[
      "Use exposure scores to prioritise which external assets to harden first.",
      "During eradication, close the exploited exposure (patch/config) and track it here.",
      "Flag expiring certificates before they cause outages or trust failures.",
    ]],
  ],
  'Administrator Guide' => [
    ['b',[
      "Scanning is on-demand/worker-driven; schedule cert and exposure scans.",
      "Import external scanner output to keep the inventory current.",
      "The vulnerabilities table may be absent on minimal installs; counts fail gracefully where used (e.g. compliance).",
    ]],
  ],
  'Best Practices' => [
    ['b',[
      "Keep the asset inventory authoritative; stale inventory undermines exposure scoring.",
      "Track remediation of vulnerabilities to closure, linked to the asset.",
      "Monitor certificate expiry proactively.",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Symptom','Likely cause','Resolution'],[
      ['No exposure data','No scan run / no exposure signals.','Run an exposure scan or import scan results.'],
      ['Import does nothing','Unsupported format or empty file.','Provide a supported scan format; check parser output.'],
      ['Cert scan empty','No reachable endpoints or scan not run.','Run scan-certs against the relevant hosts.'],
    ],[2600,3400,3360]],
  ],
  'Security Considerations' => [
    ['b',[
      "All ASM data is tenant-scoped; assets/certs/vulns belong to one tenant.",
      "Scan import and writes require CSRF.",
      "Outbound scanning must respect scope and authorisation; do not scan assets you do not own.",
    ]],
  ],
  'Operational Procedures' => [
    ['b',[
      "Schedule periodic exposure and certificate scans.",
      "Reconcile imported scan results with the asset inventory.",
    ]],
  ],
  'Common Mistakes' => [
    ['b',[
      "Relying on a stale inventory for exposure decisions.",
      "Ignoring certificate-expiry warnings until an outage occurs.",
      "Importing scans without de-duplicating against existing assets.",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["What does the exposure score represent?","A per-asset measure of external exposure derived from open services/exposure signals."],
      ["Can I import Nmap/CSV scans?","Yes, via the scan import endpoint (ScanImporter)."],
      ["Is the vulnerabilities table always present?","No; some installs lack it, and dependent counts fail gracefully."],
    ]],
  ],
 ],
],

// ───────────────────────── ENDPOINT SECURITY ─────────────────────────
[
 'name' => 'Endpoint Security',
 'subtitle' => 'EDR Agents, Telemetry & Response Commands',
 'meta' => [
   ['Primary routes', '/endpoints; /fleet (super_admin)'],
   ['UI views', 'views/endpoints.php, views/fleet.php'],
   ['API', 'POST /agent/register, /agent/heartbeat, /agent/telemetry, /agent/commands/{id}/result; GET /agent/commands; POST /assets/{id}/command'],
   ['Module classes', 'modules/EDR/AgentManager.php, CommandDispatcher.php, TelemetryProcessor.php'],
   ['DB tables', 'assets, agent_commands, events'],
   ['Permissions', 'agent endpoints use API-key auth; command dispatch needs agent.command / playbook.run'],
 ],
 'sections' => [
  'Overview' => [
    ['p',"Endpoint Security manages EDR agents installed on hosts. Agents register, send heartbeats and telemetry, and poll for commands. The platform can dispatch response actions (isolate, kill process, quarantine file) to an agent via a command queue, with results reported back."],
  ],
  'Architecture' => [
    ['t',['Component','Responsibility'],[
      ['AgentManager.php','Registration, heartbeat, agent status on the assets table.'],
      ['TelemetryProcessor.php','Ingests endpoint telemetry into events for detection.'],
      ['CommandDispatcher.php','Queues commands to agent_commands; processes results.'],
      ['api/v1/agent.php','API-key authenticated agent endpoints.'],
    ],[3000,6360]],
  ],
  'Data Flow' => [
    ['n',[
      "An agent registers (API key) and appears as an asset with online status.",
      "It sends heartbeats and telemetry; telemetry becomes events evaluated by detections.",
      "A responder dispatches a command (isolate/kill/quarantine); it is queued in agent_commands.",
      "The agent polls /agent/commands, executes, and POSTs the result; status updates accordingly.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "Endpoints is in the primary navigation; Fleet Console (super_admin) shows cross-tenant agents.",
      "Open an endpoint to view telemetry and dispatch a command.",
    ]],
  ],
  'User Guide' => [
    ['n',[
      "Open Endpoints to see registered agents and their status.",
      "Select a host to view recent telemetry and detections.",
      "Dispatch a response command (isolate/kill/quarantine) when authorised.",
      "Track the command result reported by the agent.",
    ]],
  ],
  'Analyst Guide' => [
    ['b',[
      "Preserve volatile evidence before isolating a host.",
      "Use telemetry to confirm process lineage, command line and persistence before acting.",
      "After dispatch, confirm the agent reported success; an offline agent will not execute.",
    ]],
  ],
  'Administrator Guide' => [
    ['b',[
      "Each agent authenticates with an API key; provision per-host/tenant keys (never shared across clients).",
      "Heartbeat gaps mark agents offline; monitor fleet health.",
      "Command dispatch should be gated (agent.command / playbook.run) and ideally routed through SOAR approval.",
    ]],
  ],
  'Best Practices' => [
    ['b',[
      "Capture memory/artifacts before destructive endpoint actions.",
      "Keep agents updated and heartbeating; investigate silent agents.",
      "Use SOAR approval gates for isolate/kill/quarantine on production hosts.",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Symptom','Likely cause','Resolution'],[
      ['Agent offline','No recent heartbeat; host down or key invalid.','Check the host and the agent API key.'],
      ['Command not executed','Agent offline or not polling.','Confirm connectivity; the command waits in the queue.'],
      ['No telemetry','Agent misconfigured or blocked.','Verify agent config and outbound access to the API.'],
    ],[2600,3400,3360]],
  ],
  'Security Considerations' => [
    ['b',[
      "Agent endpoints authenticate by API key and are tenant-scoped; commands are queued, not pushed, limiting blast radius.",
      "Destructive commands should require agent.command/playbook.run and human approval.",
      "Command results are audit-logged.",
    ]],
  ],
  'Operational Procedures' => [
    ['b',[
      "Monitor agent heartbeat/health daily.",
      "Rotate agent API keys per policy.",
      "Reconcile the agent fleet against the asset inventory.",
    ]],
  ],
  'Common Mistakes' => [
    ['b',[
      "Isolating a host before capturing volatile evidence.",
      "Sharing one agent key across clients, breaking tenant isolation.",
      "Assuming a queued command ran when the agent was offline.",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["How do agents authenticate?","Via API keys against the /agent endpoints; activity is tenant-scoped."],
      ["Are commands pushed to agents?","No; they are queued and the agent polls for them, then reports results."],
      ["Where do I see all agents across clients?","The super_admin Fleet Console."],
    ]],
  ],
 ],
],

// ───────────────────────── CLOUD SECURITY ─────────────────────────
[
 'name' => 'Cloud Security',
 'subtitle' => 'Cloud Log Ingestion & Detection (via Integrations)',
 'meta' => [
   ['Implemented by', 'The Integrations ingestion framework + detection engine. No dedicated /cloud route or UI screen exists.'],
   ['Ingestion route', 'POST /api/v1/integrations/ingest (API-key)'],
   ['Module class', 'modules/Integrations/Normalizer.php'],
   ['Cloud sources', 'aws_cloudtrail, azure_signin, gcp_audit, m365, k8s_audit, llm_app'],
   ['DB tables', 'events (normalised); alerts (on detection match)'],
   ['Where results appear', 'Alerts, Data Lake, Correlation, UEBA, Threat Hunting'],
 ],
 'sections' => [
  'Overview' => [
    ['note',"Verified finding: there is no standalone Cloud Security UI module. Cloud security is delivered by ingesting cloud provider logs through the unified Integrations framework and applying the same detection/correlation/UEBA/hunting stack to them."],
    ['p',"Cloud telemetry (AWS CloudTrail, Azure sign-in, GCP audit, Microsoft 365, Kubernetes audit, and LLM-app logs) is sent to the integrations ingest endpoint, normalised to the platform's ECS-lite event shape, and evaluated by detections. Findings then surface as ordinary alerts and feed correlation, UEBA and hunting."],
  ],
  'Architecture' => [
    ['t',['Cloud source','Normalised category / key fields'],[
      ['aws_cloudtrail','cloud; eventName, sourceIPAddress, userIdentity, errorCode.'],
      ['azure_signin','authentication; status.errorCode, ipAddress, userPrincipalName.'],
      ['gcp_audit','cloud; methodName, callerIp, principalEmail, status.code.'],
      ['m365','cloud; Operation, ClientIP/ActorIpAddress, UserId, Workload.'],
      ['k8s_audit','cloud; verb, objectRef.resource, sourceIPs, user.username, responseStatus.'],
      ['llm_app','llm; event_type, status, src_ip, user_id, model, app.'],
    ],[3000,6360]],
  ],
  'Data Flow' => [
    ['n',[
      "A cloud collector forwards provider logs to /api/v1/integrations/ingest with the vendor name and records, authenticated by API key.",
      "Normalizer parses each record into the ECS-lite event shape (category cloud/authentication/llm).",
      "Events are inserted, indexed for search, and evaluated by the detection engine.",
      "Matches create alerts; events feed Correlation, UEBA and Threat Hunting.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "There is no Cloud menu item. Investigate cloud findings via Alerts, Data Lake (search category:cloud), Correlation, UEBA and Threat Hunting.",
      "Cloud onboarding is configured at the collector/integration level, not in the UI.",
    ]],
  ],
  'User Guide' => [
    ['n',[
      "Configure a cloud log collector to POST to the integrations ingest endpoint with a valid API key.",
      "Confirm events arrive (Data Lake, category:cloud).",
      "Work resulting alerts in the Alerts module like any other detection.",
    ]],
  ],
  'Analyst Guide' => [
    ['b',[
      "Use the cloud investigation checklist (principal, action, source IP/region, MFA, IAM changes, logging tampering, blast radius).",
      "Hunt cloud activity in Data Lake/Threat Hunting filtered by category:cloud and the principal.",
      "Correlate cloud sign-in anomalies with UEBA risk for the same identity.",
    ]],
  ],
  'Administrator Guide' => [
    ['b',[
      "Provision an ingestion API key per cloud source/tenant; the endpoint enforces rate limits (6000/min/key) and per-tenant daily quotas.",
      "Ensure detection content exists for the cloud categories you ingest (cloud control-plane risk hunt pack is provided).",
      "There is no agentless cloud connector that polls providers in-platform; ingestion is push-based via the integrations endpoint.",
    ]],
  ],
  'Best Practices' => [
    ['b',[
      "Forward authentication and control-plane logs (CloudTrail/sign-in/audit) at minimum.",
      "Tag the API key per cloud account so events attribute correctly to the tenant.",
      "Build/adjust detections for your most sensitive cloud actions (IAM, logging changes, public exposure).",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Symptom','Likely cause','Resolution'],[
      ['No cloud events','Collector not forwarding or wrong vendor name.','Verify the collector, vendor name and API key.'],
      ['Events but no alerts','No detection covers the cloud activity.','Add detections for the cloud category/technique.'],
      ['429 on ingest','Rate limit (6000/min/key) or tenant quota exceeded.','Throttle the collector or raise the quota.'],
    ],[2600,3400,3360]],
  ],
  'Security Considerations' => [
    ['b',[
      "Ingestion is API-key authenticated and tenant-scoped; records are capped (max 1000 per request).",
      "Raw cloud records are preserved for rule inspection and may contain sensitive data; downstream access is tenant-limited.",
      "No provider credentials are stored in-platform for cloud ingestion (push model), reducing secret exposure.",
    ]],
  ],
  'Operational Procedures' => [
    ['b',[
      "Monitor ingestion volume and quota usage per cloud source.",
      "Validate new cloud sources end-to-end (event -> detection -> alert) before relying on them.",
    ]],
  ],
  'Common Mistakes' => [
    ['b',[
      "Expecting a built-in cloud connector that polls AWS/Azure/GCP; ingestion is push-based.",
      "Ingesting cloud logs without any detection coverage, so nothing alerts.",
      "Using one API key across multiple cloud accounts/tenants, blurring attribution.",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["Is there a Cloud Security dashboard?","No. Cloud security is delivered via Integrations ingestion; findings appear as alerts and in Data Lake/Correlation/UEBA/Hunting."],
      ["Which cloud sources are supported?","AWS CloudTrail, Azure sign-in, GCP audit, Microsoft 365, Kubernetes audit, and LLM-app logs."],
      ["Does the platform pull logs from my cloud?","No; you push logs to the integrations ingest endpoint."],
    ]],
  ],
 ],
],

// ───────────────────────── AI SECURITY ─────────────────────────
[
 'name' => 'AI Security',
 'subtitle' => 'AI Copilot, LLM-App Monitoring & Account Security',
 'meta' => [
   ['Primary routes', '/ai (AI Copilot); /security (account security)'],
   ['UI views', 'views/ai.php, views/security.php'],
   ['API', 'POST /ai/summarize, /ai/hunt, /ai/explain, /ai/generate-rule'],
   ['Module classes', 'core/AI.php; core/WebAuthn.php, RefreshToken.php, SessionManager.php'],
   ['DB tables', 'ai_usage; webauthn_credentials, auth_sessions, refresh_tokens'],
   ['Key requirement', 'AI features require an LLM provider API key (ANTHROPIC/compatible). If unset, AI features are disabled/no-op.'],
 ],
 'sections' => [
  'Overview' => [
    ['p',"AI Security covers two related areas. First, the AI Copilot: alert/case summarisation, natural-language hunt drafting, event explanation and Sigma-rule generation. Second, AI-app threat coverage: LLM-app logs (prompt injection, jailbreak, data exfiltration) ingested via Integrations and detected like any event. The /security view manages account security (passkeys/WebAuthn, sessions, refresh tokens)."],
    ['note',"Verified finding: the AI Copilot requires a configured LLM provider API key. On the reviewed install the key is not set, so AI endpoints are disabled or return a graceful no-op. ai_usage tracks token usage when active."],
  ],
  'Architecture' => [
    ['t',['Component','Responsibility'],[
      ['core/AI.php','LLM client for summarize / nl_hunt / explain / generate_rule; usage accounting (ai_usage).'],
      ['views/ai.php','AI Copilot UI.'],
      ['LLM-app integration (Normalizer llm_app)','Ingests AI-app security logs as category=llm events.'],
      ['core/WebAuthn.php + /security','Passkey registration/auth, session and token management.'],
    ],[3000,6360]],
  ],
  'Data Flow' => [
    ['n',[
      "AI Copilot: the analyst requests a summary/hunt/explanation/rule; core/AI.php calls the LLM provider (if a key is configured) and records usage in ai_usage.",
      "LLM-app monitoring: AI-app logs are pushed to Integrations (vendor llm_app), normalised to category=llm events and evaluated by detections.",
      "Account security: passkey ceremonies and session/token operations run through /security.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "AI Copilot is the AI entry under Operations.",
      "Account security (passkeys, sessions) is reached from the shield icon by the user profile (/security).",
    ]],
  ],
  'User Guide' => [
    ['n',[
      "Open AI Copilot; request a summary of an alert/case, draft a hunt from plain language, explain an event, or generate a Sigma rule.",
      "Review and verify AI output before acting; treat it as assistance, not authority.",
      "In Account Security, register a passkey and review/revoke your active sessions.",
    ]],
  ],
  'Analyst Guide' => [
    ['b',[
      "Use AI summarisation to speed triage, but validate the underlying evidence yourself.",
      "Use NL-hunt to draft a query, then refine it in Threat Hunting.",
      "For LLM-app alerts, follow the AI/LLM investigation checklist (identify app/user, classify injection/jailbreak/leak, assess exposure)."],
    ],
  ],
  'Administrator Guide' => [
    ['b',[
      "Configure the LLM provider API key to enable AI features; without it they are disabled by design.",
      "Monitor ai_usage for token consumption/cost.",
      "Encourage passkey (WebAuthn) enrolment; manage session/refresh-token policy.",
    ]],
  ],
  'Best Practices' => [
    ['b',[
      "Never let AI output trigger destructive actions automatically; keep a human in the loop.",
      "Do not send secrets/PII into prompts beyond what policy allows.",
      "Enforce MFA/passkeys for privileged accounts.",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Symptom','Likely cause','Resolution'],[
      ['AI features greyed out / no-op','LLM provider API key not configured.','Set the AI key in configuration.'],
      ['No LLM-app alerts','llm_app logs not ingested or no detection coverage.','Forward llm_app logs via Integrations; add detections.'],
      ['Passkey registration fails','Browser/WebAuthn or origin mismatch.','Use a supported browser; verify the configured origin/RP ID.'],
    ],[2600,3400,3360]],
  ],
  'Security Considerations' => [
    ['b',[
      "AI actions are advisory; destructive SOAR actions remain behind approval gates.",
      "WebAuthn provides phishing-resistant authentication; refresh tokens rotate.",
      "ai_usage and AI calls are tenant-scoped; prompt content should be governed by data policy.",
    ]],
  ],
  'Operational Procedures' => [
    ['b',[
      "Review ai_usage cost/volume periodically.",
      "Audit passkey enrolment and active sessions for privileged users.",
    ]],
  ],
  'Common Mistakes' => [
    ['b',[
      "Expecting AI Copilot to work without a configured provider key.",
      "Acting on AI output without verifying the evidence.",
      "Neglecting LLM-app detection coverage while ingesting llm_app logs.",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["Why is the AI Copilot not responding?","No LLM provider API key is configured; AI features are disabled until one is set."],
      ["What can the AI Copilot do?","Summarise alerts/cases, draft hunts from natural language, explain events, and generate Sigma rules."],
      ["How is AI-app (LLM) security covered?","By ingesting llm_app logs through Integrations and detecting on category=llm events."],
      ["What does /security manage?","Account security: passkeys/WebAuthn, active sessions and refresh tokens."],
    ]],
  ],
 ],
],

];
