<?php
/**
 * Module data — Core SOC modules: Dashboard, Alerts, Cases, Incidents.
 * Returns array of module definitions consumed by build_module_docs.php.
 * All facts grounded in verified source evidence.
 */
declare(strict_types=1);

return [

// ───────────────────────── DASHBOARD ─────────────────────────
[
 'name' => 'Dashboard',
 'subtitle' => 'Security Posture & KPI Dashboards',
 'meta' => [
   ['Primary routes', '/  and  /dashboard  (default landing);  /dashboards (variant gallery)'],
   ['UI views', 'views/dashboard.php, views/dashboards.php'],
   ['API', 'GET /api/v1/dashboard/stats, /dashboard/variant'],
   ['Module classes', 'modules/Dashboard/DashboardService.php, Metrics.php'],
   ['DB tables (read)', 'alerts, cases, events, assets, iocs, detections, audit_log'],
   ['Access', 'All authenticated users; MSSP variant: super_admin only'],
 ],
 'sections' => [
  'Overview' => [
    ['p',"The Dashboard is the landing surface of the platform and the SOC's at-a-glance view of security posture. It aggregates live counts and KPIs from alerts, cases, events and assets into role-appropriate variants."],
    ['h3','Available dashboard variants (verified in DashboardService.php)'],
    ['b',[
      "Executive: risk score, SLA compliance %, MTTR hours, triage rate %, alert MTTD, and an A-F posture scorecard.",
      "SOC: alerts by status, analyst workload distribution, recent alerts, 1-hour event count.",
      "Threat: ATT&CK heatmap, top attacker IPs, top MITRE techniques, active campaigns, IOC hits.",
      "Compliance: audit records, evidence items, MFA adoption %, active users, closed cases (30 days).",
      "MSSP: cross-tenant client roll-up of open alerts/cases/assets per tenant (super_admin only).",
    ]],
    ['note',"The posture scorecard (Metrics.php) is weighted: posture 30 pts, SLA 25 pts, responsiveness 20 pts, triage 15 pts, backlog 10 pts, mapped to an A-F letter grade."],
  ],
  'Architecture' => [
    ['p',"The Dashboard is a server-rendered view backed by an aggregation service. There is no separate data store; metrics are computed on demand from the operational tables."],
    ['t',['Component','Responsibility'],[
      ['views/dashboard.php','Renders the default landing dashboard and pulls stats via the API.'],
      ['views/dashboards.php','Variant gallery (Executive / SOC / Threat / Compliance / MSSP).'],
      ['DashboardService.php','Builds each variant payload from SQL aggregates, tenant-scoped.'],
      ['Metrics.php','Computes the posture scorecard and letter grade.'],
      ['api/v1/dashboard.php','Serves stats and variant JSON to the UI (polling).'],
    ],[3200,6160]],
    ['note',"Server-Sent Events (the /dashboard/stream action) are disabled on this host and return 204 No Content; the UI refreshes by polling."],
  ],
  'Data Flow' => [
    ['n',[
      "Detection, ingestion and case activity write rows into alerts, cases, events and assets.",
      "The UI requests GET /api/v1/dashboard/stats (and /variant) on load and on a refresh interval.",
      "DashboardService aggregates the relevant tables filtered by the current tenant (Tenant::require()).",
      "Metrics computes the scorecard from those aggregates.",
      "JSON is returned and rendered into cards, charts and tables.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "Dashboard is the first item in the left navigation and the default page after sign-in (/ or /dashboard).",
      "The Dashboards variant gallery is under Operations in the sidebar (/dashboards).",
      "super_admin users additionally see a Fleet Console entry for cross-tenant roll-up.",
      "A super_admin can switch the viewed client via the Viewing selector in the top bar; all global views then scope to that tenant.",
    ]],
  ],
  'User Guide' => [
    ['n',[
      "Sign in; you land on the default dashboard.",
      "Open Dashboards to choose a variant matching your need (Executive for leadership, SOC for shift work, Threat for hunting context, Compliance for audit posture).",
      "Hover charts for values; click through cards (e.g. open alerts) to the underlying queue.",
      "Use the top-bar clock and role badge to confirm your session context.",
    ]],
  ],
  'Analyst Guide' => [
    ['b',[
      "Start each shift on the SOC variant: confirm queue depth, your workload share and recent critical alerts.",
      "Use the Threat variant during hunts to see top techniques/attacker IPs and active campaigns.",
      "Treat the Executive MTTD/MTTR/SLA numbers as the team scoreboard; rising MTTR or falling SLA% signals backlog.",
    ]],
  ],
  'Administrator Guide' => [
    ['b',[
      "The MSSP variant and Fleet Console are restricted to super_admin and summarise every client tenant.",
      "Use the Viewing selector to inspect a single client's posture without leaving the operator account.",
      "Dashboards read live data; there is nothing to schedule, but the figures depend on the worker keeping cases/alerts current.",
    ]],
  ],
  'Best Practices' => [
    ['b',[
      "Pick the variant for the audience: do not show raw SOC queue depth to executives, or high-level grades to working analysts.",
      "Investigate a falling SLA compliance % the same day; it predicts overdue cases.",
      "Use the posture letter grade as a trend indicator over time, not an absolute score.",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Symptom','Likely cause','Resolution'],[
      ['Numbers look stale','Live aggregates depend on case/alert updates; worker not running.','Verify the worker/cron is processing; refresh the page.'],
      ['Live stream not updating','SSE is disabled on this host by design.','Expected; the UI polls instead. No action needed.'],
      ['MSSP variant missing','Restricted to super_admin.','Sign in as super_admin to view cross-tenant roll-up.'],
      ['Counts differ from a queue','Dashboard is tenant-scoped to the viewed tenant.','Check the Viewing selector matches the tenant you expect.'],
    ],[2600,3400,3360]],
  ],
  'Security Considerations' => [
    ['b',[
      "Every aggregate is tenant-scoped at the API layer (Tenant::require()); cross-tenant figures are gated to super_admin (role === 'super_admin').",
      "Dashboard endpoints are read-only GETs and therefore do not require CSRF.",
      "All queries use parameterised statements.",
    ]],
  ],
  'Operational Procedures' => [
    ['b',[
      "No periodic job is specific to the dashboard; accuracy depends on the platform worker keeping operational tables current.",
      "If onboarding a new tenant, confirm the dashboard renders for that tenant before handing access to the client.",
    ]],
  ],
  'Common Mistakes' => [
    ['b',[
      "Reading the dashboard while the Viewing selector points at another client and assuming the numbers are your own tenant's.",
      "Expecting real-time push updates; the host uses polling, not SSE.",
      "Comparing a client's letter grade across different time windows without noting the period.",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["Is the dashboard real-time?","It refreshes by polling; the streaming endpoint is intentionally disabled on this host."],
      ["Why can't I see the MSSP/Fleet view?","Those are super_admin-only cross-tenant views."],
      ["How is the posture grade calculated?","Metrics.php weights posture, SLA, responsiveness, triage and backlog into an A-F grade."],
      ["Can a client see other clients' data here?","No. All variants except MSSP are tenant-scoped, and MSSP is super_admin-only."],
    ]],
  ],
 ],
],

// ───────────────────────── ALERTS ─────────────────────────
[
 'name' => 'Alerts',
 'subtitle' => 'Alert Queue, Triage & Lifecycle',
 'meta' => [
   ['Primary routes', '/alerts (queue);  /alerts/{id} (detail)'],
   ['UI views', 'views/alerts/index.php, views/alerts/show.php'],
   ['API', 'GET /alerts, GET /alerts/{id}, PATCH /alerts/{id}, POST /alerts/{id}/ack, POST /alerts/{id}/close'],
   ['Module class', 'modules/Alerts/Manager.php'],
   ['DB tables', 'alerts (primary); detections, users, tenants (joins)'],
   ['Lifecycle', 'open -> triaged -> in_progress -> (suppressed) -> closed / false_positive'],
   ['Permissions', 'alert.read (view), alert.update (ack/close/assign)'],
 ],
 'sections' => [
  'Overview' => [
    ['p',"Alerts are the detection engine's output: security-relevant events that require analyst attention. The Alerts module is the primary working queue of the SOC, with deduplication, severity scoring, entity context and MITRE ATT&CK mapping."],
    ['h3','Key behaviours (verified in Manager.php)'],
    ['b',[
      "Deduplication: within a 1-hour window, the same tenant + detection + primary entity (IP/user/host) bumps hit_count and last_seen instead of creating a duplicate.",
      "Severity scale: INFO, LOW, MEDIUM, HIGH, CRITICAL, driving SLA and escalation.",
      "Status lifecycle: open, triaged (acknowledge alias), in_progress, suppressed, closed, false_positive.",
      "Each alert carries entities (ips/users/hosts), risk_score, confidence and MITRE tactic/technique.",
    ]],
  ],
  'Architecture' => [
    ['t',['Component','Responsibility'],[
      ['Detection engine / ingestion','Creates or correlates alerts via Manager::createOrCorrelate().'],
      ['Alerts/Manager.php','Dedup keying, status transitions, acknowledge, close, counts.'],
      ['views/alerts/index.php','Filterable queue with severity/status badges.'],
      ['views/alerts/show.php','Single-alert detail: entities, enrichment, raw, actions.'],
      ['api/v1/alerts.php','Session-authenticated read/update endpoints with CSRF on mutations.'],
    ],[3200,6160]],
    ['note',"Event references are stored on the alert as a JSON array and capped (array_slice to the last 200) to prevent unbounded growth."],
  ],
  'Data Flow' => [
    ['n',[
      "A sensor/integration ships an event; the detection engine evaluates it.",
      "A matching detection calls Manager::createOrCorrelate(), which computes a dedup key from tenant + detection + primary entity.",
      "If a matching open alert exists within the 1-hour window, hit_count and last_seen are bumped; otherwise a new alert row is inserted.",
      "Analysts triage from the queue: acknowledge (open -> triaged), assign, investigate (in_progress).",
      "On resolution the alert is closed with a reason (or marked false_positive/suppressed); the action is written to the audit log.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "Alerts is the second item in the primary navigation.",
      "The global search box in the header jumps to /alerts?q=... for a quick lookup.",
      "Click any alert row to open its detail view at /alerts/{id}.",
    ]],
  ],
  'User Guide' => [
    ['n',[
      "Open Alerts to see the queue, sorted by recency/severity.",
      "Click an alert to view entities, enrichment, the matched rule and raw payload.",
      "Acknowledge to claim it (moves open -> triaged and stamps acknowledged_at/by).",
      "When resolved, Close with a reason, or mark False Positive / Suppress with justification.",
    ]],
  ],
  'Analyst Guide' => [
    ['b',[
      "Triage in severity order; fast-track HIGH/CRITICAL and pre-notify L2/L3.",
      "Use the entity panels and intel/IOC hits to decide true vs false positive before acting.",
      "A repeated alert with a rising hit_count is the same activity deduplicated, not many incidents; investigate the pattern once.",
      "If an alert is a rule false positive, raise a detection-tuning request rather than silently suppressing.",
      "For material confirmed activity, open a case (see the Cases module) and link the alert.",
    ]],
  ],
  'Administrator Guide' => [
    ['b',[
      "Alert volume and dedup behaviour are driven by detection content; tune noisy rules in Detections.",
      "Ensure the worker is running so auto-triage playbooks (for CRITICAL alerts) and case creation fire promptly.",
      "Permissions: grant alert.update only to roles that should change alert state.",
    ]],
  ],
  'Best Practices' => [
    ['b',[
      "Always record a reason on close; it feeds reporting and audit.",
      "Acknowledge promptly to start the SLA clock and avoid duplicate effort across analysts.",
      "Prefer false_positive (with justification) over suppression so the signal is captured for tuning.",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Symptom','Likely cause','Resolution'],[
      ['No new alerts arriving','Sensor/ingestion not delivering, or API key invalid.','Verify the sensor is shipping events and the ingest API key is valid.'],
      ['One incident shows as many alerts','Different primary entities or outside the 1-hour dedup window.','Expected; correlate them under a single case/investigation.'],
      ['Cannot acknowledge/close','Missing alert.update permission.','Assign an appropriate role to the analyst.'],
      ['Alert reappears after close','New activity matched again after the window.','Investigate as fresh activity; consider a tuning or block.'],
    ],[2600,3400,3360]],
  ],
  'Security Considerations' => [
    ['b',[
      "All queries filter by tenant_id; analysts only see their tenant's alerts (super_admin can view all).",
      "Mutations (ack/close/update) require a CSRF token (x-csrf-token header).",
      "Inputs are validated: titles bounded to 255 chars, severity/status coerced to known enums.",
    ]],
  ],
  'Operational Procedures' => [
    ['b',[
      "Shift handover: review open and in_progress alerts and any unacknowledged CRITICAL/HIGH items.",
      "Periodically review false_positive trends to drive detection tuning.",
    ]],
  ],
  'Common Mistakes' => [
    ['b',[
      "Closing an alert without a reason, weakening the audit trail and reports.",
      "Treating each deduplicated hit as a separate incident.",
      "Suppressing a rule false positive instead of fixing the rule, hiding future true positives.",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["What is the difference between suppress and false positive?","Suppress hides the alert; false_positive records that it was not a real threat (preferred for tuning)."],
      ["How long is the dedup window?","One hour, keyed on tenant + detection + primary entity."],
      ["Does acknowledging assign the alert to me?","Acknowledge moves it to triaged and stamps who/when; assignment is tracked on the alert."],
      ["Where do alerts become incidents?","Open a case from the alert; cases implement the incident lifecycle."],
    ]],
  ],
 ],
],

// ───────────────────────── CASES ─────────────────────────
[
 'name' => 'Cases',
 'subtitle' => 'Incident Case Management (NIST IR)',
 'meta' => [
   ['Primary routes', '/cases (list);  /cases/{id} (detail)'],
   ['UI views', 'views/cases/index.php, views/cases/show.php'],
   ['API', 'GET/POST /cases, GET/PATCH /cases/{id}, notes, evidence, attach, timeline, attack, links, link, unlink'],
   ['Module class', 'modules/Cases/Manager.php'],
   ['DB tables', 'cases, case_alerts, case_notes, case_evidence, case_links'],
   ['Lifecycle', 'new -> triaged -> investigating -> containing -> eradicating -> recovering -> closed'],
   ['SLA (hours)', 'CRITICAL 2, HIGH 8, MEDIUM 24, LOW 72, INFO 168'],
   ['Permissions', 'case.create, case.update; read by any authenticated tenant user'],
 ],
 'sections' => [
  'Overview' => [
    ['p',"Cases are the platform's incident records. A case coordinates investigation and response across one or more alerts, following the NIST SP 800-61 incident-response lifecycle with an automatically assigned SLA deadline."],
    ['h3','Capabilities (verified in Manager.php)'],
    ['b',[
      "NIST IR lifecycle states: new, triaged, investigating, containing, eradicating, recovering, closed.",
      "SLA deadline set at creation by severity (CRITICAL 2h, HIGH 8h, MEDIUM 24h, LOW 72h, INFO 168h).",
      "Attach alerts (case_alerts), add internal/public notes, upload evidence with SHA-256 hashing.",
      "Reconstruct a chronological timeline from attached alerts and events; aggregate ATT&CK techniques.",
      "Link related cases (related / duplicate / parent / child / merged_from).",
      "Metrics: open count, overdue (sla_due_at past), average MTTR, closed in last 30 days.",
    ]],
  ],
  'Architecture' => [
    ['t',['Component','Responsibility'],[
      ['Cases/Manager.php','Lifecycle, SLA, notes, evidence, timeline, attack mapping, links, metrics.'],
      ['cases','Primary record with status, severity, sla_due_at, opened/acknowledged/closed stamps.'],
      ['case_alerts','Many-to-many link from cases to alerts.'],
      ['case_notes / case_evidence','Timestamped analyst notes and uploaded artifacts (with hash).'],
      ['case_links','Bidirectional relationships between cases.'],
      ['Evidence store','/storage/evidence/{tenantId}/{caseId}/ with SHA-256 filenames.'],
    ],[3000,6360]],
  ],
  'Data Flow' => [
    ['n',[
      "An analyst creates a case from an alert (or manually); the SLA deadline is computed from severity.",
      "Alerts are attached via case_alerts; notes and evidence are added during investigation.",
      "Evidence files are stored under a tenant- and case-scoped path with a SHA-256 hash.",
      "The case progresses through the NIST states as containment/eradication/recovery proceed.",
      "The timeline view merges case events, attached alerts, events, notes and evidence chronologically.",
      "On closure the case is set to closed; metrics (MTTR, overdue) update accordingly.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "Cases is the third item in the primary navigation.",
      "Open a case to access tabs/panels for timeline, attached alerts, ATT&CK mapping, notes, evidence and links.",
      "Create a case directly from an alert's detail view to pre-link it.",
    ]],
  ],
  'User Guide' => [
    ['n',[
      "Open Cases to see the list with status, severity and SLA state.",
      "Create a case (from an alert or manually); set severity, assignee and a summary.",
      "Attach the relevant alert(s) and add notes as you investigate.",
      "Upload evidence; the platform records a SHA-256 hash and stores it in a tenant-scoped path.",
      "Advance the status as you contain, eradicate and recover; close with a final disposition.",
    ]],
  ],
  'Analyst Guide' => [
    ['b',[
      "Open a case as soon as activity is material or multi-step; do not work large incidents only from the alert queue.",
      "Use the timeline to establish sequence and dwell time; use the ATT&CK aggregation to summarise techniques.",
      "Record every action as a note with timestamps; this becomes the incident record and audit evidence.",
      "Link duplicate or related cases rather than re-investigating the same activity.",
      "Watch the SLA deadline; overdue cases surface on the executive dashboard.",
    ]],
  ],
  'Administrator Guide' => [
    ['b',[
      "The auto-triage playbook can open a case automatically for CRITICAL alerts; ensure the worker runs.",
      "Evidence is stored per tenant on disk; include /storage/evidence in backups and retention policy.",
      "Grant case.create/case.update appropriately; read access is available to any authenticated tenant user."]],
  ],
  'Best Practices' => [
    ['b',[
      "Set severity accurately at creation; it fixes the SLA deadline.",
      "Hash and attach evidence in-platform rather than storing it externally, to preserve chain of custody.",
      "Use case links to express duplicate/parent-child relationships for campaigns.",
      "Close with a complete after-action summary; it feeds reporting and lessons learned.",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Symptom','Likely cause','Resolution'],[
      ['Case has no SLA deadline','Severity not set at creation.','Set severity; the deadline derives from it.'],
      ['Evidence upload fails','File exceeds the 100 MB limit or MIME check failed.','Reduce size / verify file type; retry.'],
      ['Timeline looks empty','No alerts attached, or attached alerts have no events.','Attach the relevant alerts; confirm they carry event references.'],
      ['Cannot create a case','Missing case.create permission.','Assign an appropriate role.'],
    ],[2600,3400,3360]],
  ],
  'Security Considerations' => [
    ['b',[
      "All case data is tenant-scoped; evidence is stored under a per-tenant, per-case directory preventing cross-tenant access.",
      "Evidence uploads are validated (MIME type, 100 MB cap) and SHA-256 hashed; filenames are sanitised.",
      "All mutations require CSRF tokens; every operation (create, attach, note, evidence, update, link) is audit-logged.",
    ]],
  ],
  'Operational Procedures' => [
    ['b',[
      "Daily: review overdue and open cases; reassign stale ones.",
      "Per incident: complete containment/eradication/recovery states before closing.",
      "Retention/backup: include the evidence store and case tables per the data-retention policy.",
    ]],
  ],
  'Common Mistakes' => [
    ['b',[
      "Investigating a multi-stage incident only in the alert queue and never opening a case (losing the record and SLA).",
      "Storing evidence outside the platform, breaking chain of custody.",
      "Closing a case while leaving the lifecycle state inconsistent with the work actually done.",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["Are cases the same as incidents?","Yes. The platform implements incidents as cases following the NIST IR lifecycle (see the Incidents module document)."],
      ["How is the SLA deadline set?","Automatically at creation from severity: CRITICAL 2h, HIGH 8h, MEDIUM 24h, LOW 72h, INFO 168h."],
      ["Where is evidence stored?","Under /storage/evidence/{tenantId}/{caseId}/ with a SHA-256 hash recorded."],
      ["Can I merge duplicate cases?","Use case links (duplicate / merged_from) to relate them; links are bidirectional."],
    ]],
  ],
 ],
],

// ───────────────────────── INCIDENTS ─────────────────────────
[
 'name' => 'Incidents',
 'subtitle' => 'Incident Management via the Cases Lifecycle',
 'meta' => [
   ['Implemented as', 'The Cases module (NIST IR lifecycle). There is no separate /incidents route or table.'],
   ['Routes', '/cases, /cases/{id} (no /incidents route exists)'],
   ['Module class', 'modules/Cases/Manager.php'],
   ['DB tables', 'cases (+ case_alerts, case_notes, case_evidence, case_links)'],
   ['Lifecycle', 'new -> triaged -> investigating -> containing -> eradicating -> recovering -> closed'],
   ['SLA (hours)', 'CRITICAL 2, HIGH 8, MEDIUM 24, LOW 72, INFO 168'],
 ],
 'sections' => [
  'Overview' => [
    ['note',"Verified finding: there is no standalone Incidents module. No /incidents route, no incidents table, and no modules/Incidents directory exist in the source. Incidents are realised by the Cases module."],
    ['p',"In Spectranox, an incident is a Case progressed through the NIST SP 800-61 lifecycle. The seven case states map directly to incident-response phases, and the case SLA clock provides the incident response deadline. This document explains that mapping; for full operational detail use the Cases module document."],
    ['t',['Case state','NIST IR phase / meaning'],[
      ['new','Initial report; detection and analysis beginning.'],
      ['triaged','Acknowledged and initially assessed by the SOC.'],
      ['investigating','Active analysis; scope and impact being established.'],
      ['containing','Containment actions in progress.'],
      ['eradicating','Threat and root-cause conditions being removed.'],
      ['recovering','Affected systems/identities restored and validated.'],
      ['closed','Incident resolved; post-incident review complete.'],
    ],[2600,6760]],
  ],
  'Architecture' => [
    ['p',"The incident record is the cases table and its satellites. There is no additional incident store. The same Manager that drives cases drives incidents."],
    ['b',[
      "cases: the incident record (status, severity, sla_due_at, opened/acknowledged/closed stamps).",
      "case_alerts: the alerts that constitute the incident.",
      "case_notes / case_evidence: the investigation record and artifacts (SHA-256 hashed).",
      "case_links: relationships between incidents (duplicate / parent / child / campaign grouping).",
    ]],
  ],
  'Data Flow' => [
    ['n',[
      "A confirmed, material alert is escalated and a case (incident) is opened, linking the alert(s).",
      "The case SLA deadline is set from severity, giving the incident its response clock.",
      "Responders advance the state through containing, eradicating and recovering as they work.",
      "Notes and evidence accumulate as the incident record; the timeline reconstructs the sequence.",
      "The incident is closed with an after-action summary; MTTR and SLA outcomes are recorded.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "Use the Cases entry in the primary navigation; there is no separate Incidents menu item.",
      "Filter cases by severity/status to focus on active incidents.",
    ]],
  ],
  'User Guide' => [
    ['p',"Manage incidents exactly as cases: create a case for the incident, attach alerts, set severity (which fixes the SLA), record notes/evidence, advance the lifecycle, and close. See the Cases module document for step-by-step guidance."],
  ],
  'Analyst Guide' => [
    ['b',[
      "Declare an incident by opening a case the moment activity is confirmed and material or multi-stage.",
      "Use the lifecycle states deliberately: do not skip containing/eradicating/recovering on a real incident.",
      "Treat the case timeline and notes as the authoritative incident record for reporting and audit.",
    ]],
  ],
  'Administrator Guide' => [
    ['b',[
      "For CRITICAL alerts, the auto-triage playbook can open the incident case automatically; keep the worker running.",
      "Major-incident declaration is an operational decision by the SOC Lead, recorded on the case (no separate system flag exists).",
      "Retention and evidence handling follow the Cases module configuration.",
    ]],
  ],
  'Best Practices' => [
    ['b',[
      "Map your IR runbook phases to the case states so analysts know which state corresponds to which activity.",
      "Use severity honestly; it sets the incident SLA.",
      "Link related incidents for campaign tracking rather than duplicating investigation.",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Question','Answer'],[
      ['Where is the Incidents screen?','There is none; use Cases. Incidents are cases.'],
      ['Is there an incident severity separate from case severity?','No; they are the same field on the case.'],
      ['How do I set an incident deadline?','Set case severity; the SLA deadline derives from it.'],
    ],[3400,5960]],
  ],
  'Security Considerations' => [
    ['p',"Identical to Cases: tenant-scoped data, CSRF on mutations, audit logging of every action, SHA-256-hashed evidence in a per-tenant store."],
  ],
  'Operational Procedures' => [
    ['p',"Follow the Cases operational procedures and the SOC Analyst Runbook (phases 8-13 cover incident creation through closure). The runbook phases map onto the case lifecycle states described above."],
  ],
  'Common Mistakes' => [
    ['b',[
      "Looking for a dedicated Incidents area; everything lives under Cases.",
      "Assuming incidents have a separate data model or extra fields; they do not.",
      "Closing the case without progressing the lifecycle states to reflect the actual response.",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["Is there a separate Incidents module?","No. Incidents are implemented as Cases with the NIST IR lifecycle. This is a verified source fact."],
      ["Why is it modelled this way?","A single case record covers the full alert-to-closure incident workflow, avoiding a parallel data model."],
      ["Where do I read the full procedure?","See the Cases module document and the SOC Analyst Runbook."],
    ]],
  ],
 ],
],

];
