<?php
/**
 * Module data — Governance & administration modules:
 * Reports, Audit Logs, Compliance, Users, RBAC, Clients, API Keys,
 * Integrations, Settings, Platform Administration.
 */
declare(strict_types=1);

return [

// ───────────────────────── REPORTS ─────────────────────────
[
 'name' => 'Reports',
 'subtitle' => 'Multi-Format Reporting & Evidence Export',
 'meta' => [
   ['Primary route', '/reports'],
   ['UI view', 'views/reports.php'],
   ['API', 'GET /api/v1/reports (generate/stream)'],
   ['Module classes', 'modules/Reports/Generator.php, Pdf.php, Xlsx.php'],
   ['DB tables (read)', 'alerts, cases, events, detections, users, audit_log, iocs'],
   ['Formats', 'PDF, CSV, XLSX (fallback to CSV if ZipArchive absent), JSON, HTML'],
   ['Access', 'auditor, engineer, analyst_l3, tenant_admin, super_admin'],
 ],
 'sections' => [
  'Overview' => [
    ['p',"Reports generates on-demand, multi-format outputs for leadership, audit and client delivery. Reports stream directly to the browser; they are not persisted server-side."],
    ['h3','Report templates (verified)'],
    ['b',[
      "exec_summary: 30-day alert/case KPIs, top attacker IPs, top MITRE techniques, top detections (fully implemented).",
      "compliance: per-framework control evidence (fully implemented, see Compliance).",
      "incident, threat_brief, ueba, mitre_coverage: referenced in the UI but currently stub/partial output.",
    ]],
    ['note',"Verified limitation: the recent-reports list always returns empty (no persistence); only exec_summary and compliance produce complete content."],
  ],
  'Architecture' => [
    ['t',['Component','Responsibility'],[
      ['Generator.php','Aggregates SQL data for executiveSummary and complianceEvidence.'],
      ['Pdf.php','Dependency-free PDF writer.'],
      ['Xlsx.php','Excel writer; falls back to CSV if ZipArchive is unavailable.'],
      ['api/v1/reports.php','Period parsing, template + format dispatch, streaming.'],
    ],[3000,6360]],
  ],
  'Data Flow' => [
    ['n',[
      "The user selects a template, format and period in the UI.",
      "The API validates the period (7d/30d/quarter/year) and calls the Generator.",
      "Generator runs tenant-scoped SQL aggregates.",
      "The chosen formatter (PDF/CSV/XLSX/JSON/HTML) streams the file to the browser.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "Reports is in the primary navigation, gated to auditor/engineer/analyst_l3/tenant_admin/super_admin.",
      "Pick a template and format, then generate.",
    ]],
  ],
  'User Guide' => [
    ['n',[
      "Open Reports.",
      "Choose a template (Executive Summary or Compliance are complete) and a period.",
      "Select a format (PDF for delivery, CSV/XLSX for data, JSON for automation).",
      "Generate; the file downloads/streams.",
    ]],
  ],
  'Analyst Guide' => [
    ['b',[
      "Use Executive Summary for shift/period reporting.",
      "Use Compliance reports as audit evidence (see the Compliance module).",
      "For incident reports today, export case data and use the runbook incident template until that report type is completed.",
    ]],
  ],
  'Administrator Guide' => [
    ['b',[
      "Reports read live data; there is nothing to schedule, but accuracy depends on current alert/case state.",
      "XLSX requires the ZipArchive extension; otherwise the platform serves CSV.",
      "Access is role-gated; reports are tenant-scoped.",
    ]],
  ],
  'Best Practices' => [
    ['b',[
      "Use PDF for external/client delivery and CSV/XLSX for analysis.",
      "State the reporting period explicitly when sharing a report.",
      "Prefer the Compliance module export for framework evidence.",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Symptom','Likely cause','Resolution'],[
      ['Report is empty/stub','Template is one of the partial types (incident/threat_brief/ueba/mitre_coverage).','Use exec_summary or compliance; others are not complete.'],
      ['XLSX came as CSV','ZipArchive extension unavailable.','Install/enable ZipArchive, or accept CSV.'],
      ['Recent reports list empty','No server-side persistence by design.','Expected; regenerate as needed.'],
    ],[2600,3400,3360]],
  ],
  'Security Considerations' => [
    ['b',[
      "All report queries are tenant-scoped; cross-tenant data is not exposed.",
      "The period parameter is regex-validated to prevent injection.",
      "Reports are read-only (GET) and stream without persisting to disk.",
    ]],
  ],
  'Operational Procedures' => [
    ['b',[
      "Generate period reports for leadership on your reporting cadence.",
      "Archive externally any reports you must retain, since the platform does not store them.",
    ]],
  ],
  'Common Mistakes' => [
    ['b',[
      "Relying on a partial template (incident/threat_brief/ueba/mitre_coverage) for a complete report.",
      "Expecting reports to be saved in-platform.",
      "Sharing a report without stating its period.",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["Which report templates are complete?","Executive Summary and Compliance. The others are referenced but currently stub/partial."],
      ["Are reports stored?","No; they stream on demand and are not persisted."],
      ["What formats are supported?","PDF, CSV, XLSX (CSV fallback), JSON and HTML."],
    ]],
  ],
 ],
],

// ───────────────────────── AUDIT LOGS ─────────────────────────
[
 'name' => 'Audit Logs',
 'subtitle' => 'Tamper-Evident Audit Trail & Security Events',
 'meta' => [
   ['Primary routes', '/admin/audit; /admin/login-history (Security Events)'],
   ['UI views', 'views/admin/audit.php, views/admin/login_history.php'],
   ['API', 'GET /api/v1/admin/audit; GET /api/v1/admin/login-history'],
   ['Module class', 'core/Audit.php'],
   ['DB tables', 'audit_log (HMAC-chained), login_history'],
   ['Access', 'admin.audit.read -> auditor, tenant_admin, super_admin'],
 ],
 'sections' => [
  'Overview' => [
    ['p',"The Audit Log is an append-only, HMAC-chained record of system actions (authentication, user/admin changes, API-key operations, tenant switches, settings changes, playbook runs and more). Each record is signed using the previous record's signature, so post-hoc tampering is detectable. Security Events (login_history) records authentication attempts with risk factors and outcomes."],
  ],
  'Architecture' => [
    ['t',['Component','Responsibility'],[
      ['core/Audit.php','Audit::log() appends a signed record; verifyChain() validates the HMAC chain.'],
      ['audit_log','actor_type/id, action, resource, result, ip, user_agent, meta, signature, occurred_at.'],
      ['login_history','user, ip, fingerprint, geo, risk_score, risk_factors, outcome.'],
      ['admin views','Searchable audit and login-history UIs with time-range filters.'],
    ],[3000,6360]],
    ['note',"Verified limitation: some UI controls (chain-verify button, ?q= search, CSV export, outcome filter) are referenced in the audit view but not fully wired in api/v1/admin.php (NOT VERIFIED as implemented endpoints)."],
  ],
  'Data Flow' => [
    ['n',[
      "A privileged or security-relevant action calls Audit::log() with actor, action, resource, result and metadata.",
      "The record's signature is computed as HMAC over the previous signature plus the record payload, then inserted (INSERT-only).",
      "Authentication attempts are written to login_history with risk scoring and outcome.",
      "Auditors query the trail by time window/range; chain verification (where implemented) detects tampering.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "Audit Log and Security Events are under the Admin section, visible to auditor/tenant_admin/super_admin.",
      "Filter by time window or explicit from/to range.",
    ]],
  ],
  'User Guide' => [
    ['n',[
      "Open Admin > Audit Log.",
      "Set a time window or from/to range to scope results.",
      "Review actor, action, target, result, IP and metadata for each event.",
      "Open Security Events to review authentication outcomes and risk factors.",
    ]],
  ],
  'Analyst Guide' => [
    ['b',[
      "Use the audit trail to reconstruct who did what during an incident.",
      "Cross-reference Security Events (impossible travel, new country/device) with identity alerts.",
      "Treat the audit log as evidence; it is tamper-evident and should not be edited.",
    ]],
  ],
  'Administrator Guide' => [
    ['b',[
      "The audit log is append-only; never attempt to modify rows (it breaks the HMAC chain).",
      "Set audit retention per policy; include audit_log and login_history in backups.",
      "Only auditor/tenant_admin/super_admin can read the trail; super_admin sees all tenants.",
    ]],
  ],
  'Best Practices' => [
    ['b',[
      "Review Security Events regularly for risky sign-ins.",
      "Retain audit data to satisfy compliance frameworks (logging controls).",
      "Investigate any chain-verification failure immediately.",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Symptom','Likely cause','Resolution'],[
      ['No audit entries','Window too narrow.','Widen the window (0 = all) or set an explicit range.'],
      ['Chain-verify button does nothing','Endpoint not fully wired in this build.','Verify integrity via core/Audit::verifyChain() directly; treat UI control as unverified.'],
      ['Export/search missing','Those controls are not fully implemented in the API.','Use time-range filtering; export via direct query if required.'],
    ],[2600,3400,3360]],
  ],
  'Security Considerations' => [
    ['b',[
      "Append-only with an HMAC signature chain makes tampering detectable.",
      "Tenant isolation applies; super_admin can view across tenants.",
      "IP and user-agent are captured for forensics; records distinguish user/api_key/system/agent actors.",
    ]],
  ],
  'Operational Procedures' => [
    ['b',[
      "Periodically run chain verification (via core/Audit) and investigate breaks.",
      "Enforce retention and backup of audit data.",
    ]],
  ],
  'Common Mistakes' => [
    ['b',[
      "Assuming the UI export/search controls are fully functional.",
      "Editing or pruning audit rows manually, breaking the chain.",
      "Ignoring Security Events risk signals.",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["Is the audit log tamper-proof?","It is tamper-evident: an HMAC chain detects modification of past records."],
      ["Who can read it?","auditor, tenant_admin and super_admin (super_admin across tenants)."],
      ["Are all UI buttons (verify/search/export) functional?","Some are referenced but not fully wired in this build; treat them as NOT VERIFIED."],
    ]],
  ],
 ],
],

// ───────────────────────── COMPLIANCE ─────────────────────────
[
 'name' => 'Compliance',
 'subtitle' => 'Continuous Control Evidence & Coverage',
 'meta' => [
   ['Primary route', '/compliance'],
   ['UI view', 'views/compliance.php'],
   ['API', 'GET /compliance/frameworks, /compliance/report, /compliance/summary'],
   ['Module classes', 'modules/Compliance/Frameworks.php, ReportEngine.php'],
   ['Frameworks', 'ISO 27001, SOC 2, PCI DSS, HIPAA, NIST CSF'],
   ['Access', 'auditor, tenant_admin, super_admin (admin.audit.read)'],
 ],
 'sections' => [
  'Overview' => [
    ['p',"Compliance continuously assesses each framework control against live platform signals (MFA adoption, RBAC, encryption, audit-chain integrity, logging, detection, retention, vulnerability management, threat intel, incident management) and computes a per-control status and overall coverage percentage."],
    ['t',['Framework','Controls assessed'],[
      ['ISO 27001','9 controls (A.5.x / A.8.x).'],
      ['SOC 2','8 controls (CC6/CC7/CC4/A1).'],
      ['PCI DSS','8 controls (Req 3/6/7/8/10/11/12).'],
      ['HIPAA','7 controls (164.308 / 164.312).'],
      ['NIST CSF','9 controls (PR/DE/ID/RS).'],
    ],[3000,6360]],
  ],
  'Architecture' => [
    ['t',['Component','Responsibility'],[
      ['Frameworks.php','Static control definitions and control-to-signal mapping.'],
      ['ReportEngine.php','Evaluates signals, maps to met/partial/gap, computes coverage %.'],
      ['api/v1/compliance.php','frameworks / report / summary endpoints.'],
    ],[3000,6360]],
    ['note',"Status weights: met = 1.0, partial = 0.5, gap = 0.0. Coverage = (sum of weights / control count) x 100. Signals use live data, so coverage is current at query time."],
  ],
  'Data Flow' => [
    ['n',[
      "The summary view requests coverage for all frameworks.",
      "ReportEngine evaluates each signal per tenant against live tables (users, audit_log, detections, iocs, cases, vulnerabilities).",
      "Each control is mapped to a signal and scored met/partial/gap.",
      "Coverage % is computed and the per-control detail returned; export routes through the Reports module.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "Compliance is under Operations, gated to auditor/tenant_admin/super_admin.",
      "Open a framework to drill into per-control status.",
    ]],
  ],
  'User Guide' => [
    ['n',[
      "Open Compliance to see coverage scorecards per framework.",
      "Click a framework for the per-control table (status + the evaluated signal).",
      "Export the framework evidence via the report buttons (PDF/CSV).",
    ]],
  ],
  'Analyst Guide' => [
    ['b',[
      "Use compliance coverage to evidence control operation during audits.",
      "Treat partial/gap controls as remediation backlog (e.g. raise MFA adoption to reach met).",
      "Coverage reflects live state; re-check after changes.",
    ]],
  ],
  'Administrator Guide' => [
    ['b',[
      "MFA adoption met threshold is 90% of active users; below that the control is partial.",
      "Audit-chain integrity feeds the logging/audit controls; investigate any chain break.",
      "The vulnerabilities table may be absent; the engine guards those counts (safeCount).",
    ]],
  ],
  'Best Practices' => [
    ['b',[
      "Drive partial controls to met by closing the underlying signal gap.",
      "Export framework evidence at audit time, dated to the period.",
      "Re-run after configuration changes to confirm controls still pass.",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Symptom','Likely cause','Resolution'],[
      ['MFA control partial','Below 90% active-user MFA adoption.','Increase passkey/MFA enrolment.'],
      ['Vuln control partial','vulnerabilities table empty/absent.','Import scan results (ASM) to populate vulnerabilities.'],
      ['Auto-open case on gap not happening','That behaviour is described in the UI but not implemented.','Treat gaps as manual remediation items (NOT VERIFIED as automated).'],
    ],[2600,3400,3360]],
  ],
  'Security Considerations' => [
    ['b',[
      "Per-tenant evaluation; one tenant's coverage never reflects another's data.",
      "Signals read live data, avoiding stale snapshots.",
      "Access is restricted to audit-capable roles.",
    ]],
  ],
  'Operational Procedures' => [
    ['b',[
      "Review coverage before audits and after major changes.",
      "Track partial/gap controls to closure with owners.",
    ]],
  ],
  'Common Mistakes' => [
    ['b',[
      "Assuming a control gap automatically opens a case (it does not in this build).",
      "Treating coverage as a point-in-time certificate rather than a live measure.",
      "Ignoring the 90% MFA threshold when chasing a met status.",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["Which frameworks are supported?","ISO 27001, SOC 2, PCI DSS, HIPAA and NIST CSF."],
      ["How is coverage calculated?","Weighted: met 1.0, partial 0.5, gap 0.0, averaged over the framework controls."],
      ["Is the evidence live?","Yes; signals evaluate current platform state at query time."],
    ]],
  ],
 ],
],

// ───────────────────────── USERS ─────────────────────────
[
 'name' => 'Users',
 'subtitle' => 'User Accounts & Lifecycle',
 'meta' => [
   ['Primary route', '/admin/users'],
   ['UI view', 'views/admin/users.php'],
   ['API', 'GET /admin/users; POST /admin/users, /admin/users/{id}/reset'],
   ['Module class', 'core/Auth.php (account ops), api/v1/admin.php'],
   ['DB tables', 'users'],
   ['Access', 'tenant_admin, super_admin (Admin section)'],
 ],
 'sections' => [
  'Overview' => [
    ['p',"The Users module manages accounts within a tenant: creation, role assignment, password reset and status changes. Passwords are hashed with Argon2id; MFA/passkey enrolment is handled in Account Security."],
  ],
  'Architecture' => [
    ['t',['Component','Responsibility'],[
      ['api/v1/admin.php','create_user, reset_user, status change, list users.'],
      ['core/Auth.php','Authentication, password hashing/verification, capability checks.'],
      ['users table','Identity, role, tenant, MFA flags, status, timestamps.'],
    ],[3000,6360]],
  ],
  'Data Flow' => [
    ['n',[
      "A tenant_admin creates a user with a role and tenant; the password is Argon2id-hashed.",
      "The user authenticates; login risk is scored and recorded in Security Events.",
      "Admins reset passwords or change status; each action is audit-logged.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "Users & Roles is the first Admin entry, visible to tenant_admin/super_admin.",
      "Create, edit roles, reset passwords and toggle status from the list.",
    ]],
  ],
  'User Guide' => [
    ['n',[
      "Open Admin > Users & Roles.",
      "Create a user: set email/display name, assign a role and tenant.",
      "Reset a password or change account status as needed.",
    ]],
  ],
  'Analyst Guide' => [
    ['p',"Analysts generally do not manage users. During an incident, request that an admin disable a compromised account; account-takeover handling is covered by Endpoint/UEBA/Account Security."],
  ],
  'Administrator Guide' => [
    ['b',[
      "Assign the least-privilege role that lets the user do their job (see the RBAC module).",
      "Disable rather than delete departed users to preserve audit linkage.",
      "Enforce MFA/passkey enrolment, especially for privileged roles.",
    ]],
  ],
  'Best Practices' => [
    ['b',[
      "Apply least privilege and review roles periodically.",
      "Use unique accounts per person; avoid shared logins.",
      "Reset and re-enrol MFA after any suspected account compromise.",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Symptom','Likely cause','Resolution'],[
      ['Cannot create users','Not tenant_admin/super_admin.','Use an admin account.'],
      ['User cannot sign in','Disabled status or failed MFA.','Check status; reset password/MFA.'],
      ['User sees too much/little','Wrong role.','Adjust the role per RBAC.'],
    ],[2600,3400,3360]],
  ],
  'Security Considerations' => [
    ['b',[
      "Passwords are Argon2id-hashed; never stored in plain text.",
      "User management is tenant-scoped; super_admin can act across tenants.",
      "All user operations require CSRF and are audit-logged.",
    ]],
  ],
  'Operational Procedures' => [
    ['b',[
      "Run a periodic access review (roles, dormant accounts).",
      "Offboard promptly by disabling accounts.",
    ]],
  ],
  'Common Mistakes' => [
    ['b',[
      "Over-granting tenant_admin/super_admin.",
      "Deleting users and losing audit history (disable instead).",
      "Skipping MFA enrolment for privileged accounts.",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["Who can manage users?","tenant_admin and super_admin."],
      ["How are passwords stored?","Hashed with Argon2id."],
      ["Should I delete departed users?","Prefer disabling to preserve audit linkage."],
    ]],
  ],
 ],
],

// ───────────────────────── RBAC ─────────────────────────
[
 'name' => 'RBAC',
 'subtitle' => 'Role-Based Access Control (Cross-Cutting)',
 'meta' => [
   ['Implemented by', 'core/Auth.php capability map + per-view/route gating. No dedicated RBAC screen.'],
   ['Roles (rank)', 'super_admin 100, tenant_admin 80, engineer 70, analyst_l3 60, analyst_l2 50, responder 45, analyst_l1 40, auditor 30, viewer 10'],
   ['Enforcement', 'Auth::require(capability); UI gating in views/layouts/app.php ($gated)'],
   ['Where set', 'Per user in the Users module (role field)'],
 ],
 'sections' => [
  'Overview' => [
    ['note',"Verified finding: RBAC is a cross-cutting mechanism, not a standalone screen. Roles are assigned in the Users module; capabilities are enforced in core/Auth.php and gated in the UI."],
    ['p',"Nine roles with numeric ranks define what each account can do. Capabilities (e.g. alert.update, detection.write, playbook.run, admin.audit.read) are checked server-side via Auth::require(); navigation visibility is gated by role in the layout."],
    ['t',['Role','Rank','Typical scope'],[
      ['super_admin','100','Full platform + cross-tenant fleet/switch.'],
      ['tenant_admin','80','Full administration within a tenant.'],
      ['engineer','70','Detection authoring, correlation/hunting content.'],
      ['analyst_l3 / responder','60 / 45','Advanced IR; run playbooks; agent commands.'],
      ['analyst_l2','50','Investigation, close alerts, update cases.'],
      ['analyst_l1','40','Triage, create cases.'],
      ['auditor','30','Read audit/compliance/reports.'],
      ['viewer','10','Read-only visibility.'],
    ],[2600,1200,5560]],
  ],
  'Architecture' => [
    ['t',['Component','Responsibility'],[
      ['core/Auth.php','Capability map; Auth::require() enforces permissions on actions.'],
      ['views/layouts/app.php','$gated array hides nav sections (playbooks, reports, compliance, admin) by role.'],
      ['users.role','The single source of a user role.'],
    ],[3000,6360]],
  ],
  'Data Flow' => [
    ['n',[
      "An admin assigns a role to a user (Users module).",
      "On each request, the route/handler calls Auth::require(capability) for protected actions.",
      "The UI hides sections the role cannot use, but enforcement is server-side regardless of UI.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "There is no RBAC menu item; set roles under Admin > Users & Roles.",
      "Admin navigation itself is gated to tenant_admin/super_admin/auditor.",
    ]],
  ],
  'User Guide' => [
    ['p',"To change what someone can do, change their role in the Users module. Capabilities are fixed per role in code; there is no per-user custom permission editor."],
  ],
  'Analyst Guide' => [
    ['b',[
      "Know your role rank: it determines whether you can close alerts, run playbooks or dispatch agent commands.",
      "If an action is blocked, you likely lack the capability; request the appropriate role rather than a workaround.",
    ]],
  ],
  'Administrator Guide' => [
    ['b',[
      "Map job functions to the closest role; do not over-assign admin roles.",
      "Capabilities are code-defined; to alter them, change the role assignment (custom capability sets are not user-editable).",
      "super_admin is powerful (cross-tenant); restrict it tightly.",
    ]],
  ],
  'Best Practices' => [
    ['b',[
      "Least privilege: assign the lowest role that enables the job.",
      "Separate duties: auditors read, responders act, engineers author.",
      "Review role assignments periodically.",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Symptom','Likely cause','Resolution'],[
      ['Action denied (403)','Role lacks the capability.','Assign a role that includes it.'],
      ['Nav section missing','UI gating for the role.','Expected; the role cannot use that section.'],
      ['Need a custom permission','Capabilities are per-role, not per-user.','Choose the closest role; no per-user editor exists.'],
    ],[2600,3400,3360]],
  ],
  'Security Considerations' => [
    ['b',[
      "Enforcement is server-side via Auth::require(); UI hiding is convenience only.",
      "Role rank gates sensitive actions (destructive response, admin, cross-tenant).",
      "Role changes are audit-logged.",
    ]],
  ],
  'Operational Procedures' => [
    ['b',[
      "Conduct periodic access reviews against role assignments.",
      "Tightly control super_admin and tenant_admin membership.",
    ]],
  ],
  'Common Mistakes' => [
    ['b',[
      "Granting admin roles for convenience.",
      "Assuming hidden UI means an action is truly blocked (it is, but server-side, not because it is hidden).",
      "Expecting a per-user permission editor.",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["Is there an RBAC screen?","No; assign roles in Users. Capabilities are enforced in code."],
      ["How many roles are there?","Nine, from viewer (10) to super_admin (100)."],
      ["Can I create custom roles/permissions?","Not via the UI; capabilities are defined per role in core/Auth.php."],
    ]],
  ],
 ],
],

// ───────────────────────── CLIENTS ─────────────────────────
[
 'name' => 'Clients',
 'subtitle' => 'Multi-Tenant (MSSP) Client Management',
 'meta' => [
   ['Primary route', '/admin/tenants (Clients)'],
   ['UI view', 'views/admin/tenants.php'],
   ['API', 'GET /mssp/overview; POST /mssp/branding, /mssp/quotas, /mssp/billing; POST /admin/switch-tenant'],
   ['Module class', 'modules/MSSP/TenantManager.php'],
   ['DB tables', 'tenants, tenant_usage'],
   ['Access', 'tenant lifecycle/switch: super_admin; branding/quotas/billing: MSSP admin'],
 ],
 'sections' => [
  'Overview' => [
    ['p',"Clients are tenants in the multi-tenant (MSSP) model. The module manages tenant lifecycle, per-client branding (product name, colour, logo), quotas (e.g. daily events), billing metadata and the cross-tenant fleet overview. A super_admin can switch the viewed client to inspect its data."],
  ],
  'Architecture' => [
    ['t',['Component','Responsibility'],[
      ['MSSP/TenantManager.php','Branding, quotas, usage enforcement, billing, overview roll-up.'],
      ['tenants','Client records and configuration.'],
      ['tenant_usage','Per-tenant usage counters for quota enforcement.'],
      ['switch-tenant','super_admin context switch for global views.'],
    ],[3000,6360]],
  ],
  'Data Flow' => [
    ['n',[
      "A super_admin onboards a client tenant and configures branding/quotas/billing.",
      "Ingestion enforces per-tenant quotas via TenantManager::enforce against tenant_usage.",
      "The MSSP overview aggregates open alerts/cases/assets per client.",
      "A super_admin switches the viewed client; global views then scope to that tenant.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "Clients is an Admin entry (tenants), and the top-bar Viewing selector switches client context for super_admin.",
      "The Fleet Console (super_admin) gives a cross-client roll-up.",
    ]],
  ],
  'User Guide' => [
    ['n',[
      "Open Admin > Clients.",
      "Create a client tenant; set its branding, quotas and billing.",
      "Provision a unique ingest API key per client (see API Keys).",
      "Use the Viewing selector to inspect that client's data.",
    ]],
  ],
  'Analyst Guide' => [
    ['p',"Analysts work within their assigned tenant. MSSP operators use the Viewing selector/Fleet Console to move between clients; always confirm which client you are viewing before acting."],
  ],
  'Administrator Guide' => [
    ['b',[
      "Keep strict tenant isolation: never share sensor/ingest keys between clients.",
      "Set quotas to protect the platform from a single noisy client.",
      "The operator/home tenant is excluded from client views; cross-tenant access is super_admin-only.",
    ]],
  ],
  'Best Practices' => [
    ['b',[
      "One tenant, one client, one set of keys.",
      "Brand per client for deliverables; set quotas and billing at onboarding.",
      "Confirm the Viewing context before taking client-affecting actions.",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Symptom','Likely cause','Resolution'],[
      ['Client data missing','Viewing the wrong tenant context.','Switch the Viewing selector to the correct client.'],
      ['Ingestion blocked for a client','Daily quota exceeded.','Raise the quota or investigate the volume.'],
      ['Cannot switch tenants','Not super_admin.','Use a super_admin account.'],
    ],[2600,3400,3360]],
  ],
  'Security Considerations' => [
    ['b',[
      "All data is tenant-scoped; cross-tenant visibility is restricted to super_admin.",
      "Branding values are validated (e.g. colour format) before use.",
      "Tenant switch and MSSP changes require CSRF and are audit-logged.",
    ]],
  ],
  'Operational Procedures' => [
    ['b',[
      "Onboard each client with tenant + keys + branding + quotas + SLA.",
      "Monitor per-client usage against quotas.",
      "Produce per-client posture and incident reports.",
    ]],
  ],
  'Common Mistakes' => [
    ['b',[
      "Sharing an ingest key across clients, breaking isolation and attribution.",
      "Acting while the Viewing selector points at the wrong client.",
      "Forgetting to set quotas, letting one client overwhelm ingestion.",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["Are clients the same as tenants?","Yes; each client is a tenant with its own data, keys, branding and quotas."],
      ["Who can switch between clients?","Only super_admin, via the Viewing selector / switch-tenant."],
      ["Is the operator tenant shown in client lists?","No; the home/operator tenant is excluded from client views."],
    ]],
  ],
 ],
],

// ───────────────────────── API KEYS ─────────────────────────
[
 'name' => 'API Keys',
 'subtitle' => 'Ingestion & Agent Key Management',
 'meta' => [
   ['Primary route', '/admin/api-keys'],
   ['UI view', 'views/admin/api_keys.php'],
   ['API', 'GET /admin/api-keys; POST /admin/api-keys; GET /admin/api-keys/{id}/reveal; POST /admin/api-keys/{id}/toggle; DELETE /admin/api-keys/{id}'],
   ['Module class', 'api/v1/admin.php; core/Crypto.php; core/Auth.php (tryApiAuth)'],
   ['DB tables', 'api_keys'],
   ['Key model', 'prefix.secret; key_hash = Argon2id(secret); key_encrypted = encrypt(full key)'],
   ['Access', 'tenant_admin, super_admin'],
 ],
 'sections' => [
  'Overview' => [
    ['p',"API Keys authenticate sensors, agents and integrations that ingest data. A key is prefix.secret: the secret is verified against an Argon2id hash, and the full key is stored encrypted so it can be revealed once to an admin. Keys can be created, revealed, toggled (enabled/disabled) and deleted."],
  ],
  'Architecture' => [
    ['t',['Component','Responsibility'],[
      ['api/v1/admin.php','create/reveal/toggle/delete key operations.'],
      ['core/Crypto.php','Argon2id hashing of the secret; AES-GCM encryption of the full key.'],
      ['Auth::tryApiAuth','Verifies inbound X-API-Key by checking the secret against key_hash.'],
      ['api_keys table','prefix, key_hash, key_encrypted, enabled, tenant, scopes, timestamps.'],
    ],[3000,6360]],
  ],
  'Data Flow' => [
    ['n',[
      "An admin creates a key; the platform generates prefix + secret, stores Argon2id(secret) and an encrypted copy.",
      "The full key is shown once (or via reveal) and embedded in the sensor/agent.",
      "On ingestion, X-API-Key is split into prefix.secret; the secret is verified against key_hash.",
      "Keys can be disabled (toggle) or deleted; the action is audit-logged.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "API Keys is an Admin entry, visible to tenant_admin/super_admin.",
      "Create a key, reveal it once for deployment, and toggle/delete as needed.",
    ]],
  ],
  'User Guide' => [
    ['n',[
      "Open Admin > API Keys.",
      "Create a key for a specific sensor/agent/integration (and tenant).",
      "Reveal it once and embed it in the client (sensor config or agent).",
      "Disable or delete the key if it is rotated or compromised.",
    ]],
  ],
  'Analyst Guide' => [
    ['p',"Analysts do not manage keys. If ingestion stops, ask an admin to confirm the relevant key is enabled and valid; a disabled/rotated key causes 401s and missing telemetry."],
  ],
  'Administrator Guide' => [
    ['b',[
      "Issue one key per sensor/agent/integration and per client; never share keys across tenants.",
      "Rotate keys periodically and immediately on suspected exposure (create new, deploy, then disable old).",
      "Reveal is sensitive and audit-logged; restrict who can reveal.",
    ]],
  ],
  'Best Practices' => [
    ['b',[
      "Embed keys in the deployed client config, not in source control.",
      "Rotate on a schedule and on staff/vendor changes.",
      "Disable before deleting so you can confirm nothing breaks.",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Symptom','Likely cause','Resolution'],[
      ['Ingestion returns 401','Key disabled, deleted, or secret mismatch.','Verify the key is enabled and the full prefix.secret is correct.'],
      ['No data after rotation','Old key still deployed.','Deploy the new key before disabling the old.'],
      ['Cannot reveal key','Insufficient role.','Use tenant_admin/super_admin; reveal is restricted.'],
    ],[2600,3400,3360]],
  ],
  'Security Considerations' => [
    ['b',[
      "Secrets are Argon2id-hashed; the full key is encrypted at rest (AES-GCM) and revealed only to authorised admins.",
      "Key operations require CSRF and are audit-logged (created/revealed/disabled/enabled/deleted).",
      "Keys are tenant-scoped; a key authenticates only its tenant's ingestion.",
    ]],
  ],
  'Operational Procedures' => [
    ['b',[
      "Maintain a key inventory (which sensor/agent/client uses which key).",
      "Rotate on a defined cadence; revoke promptly on exposure.",
    ]],
  ],
  'Common Mistakes' => [
    ['b',[
      "Committing a key to source control or sharing it across clients.",
      "Disabling the old key before deploying the new one (causing an outage).",
      "Embedding an empty/placeholder key, which yields 401s and silent data loss.",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["What is the key format?","prefix.secret; the secret is Argon2id-hashed and the full key stored encrypted."],
      ["Can I see a key again later?","Yes, via reveal (restricted and audit-logged); otherwise capture it at creation."],
      ["How do I rotate safely?","Create and deploy the new key first, then disable the old one."],
    ]],
  ],
 ],
],

// ───────────────────────── INTEGRATIONS ─────────────────────────
[
 'name' => 'Integrations',
 'subtitle' => 'Unified Ingestion Framework (API)',
 'meta' => [
   ['Interface', 'API-only. No UI navigation entry exists for Integrations.'],
   ['API', 'POST /api/v1/integrations/ingest; GET /api/v1/integrations/catalog'],
   ['Module classes', 'modules/Integrations/Normalizer.php; modules/Ticketing/Jira.php, ServiceNow.php'],
   ['Supported sources (14)', 'aws_cloudtrail, azure_signin, gcp_audit, m365, k8s_audit, llm_app, defender, crowdstrike, okta, duo, palo_alto, fortinet, checkpoint, cisco_asa'],
   ['DB tables', 'events (write); rate_limits; tenants (quota)'],
   ['Auth', 'API-key only; 6000 hits/min/key; per-tenant daily quota'],
 ],
 'sections' => [
  'Overview' => [
    ['note',"Verified finding: Integrations is an API-only ingestion framework. There is no UI page; sources are configured at the external collector and authenticated by API key."],
    ['p',"The Integrations framework normalises records from 14 enterprise sources (cloud, EDR, identity, network/firewall) into the platform's ECS-lite event shape so detection, correlation, UEBA and hunting operate uniformly. Ticketing integrations (Jira, ServiceNow) are exposed as SOAR actions, not ingestion sources."],
  ],
  'Architecture' => [
    ['t',['Source group','Vendors'],[
      ['Cloud','aws_cloudtrail, azure_signin, gcp_audit, m365, k8s_audit, llm_app.'],
      ['EDR','defender, crowdstrike.'],
      ['Identity','okta, duo.'],
      ['Network/Firewall','palo_alto, fortinet, checkpoint, cisco_asa.'],
      ['Ticketing (SOAR action)','jira, servicenow (create_ticket; SSL-verified).'],
    ],[3000,6360]],
  ],
  'Data Flow' => [
    ['n',[
      "An external collector POSTs { vendor, records[] } to /api/v1/integrations/ingest with an API key.",
      "The endpoint enforces rate limit (6000/min/key) and the per-tenant daily event quota.",
      "Normalizer parses each record (max 1000/request) into the ECS-lite shape, preserving the raw payload.",
      "Each event is inserted, indexed for search, and evaluated by the detection engine.",
      "The response reports accepted, alerts_generated and skipped counts.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "There is no Integrations menu item. Use the catalog endpoint to list supported vendors.",
      "Ingested data appears in Alerts, Data Lake, Correlation, UEBA and Threat Hunting.",
    ]],
  ],
  'User Guide' => [
    ['n',[
      "Obtain an ingestion API key (API Keys module).",
      "Point a collector/forwarder at /api/v1/integrations/ingest with the vendor name and records.",
      "Confirm events arrive in Data Lake and that detections fire as expected.",
    ]],
  ],
  'Analyst Guide' => [
    ['p',"Analysts consume integration data as normalised events/alerts; they do not configure integrations. Use the source category (cloud/authentication/network/endpoint/llm) to scope investigations."],
  ],
  'Administrator Guide' => [
    ['b',[
      "Provision an API key per source/tenant; respect the rate limit and daily quota.",
      "Validate each new source end-to-end (event -> detection -> alert).",
      "Configure Jira/ServiceNow credentials for the create_ticket SOAR action (SSL verification is enforced).",
    ]],
  ],
  'Best Practices' => [
    ['b',[
      "Tag keys per source/tenant for clean attribution.",
      "Forward high-value logs first (auth, control-plane, EDR alerts).",
      "Ensure detection coverage exists for each ingested source.",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Symptom','Likely cause','Resolution'],[
      ['Vendor rejected','Vendor not in the supported catalog.','Use a supported vendor name (GET /catalog).'],
      ['429 Too Many Requests','Rate limit or daily quota exceeded.','Throttle the collector; adjust the tenant quota.'],
      ['Events but no alerts','No detection covers the normalised activity.','Add detections for that category/technique.'],
    ],[2600,3400,3360]],
  ],
  'Security Considerations' => [
    ['b',[
      "API-key authentication only; tenant attribution is derived from the key.",
      "Records are capped (1000/request) and rate-limited (6000/min/key); raw payloads are preserved and tenant-scoped.",
      "Ticketing actions use HTTPS with certificate verification enabled.",
    ]],
  ],
  'Operational Procedures' => [
    ['b',[
      "Monitor ingestion volume and quota per source.",
      "Review the supported catalog before onboarding a new source.",
    ]],
  ],
  'Common Mistakes' => [
    ['b',[
      "Looking for an Integrations UI; configuration is at the collector + API key.",
      "Sending an unsupported vendor name.",
      "Ingesting without detection coverage, so nothing alerts.",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["Is there an Integrations screen?","No; it is API-only. List sources via the catalog endpoint."],
      ["How many sources are supported?","14 ingestion sources, plus Jira/ServiceNow as SOAR ticketing actions."],
      ["How are records authenticated?","By API key, with rate limiting and per-tenant daily quotas."],
    ]],
  ],
 ],
],

// ───────────────────────── SETTINGS ─────────────────────────
[
 'name' => 'Settings',
 'subtitle' => 'Platform & Tenant Configuration',
 'meta' => [
   ['Primary route', '/admin/settings'],
   ['UI view', 'views/admin/settings.php'],
   ['API', 'GET /admin/settings-data; POST /admin/settings-data'],
   ['Module class', 'api/v1/admin.php'],
   ['DB tables', 'system_settings'],
   ['Access', 'tenant_admin, super_admin'],
 ],
 'sections' => [
  'Overview' => [
    ['p',"Settings stores platform/tenant configuration as key-value records in system_settings (for example notification channel configuration, integration toggles and operational preferences). Sensitive infrastructure values (database, app key, provider secrets) live in environment configuration, not here."],
  ],
  'Architecture' => [
    ['t',['Component','Responsibility'],[
      ['api/v1/admin.php','get_settings / save_settings handlers.'],
      ['system_settings','Key-value configuration store, tenant-scoped where applicable.'],
      ['Environment (.env)','Secrets and infrastructure config (APP_KEY, DB, provider keys).'],
    ],[3000,6360]],
  ],
  'Data Flow' => [
    ['n',[
      "An admin loads settings (get_settings) and edits values in the UI.",
      "Saving (save_settings) writes to system_settings; the change is audit-logged.",
      "Modules read their relevant settings at runtime.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "Settings is the last Admin entry, visible to tenant_admin/super_admin.",
    ]],
  ],
  'User Guide' => [
    ['n',[
      "Open Admin > Settings.",
      "Adjust the relevant configuration values.",
      "Save; changes apply to the tenant/platform as applicable.",
    ]],
  ],
  'Analyst Guide' => [
    ['p',"Analysts do not change settings. Configuration changes (e.g. notification channels) are made by admins and may affect alerting/automation behaviour."],
  ],
  'Administrator Guide' => [
    ['b',[
      "Keep secrets in environment configuration, not in Settings.",
      "Change one setting at a time and verify behaviour; all changes are audit-logged.",
      "Tenant-scoped settings affect only that tenant.",
    ]],
  ],
  'Best Practices' => [
    ['b',[
      "Document non-default settings for each tenant.",
      "Validate notification/integration settings with a test before relying on them.",
      "Review settings after upgrades.",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Symptom','Likely cause','Resolution'],[
      ['Setting not taking effect','Module reads it at a specific time, or wrong scope.','Re-check scope (tenant vs platform); reload the affected module.'],
      ['Cannot save','Not tenant_admin/super_admin.','Use an admin account.'],
      ['Secret-like value needed','Secrets belong in environment config.','Set secrets in .env, not in Settings.'],
    ],[2600,3400,3360]],
  ],
  'Security Considerations' => [
    ['b',[
      "Settings changes require CSRF and are audit-logged.",
      "Secrets are kept out of system_settings; environment holds sensitive values.",
      "Tenant scoping prevents one tenant altering another's configuration.",
    ]],
  ],
  'Operational Procedures' => [
    ['b',[
      "Record configuration baselines per tenant.",
      "Re-verify integration/notification settings periodically.",
    ]],
  ],
  'Common Mistakes' => [
    ['b',[
      "Putting secrets into Settings instead of environment configuration.",
      "Changing multiple settings at once and losing track of cause/effect.",
      "Assuming a tenant setting is global (or vice versa).",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["Where do secrets go?","In environment configuration (.env), not in Settings."],
      ["Are settings tenant-scoped?","Where applicable, yes; some are platform-wide."],
      ["Are settings changes logged?","Yes; save_settings is audit-logged."],
    ]],
  ],
 ],
],

// ───────────────────────── PLATFORM ADMINISTRATION ─────────────────────────
[
 'name' => 'Platform Administration',
 'subtitle' => 'Admin Hub, Worker, Health & Operations',
 'meta' => [
   ['Primary route', '/admin (hub); plus /admin/users, /tenants, /api-keys, /audit, /login-history, /settings'],
   ['UI view', 'views/admin/index.php'],
   ['Worker/cron', 'cron.php (worker); core/Queue.php (job_queue)'],
   ['Health', 'GET /healthz, GET /readyz (api/health.php)'],
   ['DB tables', 'job_queue, system_settings, plus all admin tables'],
   ['Access', 'tenant_admin, super_admin (Admin section)'],
 ],
 'sections' => [
  'Overview' => [
    ['p',"Platform Administration is the admin hub that ties together user, tenant, API-key, audit, security-event and settings management, plus the operational backbone: the background worker (queue), health endpoints and platform maintenance. It is the home for tenant_admin/super_admin operations."],
  ],
  'Architecture' => [
    ['t',['Component','Responsibility'],[
      ['views/admin/index.php','Admin landing hub linking the admin modules.'],
      ['cron.php + core/Queue.php','Background worker draining job_queue (recompute, playbooks, feeds, notifications).'],
      ['api/health.php','/healthz (liveness) and /readyz (readiness) checks.'],
      ['Admin modules','Users, Clients, API Keys, Audit, Security Events, Settings.'],
    ],[3000,6360]],
    ['note',"Operational dependency: many features (correlation/UEBA recompute, playbooks, intel feeds, notifications) rely on the worker draining job_queue. If the worker is not scheduled, those features lag or stall."],
  ],
  'Data Flow' => [
    ['n',[
      "Admins manage identity, tenancy, keys and configuration through the hub.",
      "Modules enqueue background work into job_queue.",
      "The worker (cron.php) drains the queue on a schedule, executing recompute/playbooks/feeds/notifications.",
      "Health endpoints report liveness/readiness for monitoring.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "The Admin section appears for tenant_admin/super_admin/auditor and links every admin module.",
      "super_admin additionally has the Fleet Console and client switch.",
    ]],
  ],
  'User Guide' => [
    ['n',[
      "Open Admin to reach Users, Clients, API Keys, Audit, Security Events and Settings.",
      "Use each sub-module for its task (see the respective module documents).",
      "Confirm platform health via the health endpoints / monitoring.",
    ]],
  ],
  'Analyst Guide' => [
    ['p',"Analysts use admin features only as permitted (e.g. auditors read audit/compliance). Operational health (worker running) directly affects detection freshness, so flag suspected worker outages to administrators."],
  ],
  'Administrator Guide' => [
    ['b',[
      "Schedule the worker (cron.php) so background jobs run; without it, recompute/playbooks/feeds/notifications stall.",
      "Monitor /healthz and /readyz; alert on failures.",
      "Back up the database (including audit/evidence) and secure environment configuration.",
      "Keep secrets out of source control; rotate keys and review access periodically.",
    ]],
  ],
  'Best Practices' => [
    ['b',[
      "Treat the worker as critical infrastructure; monitor that it is draining the queue.",
      "Restrict super_admin tightly; review admin membership regularly.",
      "Maintain backups and a tested restore procedure.",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Symptom','Likely cause','Resolution'],[
      ['Correlation/UEBA stale, playbooks not firing','Worker not running (job_queue not drained).','Schedule/restart cron.php; confirm the queue drains.'],
      ['Readiness check failing','Dependency (DB) unavailable.','Investigate the failing dependency reported by /readyz.'],
      ['Notifications/feeds delayed','Queue backlog or worker down.','Check worker health and queue depth.'],
    ],[2600,3400,3360]],
  ],
  'Security Considerations' => [
    ['b',[
      "Admin actions are RBAC-gated, CSRF-protected and audit-logged.",
      "super_admin can operate cross-tenant; restrict and monitor this role.",
      "Secrets live in environment configuration; the web root blocks access to sensitive files.",
    ]],
  ],
  'Operational Procedures' => [
    ['b',[
      "Ensure the worker/cron is scheduled and monitored.",
      "Run backups on schedule; verify restores.",
      "Periodically review access, keys and audit integrity.",
    ]],
  ],
  'Common Mistakes' => [
    ['b',[
      "Not scheduling the worker, so background features silently stall.",
      "Leaving super_admin broadly assigned.",
      "Neglecting backups of audit and evidence data.",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["What is the most critical operational dependency?","The background worker (cron.php) draining job_queue; many features depend on it."],
      ["Which health endpoints exist?","/healthz (liveness) and /readyz (readiness)."],
      ["Who can access Platform Administration?","tenant_admin and super_admin (auditors see audit/compliance)."],
    ]],
  ],
 ],
],

];
