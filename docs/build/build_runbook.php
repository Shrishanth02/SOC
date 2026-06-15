<?php
/**
 * Generates docs/SOC_ANALYST_RUNBOOK.docx (OOXML, no external deps).
 * Pure PHP: builds WordprocessingML parts and zips them with ZipArchive.
 */
declare(strict_types=1);

// ───────────────────────── helpers ─────────────────────────
function esc(string $s): string {
    return str_replace(['&','<','>','"',"'"], ['&amp;','&lt;','&gt;','&quot;','&#39;'], $s);
}
/** A single run. $o: bold,italic,color,sz(half-pt),font */
function run(string $text, array $o = []): string {
    $rpr = '';
    if (!empty($o['bold']))   $rpr .= '<w:b/>';
    if (!empty($o['italic'])) $rpr .= '<w:i/>';
    if (!empty($o['color']))  $rpr .= '<w:color w:val="'.$o['color'].'"/>';
    if (!empty($o['sz']))     $rpr .= '<w:sz w:val="'.$o['sz'].'"/><w:szCs w:val="'.$o['sz'].'"/>';
    if (!empty($o['font']))   $rpr .= '<w:rFonts w:ascii="'.$o['font'].'" w:hAnsi="'.$o['font'].'"/>';
    $r = $rpr ? '<w:rPr>'.$rpr.'</w:rPr>' : '';
    return '<w:r>'.$r.'<w:t xml:space="preserve">'.esc($text).'</w:t></w:r>';
}
/** Paragraph from raw run XML. $o: style, spacingBefore, spacingAfter, align, pageBreakBefore, shadeFill */
function p(string $runsXml, array $o = []): string {
    $ppr = '';
    if (!empty($o['pageBreakBefore'])) $ppr .= '<w:pageBreakBefore/>';
    if (!empty($o['style']))   $ppr .= '<w:pStyle w:val="'.$o['style'].'"/>';
    if (!empty($o['numId']))   $ppr .= '<w:numPr><w:ilvl w:val="'.($o['ilvl']??0).'"/><w:numId w:val="'.$o['numId'].'"/></w:numPr>';
    if (isset($o['shadeFill'])) $ppr .= '<w:shd w:val="clear" w:color="auto" w:fill="'.$o['shadeFill'].'"/>';
    $sp = '';
    if (isset($o['before'])||isset($o['after'])) $sp = '<w:spacing'.(isset($o['before'])?' w:before="'.$o['before'].'"':'').(isset($o['after'])?' w:after="'.$o['after'].'"':'').'/>';
    $ppr .= $sp;
    if (!empty($o['align']))   $ppr .= '<w:jc w:val="'.$o['align'].'"/>';
    $pprXml = $ppr ? '<w:pPr>'.$ppr.'</w:pPr>' : '';
    return '<w:p>'.$pprXml.$runsXml.'</w:p>';
}
function text(string $t, array $o = []): string { return p(run($t, $o), $o); }
function h1(string $t): string { return p(run($t), ['style'=>'Heading1']); }
function h2(string $t): string { return p(run($t), ['style'=>'Heading2']); }
function h3(string $t): string { return p(run($t), ['style'=>'Heading3']); }
function bullet(string $t, int $lvl = 0): string { return p(run($t), ['numId'=>1,'ilvl'=>$lvl]); }
function num(string $t): string { return p(run($t), ['numId'=>2]); }
function check(string $t): string { return p(run("\u{2610}  ".$t), ['numId'=>3]); }
function spacer(): string { return text(''); }
function pageBreak(): string { return p('', ['pageBreakBefore'=>true]); }

/**
 * Table. $headers=array of strings; $rows=array of array of strings|[text,opts];
 * $widths=array of dxa (sum=tableWidth). $headerFill hex.
 */
function tableX(array $headers, array $rows, array $widths, string $headerFill = '1F3864', string $headerColor = 'FFFFFF'): string {
    $total = array_sum($widths);
    $grid = '';
    foreach ($widths as $w) $grid .= '<w:gridCol w:w="'.$w.'"/>';
    $b = '<w:tblBorders>'.
         '<w:top w:val="single" w:sz="4" w:color="BFBFBF"/><w:left w:val="single" w:sz="4" w:color="BFBFBF"/>'.
         '<w:bottom w:val="single" w:sz="4" w:color="BFBFBF"/><w:right w:val="single" w:sz="4" w:color="BFBFBF"/>'.
         '<w:insideH w:val="single" w:sz="4" w:color="BFBFBF"/><w:insideV w:val="single" w:sz="4" w:color="BFBFBF"/></w:tblBorders>';
    $tbl = '<w:tbl><w:tblPr><w:tblW w:w="'.$total.'" w:type="dxa"/>'.$b.
           '<w:tblLook w:val="0420" w:firstRow="1" w:lastRow="0" w:firstColumn="0" w:lastColumn="0" w:noHBand="0" w:noVBand="1"/></w:tblPr>'.
           '<w:tblGrid>'.$grid.'</w:tblGrid>';
    // header row
    $cells = '';
    foreach ($headers as $i => $htxt) {
        $cells .= '<w:tc><w:tcPr><w:tcW w:w="'.$widths[$i].'" w:type="dxa"/>'.
                  '<w:shd w:val="clear" w:color="auto" w:fill="'.$headerFill.'"/>'.
                  '<w:tcMar><w:top w:w="60" w:type="dxa"/><w:bottom w:w="60" w:type="dxa"/><w:left w:w="100" w:type="dxa"/><w:right w:w="100" w:type="dxa"/></w:tcMar>'.
                  '<w:vAlign w:val="center"/></w:tcPr>'.
                  p(run($htxt, ['bold'=>true,'color'=>$headerColor]), []).'</w:tc>';
    }
    $tbl .= '<w:tr><w:trPr><w:tblHeader/></w:trPr>'.$cells.'</w:tr>';
    // body rows
    $alt = false;
    foreach ($rows as $row) {
        $cells = '';
        foreach ($row as $i => $cell) {
            $ctext = is_array($cell) ? $cell[0] : $cell;
            $copt  = is_array($cell) ? ($cell[1] ?? []) : [];
            $fill  = $copt['fill'] ?? ($alt ? 'F2F5FA' : 'FFFFFF');
            $cells .= '<w:tc><w:tcPr><w:tcW w:w="'.$widths[$i].'" w:type="dxa"/>'.
                      '<w:shd w:val="clear" w:color="auto" w:fill="'.$fill.'"/>'.
                      '<w:tcMar><w:top w:w="60" w:type="dxa"/><w:bottom w:w="60" w:type="dxa"/><w:left w:w="100" w:type="dxa"/><w:right w:w="100" w:type="dxa"/></w:tcMar>'.
                      '<w:vAlign w:val="center"/></w:tcPr>'.
                      p(run($ctext, $copt), []).'</w:tc>';
        }
        $tbl .= '<w:tr>'.$cells.'</w:tr>';
        $alt = !$alt;
    }
    $tbl .= '</w:tbl>';
    return $tbl;
}

// ───────────────────────── content ─────────────────────────
$CW = 9360; // content width (US Letter, 1" margins)
$body = [];

// ===== COVER =====
$body[] = text('', ['before'=>2400]);
$body[] = p(run('SPECTRANOX', ['bold'=>true,'sz'=>56,'color'=>'1F3864']), ['align'=>'center']);
$body[] = p(run('SOC Analyst Runbook', ['bold'=>true,'sz'=>44,'color'=>'2E75B6']), ['align'=>'center','before'=>120]);
$body[] = p(run('Alert-to-Incident Response Workflow', ['sz'=>30,'color'=>'404040']), ['align'=>'center','before'=>120]);
$body[] = p(run('Enterprise SOC / XDR Platform', ['italic'=>true,'sz'=>24,'color'=>'595959']), ['align'=>'center','before'=>80]);
$body[] = text('', ['before'=>600]);
$body[] = p(run('CONFIDENTIAL', ['bold'=>true,'sz'=>24,'color'=>'C00000']), ['align'=>'center']);
$body[] = p(run('Suitable for: SOC Teams  ·  MSSPs  ·  ISO/IEC 27001 Audits  ·  Client Delivery', ['sz'=>20,'color'=>'595959']), ['align'=>'center','before'=>200]);
$body[] = p(run('Version 1.0   ·   2026-06-13', ['sz'=>20,'color'=>'595959']), ['align'=>'center','before'=>120]);

// ===== DOCUMENT CONTROL =====
$body[] = pageBreak();
$body[] = h1('Document Control');
$body[] = tableX(['Field','Value'], [
    ['Document Title','SOC Analyst Runbook — Alert-to-Incident Response Workflow'],
    ['Platform','Spectranox Enterprise SOC / XDR'],
    ['Version','1.0'],
    ['Date of Issue','2026-06-13'],
    ['Classification','Confidential'],
    ['Document Owner','SOC Lead / Head of Detection Engineering'],
    ['Audience','L1/L2/L3 SOC Analysts, SOC Lead, Platform Administrators, MSSP Delivery'],
    ['Review Cycle','Quarterly, or after any major incident / platform change'],
    ['Standards Alignment','ISO/IEC 27001:2022 (A.5.24–A.5.28), NIST SP 800-61r2, MITRE ATT&CK'],
], [2600, 6760]);
$body[] = spacer();
$body[] = text('This runbook is grounded in the actual configuration of the Spectranox platform. Severity levels, SLA targets, alert/case lifecycle states, automation actions and role permissions reflect the deployed system, not generic templates.', ['italic'=>true,'color'=>'595959']);

// ===== TABLE OF CONTENTS =====
$body[] = pageBreak();
$body[] = h1('Contents');
$toc = [
    '1. Purpose & Scope','2. Roles & Responsibilities','3. Severity Matrix','4. SLA Matrix',
    '5. Escalation Matrix','6. Alert-to-Incident Workflow','7. Investigation Checklists',
    '8. Decision Trees','9. Evidence Handling & Chain of Custody','10. Reporting Templates',
    '11. Platform Reference','12. MSSP Delivery Notes','Appendix A — Glossary','Appendix B — Analyst Quick Reference Card',
];
foreach ($toc as $t) $body[] = text($t, ['after'=>40]);
$body[] = spacer();
$body[] = text('(Tip: in Microsoft Word you may insert an automatic Table of Contents via References ▸ Table of Contents — all section titles use Heading styles.)', ['italic'=>true,'sz'=>18,'color'=>'808080']);

// ===== 1. PURPOSE & SCOPE =====
$body[] = pageBreak();
$body[] = h1('1. Purpose & Scope');
$body[] = text('This runbook defines the standard operating procedure (SOP) the Security Operations Centre (SOC) follows from the moment an alert is generated to the formal closure of an incident. It establishes a single, repeatable, auditable workflow so that every analyst — across shifts, tiers and client tenants — handles security events consistently.');
$body[] = h3('Objectives');
$body[] = bullet('Ensure timely, consistent triage and response within defined SLAs.');
$body[] = bullet('Reduce mean time to detect (MTTD) and mean time to respond/resolve (MTTR).');
$body[] = bullet('Preserve evidence integrity and maintain defensible chain of custody.');
$body[] = bullet('Provide clear escalation paths and decision criteria to remove ambiguity.');
$body[] = bullet('Produce audit-ready records for ISO/IEC 27001 and client reporting.');
$body[] = h3('In Scope');
$body[] = bullet('Security alerts generated by the Spectranox detection engine (Sigma + IOC + YARA + UEBA), correlation, threat intelligence, UEBA risk and the web/endpoint/cloud sensors.');
$body[] = bullet('The full incident lifecycle: triage, validation, investigation, correlation, hunting, escalation, incident (case) management, containment, eradication, recovery, lessons learned and closure.');
$body[] = h3('Out of Scope');
$body[] = bullet('Network/transport-layer (L3/L4) volumetric DDoS mitigation — handled at the edge (CDN / hosting provider). The platform detects application-layer abuse that reaches the application.');
$body[] = bullet('Physical security and HR investigations (referenced for escalation only).');

// ===== 2. ROLES & RESPONSIBILITIES =====
$body[] = pageBreak();
$body[] = h1('2. Roles & Responsibilities');
$body[] = text('Responsibilities map to the platform’s role-based access control (RBAC). Each role below corresponds to a platform role with enforced permissions.');
$body[] = h2('2.1 Tiered Analyst Responsibilities');
$body[] = tableX(['Role (platform)','Primary Responsibilities','Key Permissions'], [
    ['L1 Analyst (analyst_l1)','Monitor the alert queue; perform first-line triage; classify true/false positive; enrich and document; escalate per criteria.','alert.read, alert.update, case.create'],
    ['L2 Analyst (analyst_l2)','Deep investigation; correlation; threat hunting; close alerts; drive containment for confirmed incidents.','+ alert.close, case.update'],
    ['L3 Analyst / Responder (analyst_l3 / responder)','Advanced IR; execute response actions (isolate, block, disable); lead eradication & recovery; tune detections.','+ playbook.run, agent.command'],
    ['Detection Engineer (engineer)','Author/tune detections; manage correlation, hunting content and platform health.','+ detection.write'],
], [2600, 4760, 2000]);
$body[] = h2('2.2 SOC Lead Responsibilities');
$body[] = bullet('Own this runbook and the SOC’s adherence to it; approve deviations.');
$body[] = bullet('Triage escalations; declare major incidents; coordinate cross-team response.');
$body[] = bullet('Approve destructive/automated response actions that require human authorization (SOAR approval gates).');
$body[] = bullet('Own SLA compliance, shift handover, quality assurance and the lessons-learned process.');
$body[] = bullet('Approve client/stakeholder communications and breach notifications.');
$body[] = h2('2.3 Administrator Responsibilities (tenant_admin / super_admin)');
$body[] = bullet('Platform configuration: tenants, users, RBAC, API keys, branding, quotas, retention.');
$body[] = bullet('Operate the worker/cron, integrations, intel feeds and backups; maintain platform health.');
$body[] = bullet('Manage the multi-tenant (MSSP) fleet; ensure tenant isolation; provision per-client sensors/keys.');
$body[] = bullet('super_admin only: cross-tenant fleet console, tenant context switching, tenant lifecycle.');

// ===== 3. SEVERITY MATRIX =====
$body[] = pageBreak();
$body[] = h1('3. Severity Matrix');
$body[] = text('The platform classifies alerts on a five-level scale (INFO, LOW, MEDIUM, HIGH, CRITICAL). Severity drives SLA, escalation and automation.');
$body[] = tableX(['Severity','Definition','Typical Examples','Response Posture'], [
    [['CRITICAL',['bold'=>true,'color'=>'C00000']],'Confirmed or near-certain compromise / active impact to confidentiality, integrity or availability.','Confirmed RCE/webshell, credential dumping, ransomware indicators (shadow-copy deletion), cloud root/IAM compromise, data exfiltration.','Immediate. Page on-call. Declare incident. Begin containment.'],
    [['HIGH',['bold'=>true,'color'=>'C55A11']],'High-confidence attack or material exposure likely to lead to compromise.','SQLi/RCE attempts reaching the app, LOLBin execution, DoS flood, IAM privilege escalation, K8s pod exec.','Rapid triage and investigation; escalate to L2/L3.'],
    [['MEDIUM',['bold'=>true,'color'=>'BF8F00']],'Suspicious activity or policy violation needing review; not yet confirmed malicious.','Recon/scanning, brute-force below threshold, risky cloud config change, anomalous UEBA score.','Investigate within SLA; correlate for a larger pattern.'],
    [['LOW',['bold'=>true,'color'=>'538135']],'Low-risk or informational security-relevant event.','Single failed login, benign bot, minor misconfiguration.','Batch review; monitor for trends.'],
    [['INFO',['bold'=>true,'color'=>'2E75B6']],'Visibility/telemetry event; no action expected.','Heartbeat, baseline activity.','No action; retained for context.'],
], [1400, 2860, 3300, 1800]);

// ===== 4. SLA MATRIX =====
$body[] = pageBreak();
$body[] = h1('4. SLA Matrix');
$body[] = text('Service-level targets are measured from alert creation. Containment SLA aligns with the platform’s case SLA clock (SLA_HOURS), which sets each case’s deadline at creation by severity.');
$body[] = tableX(['Severity','Acknowledge / Triage','Investigation Start','Containment Target (platform SLA)'], [
    ['CRITICAL','15 minutes','30 minutes',['2 hours',['bold'=>true]]],
    ['HIGH','30 minutes','2 hours',['8 hours',['bold'=>true]]],
    ['MEDIUM','2 hours','8 hours',['24 hours',['bold'=>true]]],
    ['LOW','1 business day','2 business days',['72 hours',['bold'=>true]]],
    ['INFO','Best effort','—',['168 hours (7 days)',['bold'=>true]]],
], [1700, 2700, 2400, 2560]);
$body[] = spacer();
$body[] = text('Acknowledge/Triage and Investigation-Start targets are SOC operational commitments. The Containment Target column reflects the platform-enforced case SLA deadline (CRITICAL 2h, HIGH 8h, MEDIUM 24h, LOW 72h, INFO 168h). SLA breaches are tracked on the executive dashboard (SLA compliance %) and flagged as overdue cases.', ['italic'=>true,'color'=>'595959']);

// ===== 5. ESCALATION MATRIX =====
$body[] = pageBreak();
$body[] = h1('5. Escalation Matrix');
$body[] = tableX(['From → To','Trigger','Method','Timeframe'], [
    ['L1 → L2','Confirmed true positive, MEDIUM+; or unable to validate within triage SLA.','Assign in platform + ticket note','Within triage SLA'],
    ['L2 → L3 / Responder','Confirmed compromise; containment/response actions required (isolate, block, disable).','Open/upgrade case + notify','Immediate (CRITICAL) / within 1h (HIGH)'],
    ['L3 → SOC Lead','Major incident, multi-host/multi-tenant impact, or destructive action needing approval.','Direct contact + case escalation','Immediate'],
    ['SOC Lead → Management / Client','Confirmed breach, data loss, regulatory/contractual notification, or client-impacting incident.','Out-of-band (call) + written report','Per contract / regulation'],
    ['Any → Administrator','Platform/integration fault, ingestion outage, or sensor/worker failure.','Platform health channel','Immediate if detection-impacting'],
], [2200, 3360, 2200, 1600]);

// ===== 6. WORKFLOW =====
$body[] = pageBreak();
$body[] = h1('6. Alert-to-Incident Workflow');
$body[] = text('The workflow has thirteen phases. Phases 8–12 map directly to the platform’s case lifecycle states, which follow the NIST SP 800-61 incident-response model.');
$body[] = tableX(['Workflow Phase','Platform State'], [
    ['1. Alert Generated','alert: open'],
    ['2. Alert Triage','alert: open → triaged'],
    ['3. Validation','alert: triaged'],
    ['4. Investigation','alert: in_progress'],
    ['5. Correlation','attack_chains / entity graph'],
    ['6. Threat Hunting','hunt packs / saved hunts'],
    ['7. Escalation','assignment / notification'],
    ['8. Incident Creation','case: new → triaged'],
    ['9. Containment','case: containing'],
    ['10. Eradication','case: eradicating'],
    ['11. Recovery','case: recovering'],
    ['12. Lessons Learned','case: (review)'],
    ['13. Closure','alert: closed / case: closed'],
], [5400, 3960]);

$phase = function(string $title, string $obj, array $tools, array $steps, array $decisions, string $exit) {
    $out = [];
    $out[] = h2($title);
    $out[] = p(run('Objective: ', ['bold'=>true]).run($obj), ['after'=>40]);
    $out[] = p(run('Platform tools: ', ['bold'=>true]).run(implode('  ·  ', $tools)), ['after'=>60]);
    $out[] = p(run('Actions', ['bold'=>true,'color'=>'2E75B6']), []);
    foreach ($steps as $s) $out[] = num($s);
    if ($decisions) { $out[] = p(run('Decision points', ['bold'=>true,'color'=>'2E75B6']), []); foreach ($decisions as $d) $out[] = bullet($d); }
    $out[] = p(run('Exit criteria: ', ['bold'=>true]).run($exit), ['after'=>120]);
    return $out;
};

$body = array_merge($body, $phase(
    '6.1 Phase 1 — Alert Generated',
    'Ingest and surface a security-relevant event as an actionable alert.',
    ['Detection Engine','Alerts queue','Severity scoring'],
    ['The sensor/integration ships an event to the platform; the detection engine (Sigma + IOC + YARA + UEBA) evaluates it on ingestion.',
     'A matching detection creates an alert with severity, MITRE technique/tactic, entities and risk score; dedup correlates repeats into one alert with an incremented hit count.',
     'The alert appears in the queue with status open.'],
    [],
    'A new or updated alert exists in the queue with severity assigned.'
));
$body = array_merge($body, $phase(
    '6.2 Phase 2 — Alert Triage',
    'Rapidly assess each alert to determine priority and whether it warrants investigation.',
    ['Alerts queue','Entity/risk panels','Threat intel enrichment'],
    ['Claim/assign the alert (status → triaged). Record start time for SLA.',
     'Review the detection title, severity, source, MITRE mapping, source IP/user/host entities and message.',
     'Check enrichment: IOC/intel hits on the entities, the entity’s UEBA composite risk and any related recent alerts.',
     'Set an initial disposition: investigate, monitor, or false-positive candidate.'],
    ['Is the alert a known false positive (test tooling, sanctioned scan, internal job)? → suppress/false_positive with justification.',
     'Is severity HIGH/CRITICAL? → fast-track to Investigation and pre-notify L2/L3.'],
    'Alert prioritised and assigned; disposition recorded.'
));
$body = array_merge($body, $phase(
    '6.3 Phase 3 — Validation',
    'Confirm whether the alert represents genuine malicious or unauthorised activity (true vs false positive).',
    ['Event detail','Raw payload','Detection rule logic'],
    ['Inspect the raw event/payload and the matched rule to confirm the signal is real (not a benign string match).',
     'Verify the affected asset/identity exists and is in scope; confirm the activity is unexpected for that entity (UEBA baseline).',
     'Corroborate with a second data source where possible (e.g. web event + auth log + intel).',
     'Mark the verdict: True Positive (proceed), False Positive (document + tune), or Benign-True (expected activity).'],
    ['False positive caused by a rule? → raise a detection-tuning request to the engineer; do not silently suppress.',
     'True positive? → set alert in_progress and proceed to Investigation.'],
    'Documented verdict with supporting evidence.'
));
$body = array_merge($body, $phase(
    '6.4 Phase 4 — Investigation',
    'Establish scope, impact and root cause of the confirmed activity.',
    ['Timeline','Entity graph','Asset/identity context','Threat hunting'],
    ['Build a timeline of related events for the primary entities (IP, user, host) around the alert window.',
     'Pivot on entities to find lateral activity, additional affected assets, and the earliest indicator (dwell time).',
     'Determine the attack technique(s), the entry vector and what was accessed/attempted.',
     'Capture findings and evidence references in the alert/case notes as you go (see §9).'],
    ['Evidence of multi-stage activity or multiple assets? → proceed to Correlation and consider Incident Creation.',
     'Contained single benign event? → document and close.'],
    'Scope, impact and root cause hypothesis documented.'
));
$body = array_merge($body, $phase(
    '6.5 Phase 5 — Correlation',
    'Link related alerts/events into a single attack narrative.',
    ['Correlation engine','Attack chains (kill-chain)','Entity relationships','Campaigns'],
    ['Review automatically-built attack chains for the pivot entity (ordered ATT&CK tactics → a single story).',
     'Use the entity graph to find co-occurring indicators and shared infrastructure (campaign clustering).',
     'Check threat-actor attribution (technique/IOC overlap) where applicable.',
     'Consolidate correlated alerts under one investigation to avoid duplicated effort.'],
    ['Correlated chain spanning ≥3 kill-chain stages on one pivot? → strong incident indicator; escalate.',
     'Shared IOCs across multiple alerts/tenants? → potential campaign; notify SOC Lead.'],
    'A correlated narrative (attack chain / campaign) or a confirmed isolated event.'
));
$body = array_merge($body, $phase(
    '6.6 Phase 6 — Threat Hunting',
    'Proactively search for related or undetected activity beyond the triggering alert.',
    ['Hunt packs (one-click)','KQL / Sigma / IOC / Timeline / ATT&CK / Entity hunts','Saved hunts'],
    ['Run the relevant curated hunt pack (e.g. credential dumping, command execution, LOLBin, DoS/rate anomaly, brute force).',
     'Sweep the environment for the incident’s IOCs (IPs, domains, hashes) over an extended window.',
     'Hunt the attacker’s techniques (by MITRE ID) across other hosts/users/tenants to find spread.',
     'Save any high-value hunt as a saved hunt for repeatability and convert recurring findings into a detection request.'],
    ['Hunt reveals additional affected entities? → expand scope and re-enter Investigation/Correlation.'],
    'Confirmed blast radius; no further affected entities, or expanded scope captured.'
));
$body = array_merge($body, $phase(
    '6.7 Phase 7 — Escalation',
    'Engage the right tier/stakeholders with the right urgency.',
    ['Assignment','Notifications (Slack/Teams/email)','Escalation matrix (§5)'],
    ['Apply the Escalation Matrix (§5) based on severity, scope and required actions.',
     'Hand over with a concise summary: what, where, when, scope, evidence references, recommended action.',
     'For destructive/automated responses, route through the SOAR human-approval gate for SOC Lead authorization.'],
    ['Major incident / breach / multi-tenant impact? → SOC Lead declares an incident and owns coordination.'],
    'Correct owner engaged; approvals obtained where required.'
));
$body = array_merge($body, $phase(
    '6.8 Phase 8 — Incident Creation',
    'Formally open a case to coordinate the response and preserve the record.',
    ['Cases','SLA clock','SOAR open_case action'],
    ['Open a case (manually or via the auto-triage playbook for CRITICAL alerts); link the originating alert(s) and evidence.',
     'Set severity, assignee and summary; the platform sets the case SLA deadline automatically by severity (§4).',
     'Move the case to triaged once initial scope is captured; begin formal IR.'],
    [],
    'A case exists, linked to the alerts, with an SLA deadline and owner.'
));
$body = array_merge($body, $phase(
    '6.9 Phase 9 — Containment',
    'Stop the activity from spreading or causing further harm.',
    ['SOAR: isolate_endpoint, block_ip, disable_user, kill_process','Approval gates','EDR command queue'],
    ['Select containment proportionate to impact and business risk (see §8 decision tree).',
     'Execute approved response actions: block source IP, isolate host, disable account, kill process, quarantine file.',
     'Preserve volatile evidence before destructive actions where feasible (memory/artifacts).',
     'Set the case to containing; record every action and timestamp.'],
    ['Destructive action on a production/crown-jewel asset? → require SOC Lead approval (SOAR approval gate).'],
    'Threat contained; spread halted; actions logged.'
));
$body = array_merge($body, $phase(
    '6.10 Phase 10 — Eradication',
    'Remove the threat and the conditions that allowed it.',
    ['EDR actions','Detection tuning','Vulnerability/exposure remediation (ASM)'],
    ['Remove malware/webshells/persistence; revoke compromised credentials and tokens.',
     'Close the exploited weakness (patch, config fix, rule, WAF/block) — track via ASM exposure where relevant.',
     'Add high-fidelity IOCs/detections so recurrence is caught immediately.',
     'Set the case to eradicating; verify removal with a targeted hunt.'],
    [],
    'Threat and root-cause condition removed and verified.'
));
$body = array_merge($body, $phase(
    '6.11 Phase 11 — Recovery',
    'Restore affected systems/identities to normal, validated operation.',
    ['Asset/identity restoration','Monitoring','Zero-Trust trust score'],
    ['Restore systems from known-good state; re-enable accounts after credential reset and MFA verification.',
     'Heighten monitoring on the affected entities for a defined watch period.',
     'Confirm the entity’s trust/risk score returns to baseline; set the case to recovering.'],
    ['Residual anomalies during the watch period? → return to Investigation.'],
    'Normal operations restored and validated; no residual indicators.'
));
$body = array_merge($body, $phase(
    '6.12 Phase 12 — Lessons Learned',
    'Capture improvements while the incident is fresh.',
    ['After-action report','Detection backlog','Metrics (MTTD/MTTR/SLA)'],
    ['Hold a post-incident review: timeline, what worked, what didn’t, gaps.',
     'Record detection/hardening/process actions with owners and due dates.',
     'Update this runbook, playbooks and detections as needed; record MTTD/MTTR and SLA outcomes.'],
    [],
    'After-action report completed; improvement actions assigned.'
));
$body = array_merge($body, $phase(
    '6.13 Phase 13 — Closure',
    'Formally close the alert and case with a complete, auditable record.',
    ['Alert close (with reason)','Case close','Client reporting'],
    ['Confirm all actions complete and evidence attached; set alerts to closed (with reason) and the case to closed.',
     'Produce the closure/after-action report; for MSSP, issue the client incident report per contract.',
     'Verify SLA outcome is recorded and the record is retained per policy.'],
    [],
    'Alert and case closed; reports issued; record retained.'
));

// ===== 7. INVESTIGATION CHECKLISTS =====
$body[] = pageBreak();
$body[] = h1('7. Investigation Checklists');
$body[] = text('Use the checklist matching the alert category. Tick each item; record findings in the alert/case notes.');
$mk = function(string $title, array $items) { $o = [h3($title)]; foreach ($items as $i) $o[] = check($i); return $o; };
$body = array_merge($body, $mk('7.1 Web Application Attack (SQLi / XSS / RCE / Path / SSRF)', [
    'Identify the targeted endpoint, parameter and full decoded payload.','Confirm the attack class and whether it would succeed (response code/size, errors).',
    'Determine if the source IP appears in threat intel or prior alerts.','Check for follow-on activity (webshell upload, command execution) from the same source.',
    'Assess data exposure; confirm WAF/block status and whether the request reached the app.','Decide: block IP, tune rule, or escalate.']));
$body = array_merge($body, $mk('7.2 Endpoint (LOLBin / Credential Dump / Ransomware / Persistence)', [
    'Identify host, user, process, parent process and full command line.','Confirm the technique (e.g. LSASS access, registry-hive dump, shadow-copy deletion).',
    'Check for lateral movement and additional affected hosts.','Determine persistence mechanism (task/service/run-key/WMI).',
    'Preserve volatile evidence before isolation; then isolate if confirmed.','Plan eradication (remove persistence, reset creds).']));
$body = array_merge($body, $mk('7.3 Cloud (AWS / Azure / GCP / Kubernetes)', [
    'Identify the principal (user/role/key), action (eventName/method) and source IP/region.','Confirm whether MFA was used and whether the principal is root/privileged.',
    'Check for IAM changes, logging/GuardDuty tampering, public-exposure or pod-exec.','Determine blast radius across the cloud account/project/cluster.',
    'Rotate keys/credentials; revert risky changes; enable disabled logging.','Escalate if root/IAM compromise is confirmed.']));
$body = array_merge($body, $mk('7.4 Identity / Authentication (Brute Force / Cred Stuffing / Risky Sign-in)', [
    'Identify targeted account(s), source IP(s) and success/failure pattern.','Check for impossible travel, new country/device (login risk factors).',
    'Confirm whether any attempt succeeded; review the account’s trust score.','Force credential reset + MFA; review session/token validity.',
    'Hunt for the same source across other accounts/tenants.']));
$body = array_merge($body, $mk('7.5 Denial of Service / Rate Anomaly', [
    'Confirm abuse.dos / abuse.dos_severe and the source network (/64 for IPv6).','Determine whether the flood reached the application or was absorbed at the edge.',
    'Quantify rate and duration; check for a distributed pattern (many sources).','Coordinate edge mitigation (CDN/host rate-limit) for volumetric floods.',
    'Document availability impact; escalate if service-affecting.']));
$body = array_merge($body, $mk('7.6 AI / LLM Security (Prompt Injection / Jailbreak / Data Exfil)', [
    'Identify the app/user and the offending prompt or tool-call.','Confirm the class (injection, jailbreak, system-prompt leak, sensitive-data, insecure tool use).',
    'Assess whether sensitive data or a dangerous tool action was exposed/executed.','Review guardrails; restrict the user/app; tune detection.']));

// ===== 8. DECISION TREES =====
$body[] = pageBreak();
$body[] = h1('8. Decision Trees');
$dt = function(array $lines) { $o = []; foreach ($lines as $l) { [$indent,$txt] = $l; $o[] = p(run(str_repeat('     ', $indent).$txt, ['font'=>'Consolas','sz'=>20]), ['after'=>20]); } return $o; };
$body[] = h3('8.1 Triage Decision Tree');
$body = array_merge($body, $dt([
    [0,'Alert received'],
    [1,'└─ Known benign source (test/scan/internal job)?'],
    [2,'├─ YES → mark false_positive / suppress (document reason) → END'],
    [2,'└─ NO ↓'],
    [1,'└─ Does the raw evidence confirm real activity?'],
    [2,'├─ NO → likely rule FP → raise tuning request → close'],
    [2,'└─ YES ↓'],
    [1,'└─ Severity HIGH or CRITICAL?'],
    [2,'├─ YES → fast-track Investigation + pre-notify L2/L3'],
    [2,'└─ NO → investigate within SLA'],
]));
$body[] = h3('8.2 Escalation Decision Tree');
$body = array_merge($body, $dt([
    [0,'Confirmed true positive'],
    [1,'└─ Response action (isolate/block/disable) required?'],
    [2,'├─ YES → engage L3/Responder ↓'],
    [2,'└─ NO → L2 continues investigation'],
    [1,'└─ Multi-host / multi-tenant / data loss / breach?'],
    [2,'├─ YES → SOC Lead declares incident → client/mgmt notification'],
    [2,'└─ NO → handle within tier, open case if material'],
]));
$body[] = h3('8.3 Containment Decision Tree');
$body = array_merge($body, $dt([
    [0,'Containment required'],
    [1,'└─ Target is production / crown-jewel asset?'],
    [2,'├─ YES → SOC Lead approval (SOAR approval gate) → act'],
    [2,'└─ NO → analyst executes approved action'],
    [1,'└─ Volatile evidence needed?'],
    [2,'├─ YES → preserve memory/artifacts BEFORE destructive action'],
    [2,'└─ NO → proceed (block IP / isolate / disable / kill)'],
]));

// ===== 9. EVIDENCE HANDLING =====
$body[] = pageBreak();
$body[] = h1('9. Evidence Handling & Chain of Custody');
$body[] = h2('9.1 Principles');
$body[] = bullet('Integrity: never alter source evidence; work on copies. Record cryptographic hashes (SHA-256) for files/artifacts.');
$body[] = bullet('Order of volatility: capture the most volatile evidence first (memory, sessions, live processes) before isolation/shutdown.');
$body[] = bullet('Completeness: capture timestamps (UTC), source identifiers, and the collector’s identity for every item.');
$body[] = bullet('Auditability: every collection, access and transfer is logged; the platform audit log provides a tamper-evident trail.');
$body[] = bullet('Least handling: only authorised IR staff access evidence; store in the case evidence store with access control.');
$body[] = h2('9.2 Chain of Custody Form (template)');
$body[] = tableX(['Field','Entry'], [
    ['Case / Incident ID',''],['Evidence Item ID',''],['Description',''],['Source (host/IP/user/system)',''],
    ['Collected by (name / role)',''],['Date & Time collected (UTC)',''],['Collection method / tool',''],
    ['SHA-256 hash',''],['Storage location',''],['Access log (who / when / why)',''],['Transfer history (from → to / date)',''],
], [3000, 6360]);

// ===== 10. REPORTING TEMPLATES =====
$body[] = pageBreak();
$body[] = h1('10. Reporting Templates');
$rt = function(string $title, array $fields) { $o = [h3($title)]; foreach ($fields as $f) $o[] = bullet($f); $o[] = spacer(); return $o; };
$body = array_merge($body, $rt('10.1 Alert Triage Note', [
    'Alert ID & title / severity','Disposition (TP / FP / benign) + justification','Entities (IP/user/host) & enrichment summary','Action taken / next step / SLA timestamps']));
$body = array_merge($body, $rt('10.2 Incident Report', [
    'Incident ID, severity, status, owner, timeline (detection → containment → closure)','Summary: what happened, how, when, scope/impact','Affected assets/identities/data','Root cause & attack technique (MITRE)','Containment / eradication / recovery actions','Indicators of compromise','MTTD / MTTR / SLA outcome','Recommendations & follow-up actions (owners, due dates)']));
$body = array_merge($body, $rt('10.3 Closure / After-Action Report', [
    'Final disposition & confirmation of remediation','What worked / what to improve','Detection, process and hardening actions (with owners)','Evidence retained & retention period']));
$body = array_merge($body, $rt('10.4 Executive Summary (non-technical)', [
    'One-paragraph plain-language summary','Business impact & current status','Actions taken & residual risk','Next steps / required decisions']));
$body = array_merge($body, $rt('10.5 Client / MSSP Notification', [
    'Tenant / client name & contact','Severity & affected scope','Timeline & current status','Actions taken by the SOC & actions required from the client','Reference case ID & SOC contact']));

// ===== 11. PLATFORM REFERENCE =====
$body[] = pageBreak();
$body[] = h1('11. Platform Reference');
$body[] = h2('11.1 Alert Lifecycle States');
$body[] = text('open → triaged → in_progress → (suppressed) → closed / false_positive');
$body[] = h2('11.2 Case Lifecycle States (NIST IR)');
$body[] = text('new → triaged → investigating → containing → eradicating → recovering → closed');
$body[] = h2('11.3 Automated Response Actions (SOAR)');
$body[] = text('enrich_ip / enrich_hash / enrich_url · ai_summarize · ai_triage · block_ip / unblock_ip · isolate_endpoint · kill_process · quarantine_file · disable_user · open_case · close_alert · add_ioc · notify_slack / notify_teams / notify_email / notify_webhook · create_ticket. Destructive actions support human approval gates.');
$body[] = h2('11.4 Curated Hunt Packs');
$body[] = text('Brute Force (T1110) · Command Execution (T1059) · Credential Dumping (T1003) · LOLBin Proxy (T1218) · Web Injection · Cloud Control-Plane Risk · Failed-Auth Surge · Active IOC Sweep · DoS / Rate Anomaly (T1498).');
$body[] = h2('11.5 Key Analyst Views');
$body[] = bullet('Alerts, Cases — queue & incident management');
$body[] = bullet('Hunt — 6 hunt modes + one-click packs');
$body[] = bullet('UEBA / Risk / Trust — entity risk & zero-trust scores');
$body[] = bullet('OWASP & OWASP API — coverage dashboards');
$body[] = bullet('Dashboards (Exec/SOC/Threat/Compliance/MSSP) — KPIs, MTTD/MTTR/SLA, posture scorecard');
$body[] = bullet('Fleet — cross-tenant MSSP console (super_admin)');

// ===== 12. MSSP DELIVERY NOTES =====
$body[] = pageBreak();
$body[] = h1('12. MSSP Delivery Notes');
$body[] = bullet('Strict tenant isolation: all data is tenant-scoped; the operator/home tenant is excluded from client views; cross-tenant access is restricted to super_admin.');
$body[] = bullet('Per-client onboarding: dedicated tenant, unique sensor ingest API key (never shared between clients), branding, quotas and SLA.');
$body[] = bullet('Per-client reporting: incident reports, monthly posture scorecard (security grade, MTTD/MTTR, SLA compliance), and fleet risk roll-up.');
$body[] = bullet('Escalation and notification cadence per the client contract; maintain a per-client contact and escalation list.');
$body[] = bullet('Evidence and retention handled per-tenant; ensure data residency and retention match each client agreement.');

// ===== APPENDIX A — GLOSSARY =====
$body[] = pageBreak();
$body[] = h1('Appendix A — Glossary');
$body[] = tableX(['Term','Definition'], [
    ['Alert','A detection-engine output indicating a security-relevant event requiring analyst attention.'],
    ['Case / Incident','A coordinated response record linking one or more alerts through the IR lifecycle.'],
    ['MTTD','Mean Time To Detect — latency from event occurrence to alert.'],
    ['MTTR','Mean Time To Respond/Resolve — from alert/case open to closure.'],
    ['SLA','Service-Level Agreement — time targets per severity.'],
    ['UEBA','User & Entity Behaviour Analytics — behavioural anomaly & risk scoring.'],
    ['SOAR','Security Orchestration, Automation & Response — automated playbook actions.'],
    ['IOC','Indicator of Compromise — IP, domain, hash, etc.'],
    ['Attack chain','A correlated, ordered set of alerts forming a single attack narrative (kill-chain).'],
    ['Trust score','Zero-Trust continuous per-identity trust value driving step-up/deny decisions.'],
    ['Chain of custody','The documented, unbroken record of evidence handling.'],
], [2400, 6960]);

// ===== APPENDIX B — QUICK REFERENCE =====
$body[] = pageBreak();
$body[] = h1('Appendix B — Analyst Quick Reference Card');
$body[] = h3('On every alert');
$body[] = num('Claim & note the time (SLA).');
$body[] = num('Triage: severity, entities, enrichment, related alerts.');
$body[] = num('Validate: raw evidence — TP or FP?');
$body[] = num('Investigate: timeline, scope, root cause.');
$body[] = num('Correlate & hunt: attack chains, IOC sweep, technique hunt.');
$body[] = num('Escalate per matrix; open a case if material.');
$body[] = num('Contain → eradicate → recover (with approvals).');
$body[] = num('Document, report, close. Capture lessons learned.');
$body[] = h3('Remember');
$body[] = bullet('Never alter source evidence — work on copies, hash everything.');
$body[] = bullet('Capture volatile evidence before isolation.');
$body[] = bullet('Destructive action on production → SOC Lead approval.');
$body[] = bullet('If unsure → escalate. Speed and accuracy both matter.');

// ───────────────────────── assemble OOXML ─────────────────────────
$sectPr = '<w:sectPr>'.
  '<w:headerReference w:type="default" r:id="rIdHdr"/>'.
  '<w:footerReference w:type="default" r:id="rIdFtr"/>'.
  '<w:pgSz w:w="12240" w:h="15840"/>'.
  '<w:pgMar w:top="1440" w:right="1440" w:bottom="1440" w:left="1440" w:header="720" w:footer="720" w:gutter="0"/>'.
  '<w:cols w:space="720"/></w:sectPr>';

$documentXml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'.
  '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '.
  'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'.
  '<w:body>'.implode('', $body).$sectPr.'</w:body></w:document>';

$stylesXml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'.
 '<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'.
 '<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:cs="Arial"/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr></w:rPrDefault>'.
 '<w:pPrDefault><w:pPr><w:spacing w:after="120" w:line="276" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults>'.
 '<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/></w:style>'.
 '<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/>'.
   '<w:pPr><w:keepNext/><w:spacing w:before="320" w:after="160"/><w:outlineLvl w:val="0"/>'.
   '<w:pBdr><w:bottom w:val="single" w:sz="6" w:space="2" w:color="2E75B6"/></w:pBdr></w:pPr>'.
   '<w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial"/><w:b/><w:color w:val="1F3864"/><w:sz w:val="34"/><w:szCs w:val="34"/></w:rPr></w:style>'.
 '<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/>'.
   '<w:pPr><w:keepNext/><w:spacing w:before="240" w:after="120"/><w:outlineLvl w:val="1"/></w:pPr>'.
   '<w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial"/><w:b/><w:color w:val="2E75B6"/><w:sz w:val="28"/><w:szCs w:val="28"/></w:rPr></w:style>'.
 '<w:style w:type="paragraph" w:styleId="Heading3"><w:name w:val="heading 3"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/>'.
   '<w:pPr><w:keepNext/><w:spacing w:before="160" w:after="80"/><w:outlineLvl w:val="2"/></w:pPr>'.
   '<w:rPr><w:rFonts w:ascii="Arial" w:hAnsi="Arial"/><w:b/><w:color w:val="404040"/><w:sz w:val="24"/><w:szCs w:val="24"/></w:rPr></w:style>'.
 '</w:styles>';

$numberingXml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'.
 '<w:numbering xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'.
 '<w:abstractNum w:abstractNumId="0"><w:multiLevelType w:val="hybridMultilevel"/>'.
   '<w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="bullet"/><w:lvlText w:val="\u{2022}"/><w:lvlJc w:val="left"/><w:pPr><w:ind w:left="720" w:hanging="360"/></w:pPr><w:rPr><w:rFonts w:ascii="Symbol" w:hAnsi="Symbol" w:hint="default"/></w:rPr></w:lvl>'.
   '<w:lvl w:ilvl="1"><w:start w:val="1"/><w:numFmt w:val="bullet"/><w:lvlText w:val="o"/><w:lvlJc w:val="left"/><w:pPr><w:ind w:left="1440" w:hanging="360"/></w:pPr><w:rPr><w:rFonts w:ascii="Courier New" w:hAnsi="Courier New" w:hint="default"/></w:rPr></w:lvl></w:abstractNum>'.
 '<w:abstractNum w:abstractNumId="1"><w:multiLevelType w:val="hybridMultilevel"/>'.
   '<w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="decimal"/><w:lvlText w:val="%1."/><w:lvlJc w:val="left"/><w:pPr><w:ind w:left="720" w:hanging="360"/></w:pPr></w:lvl></w:abstractNum>'.
 '<w:abstractNum w:abstractNumId="2"><w:multiLevelType w:val="hybridMultilevel"/>'.
   '<w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="bullet"/><w:lvlText w:val=""/><w:lvlJc w:val="left"/><w:pPr><w:ind w:left="600" w:hanging="360"/></w:pPr></w:lvl></w:abstractNum>'.
 '<w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num>'.
 '<w:num w:numId="2"><w:abstractNumId w:val="1"/></w:num>'.
 '<w:num w:numId="3"><w:abstractNumId w:val="2"/></w:num>'.
 '</w:numbering>';

$headerXml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'.
 '<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'.
 '<w:p><w:pPr><w:pBdr><w:bottom w:val="single" w:sz="4" w:space="1" w:color="BFBFBF"/></w:pBdr>'.
   '<w:tabs><w:tab w:val="right" w:pos="9360"/></w:tabs><w:spacing w:after="0"/></w:pPr>'.
   run('Spectranox — SOC Analyst Runbook', ['sz'=>16,'color'=>'808080']).
   '<w:r><w:rPr><w:sz w:val="16"/><w:color w:val="C00000"/></w:rPr><w:tab/><w:t xml:space="preserve">CONFIDENTIAL</w:t></w:r></w:p></w:hdr>';

$footerXml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'.
 '<w:ftr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'.
 '<w:p><w:pPr><w:pBdr><w:top w:val="single" w:sz="4" w:space="1" w:color="BFBFBF"/></w:pBdr>'.
   '<w:tabs><w:tab w:val="center" w:pos="4680"/><w:tab w:val="right" w:pos="9360"/></w:tabs><w:spacing w:after="0"/></w:pPr>'.
   run('Version 1.0  ·  2026-06-13', ['sz'=>16,'color'=>'808080']).
   '<w:r><w:rPr><w:sz w:val="16"/><w:color w:val="808080"/></w:rPr><w:tab/><w:t xml:space="preserve">Spectranox Enterprise SOC / XDR</w:t></w:r>'.
   '<w:r><w:rPr><w:sz w:val="16"/><w:color w:val="808080"/></w:rPr><w:tab/><w:t xml:space="preserve">Page </w:t></w:r>'.
   '<w:r><w:rPr><w:sz w:val="16"/><w:color w:val="808080"/></w:rPr><w:fldChar w:fldCharType="begin"/></w:r>'.
   '<w:r><w:rPr><w:sz w:val="16"/><w:color w:val="808080"/></w:rPr><w:instrText xml:space="preserve"> PAGE </w:instrText></w:r>'.
   '<w:r><w:rPr><w:sz w:val="16"/><w:color w:val="808080"/></w:rPr><w:fldChar w:fldCharType="end"/></w:r></w:p></w:ftr>';

$contentTypes = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'.
 '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'.
 '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'.
 '<Default Extension="xml" ContentType="application/xml"/>'.
 '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'.
 '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'.
 '<Override PartName="/word/numbering.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml"/>'.
 '<Override PartName="/word/header1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml"/>'.
 '<Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>'.
 '</Types>';

$rootRels = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'.
 '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'.
 '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'.
 '</Relationships>';

$docRels = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'.
 '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'.
 '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'.
 '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering" Target="numbering.xml"/>'.
 '<Relationship Id="rIdHdr" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/header" Target="header1.xml"/>'.
 '<Relationship Id="rIdFtr" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer" Target="footer1.xml"/>'.
 '</Relationships>';

// convert \u{...} escapes we used in lvlText (PHP double-quoted already handles them in source) — ensure bullet char:
$numberingXml = str_replace('\u{2022}', "\xE2\x80\xA2", $numberingXml);

// ───────────────────────── validate XML well-formedness ─────────────────────────
foreach (['document'=>$documentXml,'styles'=>$stylesXml,'numbering'=>$numberingXml,'header'=>$headerXml,'footer'=>$footerXml] as $name=>$xml) {
    $d = new DOMDocument();
    if (!@$d->loadXML($xml)) { fwrite(STDERR, "XML INVALID: $name\n"); exit(1); }
}

// ───────────────────────── write the .docx (zip) ─────────────────────────
$out = dirname(__DIR__) . '/SOC_ANALYST_RUNBOOK.docx';
@unlink($out);
$zip = new ZipArchive();
if ($zip->open($out, ZipArchive::CREATE) !== true) { fwrite(STDERR, "cannot create zip\n"); exit(1); }
$zip->addFromString('[Content_Types].xml', $contentTypes);
$zip->addFromString('_rels/.rels', $rootRels);
$zip->addFromString('word/document.xml', $documentXml);
$zip->addFromString('word/styles.xml', $stylesXml);
$zip->addFromString('word/numbering.xml', $numberingXml);
$zip->addFromString('word/header1.xml', $headerXml);
$zip->addFromString('word/footer1.xml', $footerXml);
$zip->addFromString('word/_rels/document.xml.rels', $docRels);
$zip->close();
echo "WROTE $out (".number_format(filesize($out))." bytes), paragraphs/blocks=".count($body)."\n";
