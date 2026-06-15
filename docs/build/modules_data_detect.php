<?php
/**
 * Module data — Detection & analytics modules:
 * Detections, Correlation, UEBA, Threat Intelligence, Threat Hunting.
 */
declare(strict_types=1);

return [

// ───────────────────────── DETECTIONS ─────────────────────────
[
 'name' => 'Detections',
 'subtitle' => 'Sigma Rule Management, Testing & Coverage',
 'meta' => [
   ['Primary routes', '/detections, /detections/new, /detections/{id}, /detections/coverage, /owasp, /owasp-api'],
   ['UI views', 'views/detections/index.php, editor.php, coverage.php; views/owasp.php, owasp_api.php'],
   ['API', 'GET/POST/PUT/DELETE /detections, /{id}/test, /promote, /versions, /simulations, /tests, /dependencies, /coverage, /performance'],
   ['Module classes', 'modules/Detection/Engine.php, RuleTester.php, Coverage.php, DependencyManager.php, PerformanceScorer.php, Owasp.php, OwaspApi.php; core/Sigma.php'],
   ['DB tables', 'detections, detection_versions, detection_simulations, detection_tests'],
   ['Permissions', 'detection.read (view), detection.write (author/test/promote/delete)'],
 ],
 'sections' => [
  'Overview' => [
    ['p',"Detections is the centralised rule-management workbench. Rules are Sigma-compatible (logsource, detection blocks, condition) and are compiled and evaluated against events by the detection engine. The module supports versioning, shadow-mode simulation, stored regression tests, performance scoring and MITRE ATT&CK / OWASP coverage views."],
    ['h3','Rule statuses'],
    ['b',[
      "draft: under authoring, not evaluated against live traffic.",
      "shadow: evaluated but matches are recorded as simulations, not real alerts.",
      "production: live; matches create alerts.",
      "retired: disabled.",
    ]],
  ],
  'Architecture' => [
    ['t',['Component','Responsibility'],[
      ['core/Sigma.php','Parses and compiles rule YAML to an evaluator.'],
      ['Detection/Engine.php','Runs IOC + Sigma + YARA-lite + UEBA on each event; shadow rules write simulations.'],
      ['RuleTester.php','Stores sample events with expected match; runs regression tests.'],
      ['Coverage.php / Owasp.php / OwaspApi.php','Build ATT&CK and OWASP coverage matrices from production rules.'],
      ['PerformanceScorer.php','Tracks per-rule evaluation time and a performance score.'],
      ['DependencyManager.php','Resolves rule dependencies (depends_on).'],
    ],[3000,6360]],
  ],
  'Data Flow' => [
    ['n',[
      "An engineer authors or edits a rule; on save a version snapshot is written to detection_versions.",
      "A shadow rule runs in the engine but records hits to detection_simulations instead of creating alerts.",
      "Stored test cases (sample event + expect_match) are run by RuleTester to validate the rule before promotion.",
      "Promotion sets status to production; live events that match now create alerts (Alerts module).",
      "Coverage and performance views aggregate production rules for ATT&CK/OWASP heatmaps and timing scores.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "Detections is in the primary navigation; OWASP Top 10 and OWASP API Top 10 coverage have their own entries.",
      "Detection coverage (ATT&CK) is at /detections/coverage.",
      "Open a rule to edit; use New to author; use the editor to test and promote.",
    ]],
  ],
  'User Guide' => [
    ['n',[
      "Open Detections to browse rules with severity, status and coverage indicators.",
      "Use New to create a rule, or open an existing rule in the editor.",
      "Write/adjust the Sigma YAML (logsource, detection, condition).",
      "Run a test against recent live events or stored test cases; review matches.",
      "When satisfied, Promote the rule from shadow to production.",
    ]],
  ],
  'Analyst Guide' => [
    ['b',[
      "Use the coverage and OWASP views to see which techniques/categories are covered before a hunt.",
      "If you find a gap during investigation, raise a detection request with a sample event for the engineer.",
      "Treat shadow simulations as a preview of what a rule would have alerted on, useful for tuning.",
    ]],
  ],
  'Administrator Guide' => [
    ['b',[
      "Global rules (tenant_id NULL) apply to all tenants; tenant-specific rules apply to one tenant. Deleting a global rule is guarded to super_admin.",
      "Keep new rules in shadow until tested; promote only after regression tests pass.",
      "Use performance scoring to find expensive rules that slow ingestion.",
    ]],
  ],
  'Best Practices' => [
    ['b',[
      "Always add at least one positive and one negative test case before promoting a rule.",
      "Snapshot versions give you a rollback point; record a change note on each edit.",
      "Map rules to MITRE techniques so coverage views stay meaningful.",
      "Use shadow mode to measure false-positive rate on real traffic before going live.",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Symptom','Likely cause','Resolution'],[
      ['Rule does not fire','Status still draft/shadow, or condition does not match field names.','Promote to production; verify logsource/field names against real events.'],
      ['Rule too noisy','Condition too broad.','Tune in shadow; add filters; review simulations.'],
      ['Save rejected (422)','Invalid Sigma YAML.','Fix the YAML; the parser reports the error.'],
      ['Cannot delete a global rule','Global deletes are super_admin-only.','Use a super_admin account or retire the rule instead.'],
    ],[2600,3400,3360]],
  ],
  'Security Considerations' => [
    ['b',[
      "Rule scope respects tenancy: queries use (tenant_id IS NULL OR tenant_id = current).",
      "All rule mutations require CSRF; bad YAML is caught and returns 422 rather than executing.",
      "Version snapshots provide a tamper-evident change history.",
    ]],
  ],
  'Operational Procedures' => [
    ['b',[
      "New rule lifecycle: draft -> add tests -> shadow on live -> review simulations/FP rate -> promote.",
      "Periodically run performance recompute to catch slow rules.",
      "Review OWASP/ATT&CK coverage during quarterly detection reviews.",
    ]],
  ],
  'Common Mistakes' => [
    ['b',[
      "Promoting straight to production without shadow testing, causing alert storms.",
      "Field-name mismatches between the rule and the normalised event shape.",
      "Deleting rules instead of retiring them, losing history (use retired status).",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["What rule language is used?","Sigma-compatible YAML (logsource, detection, condition), compiled by core/Sigma.php."],
      ["What is shadow mode?","The rule evaluates live events but records matches as simulations instead of alerts."],
      ["Is YARA supported?","A YARA-lite stage exists in the engine; it is not exposed as a managed rule type in the API (NOT VERIFIED as a UI-managed feature)."],
      ["How do I see coverage?","Use /detections/coverage for ATT&CK and the OWASP / OWASP API views for category coverage."],
    ]],
  ],
 ],
],

// ───────────────────────── CORRELATION ─────────────────────────
[
 'name' => 'Correlation',
 'subtitle' => 'Attack Chains, Campaigns & Threat Actors',
 'meta' => [
   ['Primary route', '/correlation'],
   ['UI view', 'views/correlation.php'],
   ['API', 'GET /correlation/chains, /chains/{id}, /graph, /campaigns, /campaigns/{id}, /actors, /actors/{id}/sightings; POST /actors, /recompute'],
   ['Module classes', 'modules/Detection/KillChain.php, EntityGraph.php, CampaignDetector.php, ThreatActorTracker.php'],
   ['DB tables', 'attack_chains, entity_relationships, campaigns, campaign_members, threat_actors, actor_sightings'],
   ['Permissions', 'alert.read (view); detection.write (create actors, recompute)'],
 ],
 'sections' => [
  'Overview' => [
    ['p',"The Correlation engine assembles individual alerts into attack narratives. It builds kill-chain stories (ordered ATT&CK tactics on a pivot entity), an entity-relationship graph (co-occurring IPs/users/hosts), campaigns (grouped indicators/members) and threat-actor sightings."],
  ],
  'Architecture' => [
    ['t',['Component','Responsibility'],[
      ['KillChain.php','Detects attack chains: ordered tactic/technique sequences per pivot entity.'],
      ['EntityGraph.php','Builds/queries the co-occurrence graph (entity_relationships).'],
      ['CampaignDetector.php','Clusters indicators/alerts into campaigns.'],
      ['ThreatActorTracker.php','Creates actors and records sightings (technique/IOC overlap).'],
      ['api/v1/correlation.php','Read endpoints + recompute orchestration.'],
    ],[3000,6360]],
  ],
  'Data Flow' => [
    ['n',[
      "Alerts carry MITRE tactic/technique and entity references.",
      "Recompute runs KillChain (chains), EntityGraph (relationships), CampaignDetector (campaigns) and ThreatActorTracker (sightings) for the tenant.",
      "Chains, campaigns and graph edges are persisted to their tables.",
      "Analysts open the Correlation view to read the resulting narratives and pivot the entity graph.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "Correlation is under Operations in the sidebar.",
      "From a chain, drill into the constituent alerts; from the graph, pivot on an entity to find neighbours.",
    ]],
  ],
  'User Guide' => [
    ['n',[
      "Open Correlation to view current attack chains ordered by recency.",
      "Select a chain to see its ordered tactics and the alerts that compose it.",
      "Use the entity graph to explore co-occurring indicators and shared infrastructure.",
      "Review campaigns to see grouped activity across multiple alerts.",
    ]],
  ],
  'Analyst Guide' => [
    ['b',[
      "A chain spanning three or more kill-chain stages on one pivot is a strong incident indicator; escalate.",
      "Shared IOCs across multiple alerts or tenants suggest a campaign; notify the SOC Lead.",
      "Consolidate correlated alerts under a single investigation/case to avoid duplicated effort.",
      "Use actor sightings (technique/IOC overlap) for attribution context, not as definitive proof.",
    ]],
  ],
  'Administrator Guide' => [
    ['b',[
      "Recompute is triggered via the API/worker; ensure it runs so chains/campaigns stay current.",
      "Global threat actors (tenant_id NULL) are readable by all tenants but only writable per RBAC.",
      "Creating actors and recompute require detection.write.",
    ]],
  ],
  'Best Practices' => [
    ['b',[
      "Recompute regularly so narratives reflect the latest alerts.",
      "Use the entity graph early in an investigation to find lateral movement quickly.",
      "Promote recurring campaign patterns into detections.",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Symptom','Likely cause','Resolution'],[
      ['No chains appear','Recompute has not run, or too few correlated alerts.','Trigger recompute; ensure alerts carry technique/entity data.'],
      ['Graph is sparse','Limited co-occurrence in the window.','Widen the investigation window; confirm entities are populated on alerts.'],
      ['Cannot create an actor','Missing detection.write.','Use an engineer/admin role.'],
    ],[2600,3400,3360]],
  ],
  'Security Considerations' => [
    ['b',[
      "All chain/campaign/graph queries are tenant-scoped; alert membership is re-validated against the tenant.",
      "Write actions (create actor, recompute) require CSRF and detection.write.",
      "Global actors are read-only to non-privileged roles.",
    ]],
  ],
  'Operational Procedures' => [
    ['b',[
      "Schedule recompute via the worker for fresh correlation.",
      "During major incidents, recompute after attaching new alerts to refresh the narrative.",
    ]],
  ],
  'Common Mistakes' => [
    ['b',[
      "Treating actor attribution as conclusive rather than a lead.",
      "Investigating correlated alerts separately instead of as one narrative.",
      "Forgetting to recompute, so the view lags behind the alert queue.",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["Are chains created automatically?","They are produced by recompute (KillChain/EntityGraph/CampaignDetector/ThreatActorTracker), typically worker-driven."],
      ["Can I manually create a chain or campaign?","The API exposes creating threat actors; chains/campaigns are generated by the detectors (manual creation NOT VERIFIED)."],
      ["What is a pivot entity?","The IP/user/host around which a kill-chain story is assembled."],
    ]],
  ],
 ],
],

// ───────────────────────── UEBA ─────────────────────────
[
 'name' => 'UEBA',
 'subtitle' => 'User & Entity Behaviour Analytics / Risk & Trust',
 'meta' => [
   ['Primary route', '/ueba'],
   ['UI view', 'views/ueba.php'],
   ['API', 'GET /ueba/entities, /entity, /risk, /trust, /peer-groups; POST /ueba/recompute'],
   ['Module classes', 'core/RiskEngine.php, core/TrustScore.php; modules/UEBA/BehaviorScorer.php, EntityRisk.php, PeerGroup.php, Baseline.php, Anomaly.php'],
   ['DB tables', 'ueba_baselines, ueba_entity_scores, ueba_peer_groups'],
   ['Permissions', 'alert.read (view); detection.write (recompute)'],
 ],
 'sections' => [
  'Overview' => [
    ['p',"UEBA scores users and entities for behavioural risk. It combines an Isolation-Forest-style behavioural outlier score, EWMA-adaptive baselines, peer-group comparison, and account-takeover / insider sub-signals into a composite entity risk. A separate Zero-Trust Trust Score combines login-time risk, behaviour, ATO score and privilege level into an allow / step-up / deny recommendation."],
  ],
  'Architecture' => [
    ['t',['Component','Responsibility'],[
      ['BehaviorScorer.php','Behavioural outlier score from a multivariate feature matrix.'],
      ['PeerGroup.php','Groups entities (e.g. by role) and flags peer outliers.'],
      ['EntityRisk.php','Composite risk: UEBA + alert pressure + exposure + intel + chain membership.'],
      ['RiskEngine.php','Login-time risk (impossible travel, new device/country, failure bursts).'],
      ['TrustScore.php','Zero-Trust score (0-100) -> allow / step_up / deny recommendation.'],
    ],[3000,6360]],
  ],
  'Data Flow' => [
    ['n',[
      "Events over a rolling window feed the behavioural feature matrix.",
      "Recompute runs BehaviorScorer, PeerGroup and EntityRisk, writing scores to ueba_entity_scores and peer groups.",
      "Login activity and risk factors feed TrustScore at authentication time.",
      "Analysts view entity risk, trust and peer groups to prioritise investigation.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "UEBA Risk is under Operations in the sidebar.",
      "Drill from the entity list into a single entity to see its risk, behaviour, peer-outlier and ATO/insider sub-scores.",
    ]],
  ],
  'User Guide' => [
    ['n',[
      "Open UEBA Risk to see scored entities ordered by risk.",
      "Select an entity to view its composite risk and contributing factors.",
      "Review peer groups to understand whether an entity is an outlier relative to similar entities.",
    ]],
  ],
  'Analyst Guide' => [
    ['b',[
      "Use entity risk to prioritise which alerts to work first.",
      "A high behaviour score with a peer-outlier flag is a strong signal the entity deviates from its baseline.",
      "Use the Trust Score recommendation (allow/step_up/deny) as context for identity-related alerts.",
      "Cross-reference UEBA spikes with the alert timeline to confirm genuine anomalies.",
    ]],
  ],
  'Administrator Guide' => [
    ['b',[
      "Recompute is worker/API-driven and requires detection.write; ensure it runs on a schedule.",
      "Login risk fails open (allow) when geo data is unavailable, so offline installs are not locked out.",
      "Scores are read-only at query time; the only mutation is recompute.",
    ]],
  ],
  'Best Practices' => [
    ['b',[
      "Recompute regularly so baselines adapt to changing behaviour.",
      "Investigate peer outliers within a role group; they often reveal compromised or misused accounts.",
      "Combine UEBA risk with intel and correlation rather than acting on a single score.",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Symptom','Likely cause','Resolution'],[
      ['Entity scores are flat/empty','Recompute has not run or insufficient event history.','Trigger recompute; ensure events are flowing for the entities.'],
      ['Login risk always low','Geo data unavailable; risk engine fails open.','Expected on offline installs; relies on configured geo data.'],
      ['Cannot recompute','Missing detection.write.','Use an engineer/admin role.'],
    ],[2600,3400,3360]],
  ],
  'Security Considerations' => [
    ['b',[
      "All entity scores are tenant-scoped.",
      "Recompute requires CSRF and detection.write.",
      "Trust scoring penalties (e.g. missing MFA, impossible travel) are applied to drive step-up/deny decisions.",
    ]],
  ],
  'Operational Procedures' => [
    ['b',[
      "Schedule recompute via the worker.",
      "Review top-risk entities during shift and after major incidents.",
    ]],
  ],
  'Common Mistakes' => [
    ['b',[
      "Acting on a behaviour score alone without corroboration.",
      "Expecting UEBA to update instantly; it depends on recompute.",
      "Ignoring peer-outlier context when judging whether behaviour is anomalous.",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["What feeds the behaviour score?","A multivariate feature matrix from events over a rolling window, scored for outliers."],
      ["What is the Trust Score?","A zero-trust per-identity score (0-100) combining login risk, behaviour, ATO score and privilege, yielding allow / step_up / deny."],
      ["How often do scores update?","On recompute (worker/API-driven), not continuously."],
      ["Are insider/ATO sub-scores fully wired?","They appear in ueba_entity_scores; the exact derivation of insider_score/ato_score is NOT fully VERIFIED from source."],
    ]],
  ],
 ],
],

// ───────────────────────── THREAT INTELLIGENCE ─────────────────────────
[
 'name' => 'Threat Intelligence',
 'subtitle' => 'IOC Management, Feeds & Enrichment',
 'meta' => [
   ['Primary route', '/intel'],
   ['UI view', 'views/intel.php'],
   ['API', 'GET /intel/lookup; POST /intel/enrich, /intel/feeds/{id}/run; GET /iocs; POST /iocs, /iocs/bulk; DELETE /iocs/{id}'],
   ['Module classes', 'modules/Intel/FeedRunner.php, Enrichment.php, IocScoring.php + provider clients (VirusTotal, AbuseIPDB, GreyNoise, CIRCL, OTX, MISP, OpenCTI, Taxii); modules/IOC/Matcher.php; core/Ssrf.php'],
   ['DB tables', 'iocs, intel_feeds, intel_enrichment_cache (referenced)'],
   ['Permissions', 'authenticated read; CSRF on IOC create/bulk/delete'],
 ],
 'sections' => [
  'Overview' => [
    ['p',"Threat Intelligence manages indicators of compromise (IOCs) in a local database, ingests remote feeds (STIX2/MISP/CSV/plain/JSON), and enriches indicators via external reputation providers behind an SSRF guard. The detection engine matches every event against enabled IOCs."],
    ['b',[
      "IOC kinds: ip, domain, url, sha256, md5, sha1, email, filename, registry, yara.",
      "Lookup combines local events, the IOC database and (optionally) external providers into a verdict + confidence.",
      "Feeds are polled on a schedule (or run on demand) and converted to IOCs.",
    ]],
  ],
  'Architecture' => [
    ['t',['Component','Responsibility'],[
      ['FeedRunner.php','Fetches feeds via an SSRF-guarded request and parses them to IOCs.'],
      ['Enrichment.php + provider clients','Calls reputation providers, caches results, computes a composite score.'],
      ['IOC/Matcher.php','Matches event fields (src_ip, dst_ip, file_hash, user, url, path) against enabled IOCs.'],
      ['core/Ssrf.php','Validates outbound URLs; blocks private/reserved/loopback ranges.'],
    ],[3000,6360]],
  ],
  'Data Flow' => [
    ['n',[
      "A feed (URL + format + schedule) is fetched via the SSRF-guarded client and parsed into IOCs.",
      "IOCs are inserted/updated in the iocs table (deduplicated by tenant + kind + value).",
      "On ingestion, the detection engine calls IOC/Matcher against each event; matches bump hit_count and can drive alerts.",
      "Lookup/enrich queries providers, caches the result, and updates the IOC score/reputation.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "Threat Intel is in the primary navigation.",
      "Use Lookup to investigate a value; use the IOC list to manage indicators; run a feed on demand from its entry.",
    ]],
  ],
  'User Guide' => [
    ['n',[
      "Open Threat Intel and enter a value in Lookup (the type is auto-detected).",
      "Review the verdict (malicious / suspicious / clean), confidence and contributing sources.",
      "Add a confirmed indicator to the IOC database (single or bulk import).",
      "Run a feed on demand to refresh indicators immediately.",
    ]],
  ],
  'Analyst Guide' => [
    ['b',[
      "Use Lookup during triage to check whether an entity is known-bad locally or by external providers.",
      "Add high-fidelity IOCs from confirmed incidents so the engine catches recurrence immediately.",
      "Set sensible confidence/expiry on manual IOCs to avoid stale matches.",
      "Prefer enriching before blocking; a single provider hit is a lead, not proof.",
    ]],
  ],
  'Administrator Guide' => [
    ['b',[
      "Provider API keys (VirusTotal/AbuseIPDB/GreyNoise/etc.) must be configured for enrichment to return external verdicts; missing keys fail gracefully.",
      "Feeds are fetched only through the SSRF guard; do not bypass it.",
      "Global IOCs (tenant_id NULL) apply to all tenants; tenant IOCs apply to one.",
    ]],
  ],
  'Best Practices' => [
    ['b',[
      "Set expiry on time-bound indicators so the IOC set stays current.",
      "Use bulk import for feed-derived indicators; keep manual IOCs high-confidence.",
      "Review feed last_status regularly to catch broken feeds.",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Symptom','Likely cause','Resolution'],[
      ['Enrichment returns nothing external','Provider API keys not configured.','Configure provider credentials; missing keys fail gracefully.'],
      ['Feed import fails','Unreachable URL or blocked by SSRF guard (private/reserved IP).','Verify the URL is public and reachable; check feed format.'],
      ['IOC not matching events','Disabled, expired, or wrong kind/value.','Enable it, check expiry, and confirm the value/kind.'],
    ],[2600,3400,3360]],
  ],
  'Security Considerations' => [
    ['b',[
      "All feed fetches and provider calls pass through core/Ssrf.php, which blocks private/reserved/loopback/link-local addresses.",
      "IOC create/bulk/delete require CSRF; IOC queries are tenant-scoped (global + tenant).",
      "Provider credentials should be stored in configuration, not in code or rules.",
    ]],
  ],
  'Operational Procedures' => [
    ['b',[
      "Schedule feed refresh via the worker; review feed health (last_status, ioc_count).",
      "Periodically prune expired/low-value IOCs.",
    ]],
  ],
  'Common Mistakes' => [
    ['b',[
      "Blocking on a single provider hit without corroboration.",
      "Importing a feed without expiry, accumulating stale indicators.",
      "Assuming enrichment works without provider keys configured.",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["Which feed formats are supported?","STIX2, MISP, CSV, plain and JSON, fetched through the SSRF guard."],
      ["Do I need external API keys?","Yes, for external enrichment verdicts; without them, lookups rely on local data and fail gracefully."],
      ["How are events matched to IOCs?","The engine calls IOC/Matcher on each event across src_ip, dst_ip, file_hash, user, url and path."],
      ["Is the enrichment cache table present?","Enrichment references an enrichment cache; its schema presence is NOT fully VERIFIED from the base schema."],
    ]],
  ],
 ],
],

// ───────────────────────── THREAT HUNTING ─────────────────────────
[
 'name' => 'Threat Hunting',
 'subtitle' => 'Multi-Mode Hunting & Saved Hunt Packs',
 'meta' => [
   ['Primary route', '/hunt'],
   ['UI view', 'views/hunt.php'],
   ['API', 'POST /hunt; GET /hunt/packs; POST /hunt/save, /hunt/{id}/run; DELETE /hunt/{id}'],
   ['Module classes', 'modules/Hunt/HuntEngine.php, Manager.php; data_hunts/builtin/*'],
   ['DB tables', 'events (queried), saved_hunts, iocs, alerts'],
   ['Permissions', 'authenticated; alert.read to save/run'],
 ],
 'sections' => [
  'Overview' => [
    ['p',"Threat Hunting is a unified search interface with six modes: a KQL-lite field:value language, Sigma-rule search, IOC matching, entity timeline reconstruction, ATT&CK technique/tactic search, and entity profiling. Hunts can be saved and curated into reusable packs; the AI Copilot can draft a hunt from natural language (when configured)."],
  ],
  'Architecture' => [
    ['t',['Component','Responsibility'],[
      ['HuntEngine.php','Six search engines: sigmaSearch, iocHunt, timeline, attackHunt, entityHunt, recentEvents.'],
      ['Manager.php','Saved-hunt CRUD plus builtin pack seeding (idempotent).'],
      ['api/v1/hunt.php','KQL-lite parser (allow-listed fields) and dispatch.'],
      ['data_hunts/builtin/*','Curated hunt-pack definitions.'],
    ],[3000,6360]],
    ['note',"The KQL-lite parser restricts queries to an allow-list of columns to prevent column injection; the live-streaming (SSE) endpoint is disabled on this host."],
  ],
  'Data Flow' => [
    ['n',[
      "An analyst submits a hunt (free text/KQL-lite, Sigma YAML, IOCs, entity or technique).",
      "HuntEngine evaluates it against the events table (and iocs/alerts for IOC/ATT&CK modes), tenant-scoped.",
      "Results return as a table; high-value hunts can be saved for reuse.",
      "Builtin packs provide one-click curated hunts for common techniques.",
    ]],
  ],
  'Navigation' => [
    ['b',[
      "Threat Hunting is under Operations in the sidebar.",
      "Pick a hunt mode, choose a time range, and run; use Packs for one-click curated hunts.",
    ]],
  ],
  'User Guide' => [
    ['n',[
      "Open Threat Hunting and select a mode (KQL-lite, Sigma, IOC, timeline, ATT&CK, entity).",
      "Enter your query and time range and run it.",
      "Review results; pivot on entities or export to CSV.",
      "Save a useful hunt, or run a builtin pack for a common technique.",
    ]],
  ],
  'Analyst Guide' => [
    ['b',[
      "During an incident, sweep the environment for the incident IOCs over an extended window.",
      "Hunt the attacker techniques by MITRE ID across other hosts/users to find spread.",
      "Save recurring high-value hunts; convert repeatable findings into detection requests.",
      "Use entity hunt to profile an IP/user/host (summary, categories, related entities).",
    ]],
  ],
  'Administrator Guide' => [
    ['b',[
      "Builtin packs are seeded idempotently; tenant-saved hunts are tenant-scoped.",
      "AI-assisted hunt drafting requires the AI Copilot to be configured (see AI Security).",
      "Large hunts are bounded by a scan cap to protect performance.",
    ]],
  ],
  'Best Practices' => [
    ['b',[
      "Start broad with a pack, then narrow with KQL-lite or technique hunts.",
      "Save and name hunts for repeatability and shift handover.",
      "Widen the time window when chasing dwell time or slow campaigns.",
    ]],
  ],
  'Troubleshooting' => [
    ['t',['Symptom','Likely cause','Resolution'],[
      ['No results','Window too narrow or field name wrong.','Widen the window; use allow-listed field names.'],
      ['Streaming not working','SSE is disabled on this host.','Expected; run the hunt and read the result table.'],
      ['AI hunt unavailable','AI Copilot not configured.','Configure the AI key (see AI Security) or write the query manually.'],
    ],[2600,3400,3360]],
  ],
  'Security Considerations' => [
    ['b',[
      "All hunts are tenant-scoped via Tenant::require().",
      "The KQL-lite parser only allows a fixed set of columns, preventing column injection.",
      "Wildcards are translated to escaped LIKE patterns.",
    ]],
  ],
  'Operational Procedures' => [
    ['b',[
      "Run relevant packs at the start of investigations and after new intel.",
      "Maintain a curated set of saved hunts for the team.",
    ]],
  ],
  'Common Mistakes' => [
    ['b',[
      "Hunting in too narrow a window and missing slow activity.",
      "Using field names that do not exist in the normalised event shape.",
      "Not saving a valuable hunt, forcing colleagues to rebuild it.",
    ]],
  ],
  'FAQ' => [
    ['faq',[
      ["What query languages are supported?","KQL-lite (field:value), Sigma YAML, plus IOC, timeline, ATT&CK and entity modes."],
      ["Can I save hunts?","Yes; saved hunts are tenant-scoped, and builtin packs provide one-click curated hunts."],
      ["Does it stream live results?","No; live streaming is disabled on this host. Results return as a table."],
    ]],
  ],
 ],
],

];
