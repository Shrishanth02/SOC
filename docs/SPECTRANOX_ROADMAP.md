# Spectranox SOC — Competitive Review & Build Roadmap
_Last updated: 2026-06-03_

## 1. What Spectranox already is (verified in code)

Spectranox is **not** a single-purpose tool — it's already a converged platform spanning the five pillars the market splits across SIEM + EDR + SOAR + TIP + UEBA, plus MSSP multi-tenancy:

| Pillar | Status | Evidence |
|---|---|---|
| **SIEM** (collect → detect → alert) | ✅ Core works | `events`, `detections`, `modules/Detection` (Engine/Correlation/Scoring: processEvent, composite, decay, entitiesFromEvent), `core/Sigma.php`, Alerts (createOrCorrelate) |
| **EDR** (endpoint agent + response) | ✅ Real | `agents/endpoint/agent.py` + `install.sh`, `api/v1/agent.php` (heartbeat + batched events), EDR CommandQueue (queue/poll/ack), isolate host, kill process |
| **SOAR** (playbooks/automation) | ✅ Rich | `modules/Playbooks` actions: block/unblock IP, isolate host, kill process, add IOC, open/close case, enrich ip/url/hash, AI summarize/triage, notify email/Slack/Teams/webhook; `triggerForAlert` |
| **TIP** (threat intel) | ✅ Real integrations | `modules/Intel`: VirusTotal, OTX, AbuseIPDB, FeedRunner (scheduled feeds), lookup/ipReport/urlReport/fileReport |
| **UEBA** | ✅ Baselines | `modules/UEBA`: rebuild, score, `ueba_baselines` |
| **Case management** | ✅ | Cases: create/attach alert/add note/add evidence/metrics |
| **Compliance / Reports** | ✅ | binary PDF/XLSX, executiveSummary, complianceEvidence |
| **MSSP multi-tenancy** | ✅ | tenants, Fleet Console, per-client onboarding, RBAC, SSO (Google/MS/Okta), audit_log |
| **Visualization** | ✅ | Dashboard, ATT&CK matrix, Threat Map (geo), Network Graph (live, zoomable, geo), Threat Hunting |
| **AI Copilot** | ⚠️ Scaffolded | `core/AI.php` + `api/v1/ai.php` (summarize/nl_hunt/explain/genrule/triage) — **no ANTHROPIC_API_KEY yet** |
| **Automation backbone** | ✅ | `cron.php` (token) → `cli/worker.php`; CLI suite (migrate/seed/worker/keygen/…) |

**Honest constraint:** runs on Hostinger shared hosting (PHP 8.1 / MySQL, no long-lived processes — SSE disabled). So Spectranox should win on **breadth + affordability + multi-tenant + web-app/SMB focus**, NOT on Splunk-scale big-data ingestion.

## 2. Gaps vs market leaders (Sentinel / CrowdStrike / Splunk / Wazuh / Elastic)

### Biggest gap — DATA INGESTION variety
Today ingestion = web-app sensor + one host agent. Competitors ingest everything. Need:
- Generic **HTTPS log intake** (JSON/NDJSON) + **syslog-over-HTTPS** relay
- Parsers for: Windows Event Log, Linux auth/syslog, Nginx/Apache, firewall/NGFW, DNS, **cloud audit logs** (AWS CloudTrail, Azure AD / M365, GCP), SaaS (Google Workspace, Okta)
- Field normalization (a lightweight ECS-style schema)

### Detection depth
- Ship a **real rule library** (hundreds of Sigma rules, import pipeline) — currently a handful
- **Scheduled analytics rules** (threshold, rare-event, new-entity, impossible-travel)
- **MITRE ATT&CK coverage dashboard** (which techniques we can/can't detect)
- Anomaly/ML beyond UEBA baselines

### Hunting & search
- A **query/filter language** (KQL/SPL-lite) + saved hunts + **scheduled hunts → auto-alert**

### Response & SOAR
- **No-touch auto-response policies** (if severity≥HIGH from IOC → auto-block) with **approval gates**
- More integrations: firewall APIs, AD/Entra disable-user, M365 mailbox quarantine, **ticketing sync (Jira/ServiceNow)**

### Ops / analyst experience
- **SLA timers, escalation, on-call**, alert dedup/suppression/tuning
- **Custom dashboard builder**, MTTD/MTTR KPIs
- **Scheduled & emailed reports**; framework-mapped compliance (ISO 27001 / SOC 2 / PCI / GDPR / NIST CSF) with control coverage %
- **Self-health**: ingestion health, agent health, "silent agent" alerts, license/quota

### Differentiators worth owning (web-app/SMB/MSSP niche)
- **Attack Surface Management**: scan each client's domains for exposure (open ports, expired certs, exposed admin panels, leaked secrets) — natural fit, we already sit on their sites
- **Deception**: honeypot URLs / canary tokens planted via the sensor → instant high-fidelity alerts
- **Evidence export** for legal/ISP subpoena (IP + precise UTC + matched events)
- **Per-tenant branding + billing** (true white-label MSSP)

## 3. Prioritized roadmap

### Tier 0 — Finish what's in-flight (fast, high value, low risk)
1. Wire **AI Copilot** end-to-end (needs API key) — summarize/triage/NL-hunt
2. **Seed detection rule library** + Sigma import (turn the engine into a product)
3. **Seed starter playbooks** beyond the 4 built-ins
4. **Severity-rank audit** — fix every `MAX(severity)` string-sort bug (found one in the graph already) across dashboard/alerts/reports
5. **Evidence export** (subpoena-ready attacker dossier)

### Tier 1 — Credibility (be a "real" SOC)
6. **Universal log ingestion** (HTTPS JSON intake + syslog relay + top parsers + normalization)
7. **Scheduled analytics rules** (threshold / new-entity / impossible-travel / rare-process)
8. **Auto-response policies** + approval workflow
9. **Alert lifecycle**: dedup, suppression, SLA timers, escalation, notification digests
10. **Scheduled/emailed reports** + framework-mapped compliance coverage
11. **Self-health** (ingestion + agent health, silent-agent alerts)

### Tier 2 — Differentiators
12. **Hunting query language** + saved/scheduled hunts
13. **MITRE coverage dashboard**
14. **Attack Surface Management** (per-client external scanning)
15. **Deception / canary tokens**
16. **Ticketing + chatops** (Jira/ServiceNow, Slack/Teams two-way)
17. Anomaly detection (statistical) on top of UEBA

### Tier 3 — Scale & polish
18. Custom dashboard builder · 19. Per-tenant white-label + billing · 20. Mobile/push alerts · 21. Data retention/archival & query performance · 22. Integration marketplace

## 4. Recommended sequence
Do **Tier 0** now (it converts existing scaffolding into shipped value and is mostly low-risk), then **Tier 1 #6 (ingestion)** as the single highest-leverage feature, then pick differentiators from Tier 2 that fit the web-app/MSSP niche (ASM + deception are the standout, defensible bets).
