# Competitor Analysis — Spectranox vs. Enterprise Platforms

_Spectranox · 2026-06-13_

Goal: not to clone, but to combine the **strongest practical capabilities** of leading
platforms into one unified, shared-hosting-capable, MSSP-native product. This maps each
competitor's signature strength to the Spectranox module that delivers (or will deliver) it.

| Platform | Signature strength | Spectranox equivalent | Status |
|---|---|---|---|
| **Microsoft Sentinel** | Cloud SIEM + KQL hunting + analytics rules | `Search` + `HuntEngine` (KQL) + `Detection/Engine` | 🟡 upgrade |
| **Splunk ES** | Notable events, risk-based alerting, correlation searches | `Alerts` + `Scoring`/`RiskEngine` + `Correlation` | 🟡 upgrade |
| **Google Chronicle** | Petabyte search, UDM, entity context | `Search`/OpenSearch + `EntityGraph` | 🟡 (VPS scale) |
| **IBM QRadar** | Offense chaining, flow correlation | `Correlation` + `KillChain` (`attack_chains`) | 🟡 activate |
| **Elastic Security** | Detection-as-code, EQL, ML jobs | `Sigma` + `RuleTester` + UEBA ML (Task 5) | 🟡 upgrade |
| **CrowdStrike Falcon** | EDR, process trees, LOLBin/Mimikatz | `EDR` + `agents/endpoint` (Task 8) | 🟡 expand |
| **SentinelOne** | Behavioral AI, storyline | `UEBA` + `KillChain` attack-stories | 🟡 upgrade |
| **Cortex XDR** | Cross-source analytics, causality | `Detection/Engine` multi-layer + `EntityGraph` | 🟡 upgrade |
| **Cortex XSOAR** | Playbooks, case mgmt, approvals | `Playbooks/Engine` + `Cases` (Task 10) | 🟡 expand |
| **Defender XDR** | Identity + endpoint + cloud fusion | `UEBA` + `EDR` + Cloud (Task 9) + Zero-Trust (15) | 🟡/🔴 |
| **Wiz / Prisma Cloud** | CSPM/CIEM, attack paths | Cloud Security (Task 9) + ASM attack-path (Task 12) | 🔴 build |
| **Tenable / Qualys / Rapid7** | Vuln mgmt, exposure | `ASM` + `vulnerabilities` table | 🟡 upgrade |
| **Exabeam** | UEBA, smart timelines, risk | `UEBA` + Risk Engine (Task 13) | 🟡 upgrade |
| **Recorded Future / ThreatConnect / Mandiant** | Threat intel, attribution, feeds | `Intel` + `ThreatActorTracker` + TI feeds (Task 7) | 🟡 expand |

## Where Spectranox already differentiates
- **MSSP-native multi-tenancy** from day one (per-tenant isolation, branding, fleet, operator/client separation) — most competitors bolt this on.
- **Drop-in PHP web sensor** (no agent, `auto_prepend`/include) — instant WAF + telemetry for any PHP site; unusual in this class.
- **Shared-hosting capable** (self-budgeted cron workers, DB queue, OpenSearch-optional) with a clean **VPS scale path**.
- **HMAC-chained audit**, Argon2id, WebAuthn, JWT key rotation — strong security baseline already verified (`SECURITY_TEST_REPORT.md`).

## Honest positioning
Spectranox is a **unified SMB/MSSP-focused SOC/XDR** — it won't match a hyperscaler's petabyte ML, but it combines SIEM+XDR+UEBA+SOAR+TI+ASM+Compliance in **one integrated, affordable, multi-tenant** platform. The upgrade closes the gaps in API-security, cloud, AI-security, zero-trust, and ML-UEBA where it's currently thin (see `GAP_ANALYSIS.md`).

## Capability coverage (target after upgrade)
SIEM ✅ · XDR ✅ · UEBA ✅ · SOAR ✅ · TIP ✅ · ASM ✅ · Compliance ✅ · Threat Hunting ✅ ·
Identity/Zero-Trust 🟡→✅ · Cloud Security 🔴→🟡 · AI Security 🔴→✅ · Risk Analytics 🟡→✅ · MSSP ✅
