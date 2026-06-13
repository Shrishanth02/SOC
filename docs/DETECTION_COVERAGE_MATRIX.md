# Spectranox — Detection Coverage Matrix (Verified)

**Verified:** 2026-06-13 from live DB + detection content. Production detections: **56** across 11 categories;
**43 distinct MITRE ATT&CK techniques**; **46,018 active IOCs** (url 22,612 · ip 21,787 · cve 1,619).
All detections run through one `Detection\Engine` (Sigma + IOC + YARA + UEBA).

## Production detections by category (live)
| Category | Count | Source layer |
|---|---|---|
| process (endpoint) | 17 | Sigma `category:process` |
| cloud | 12 | Sigma `category:cloud` |
| web | 10 | web-sensor + Sigma `category:web` |
| llm (AI security) | 5 | Sigma `category:llm` |
| authentication | 4 | Sigma + sensor stateful |
| network | 3 | Sigma |
| persistence / service / wmi / driver | 4 | Sigma (Windows) |
| linux (product-scoped) | 1 | Sigma `product:linux` |

## MITRE ATT&CK coverage (43 techniques, by tactic)
- **Initial Access:** T1190, T1566.001, T1078, T1078.004
- **Execution:** T1059, T1059.001, T1059.004, T1059.007, T1047, T1609
- **Persistence:** T1547.001, T1543.003, T1546.003, T1136.003, T1053, T1053.005, T1098, T1505.003
- **Priv-Esc:** T1548.001, T1548.003, T1068
- **Defense Evasion:** T1562.001, T1562.008, T1070.001, T1027, T1014, T1218, T1218.005, T1218.010, T1218.011
- **Credential Access:** T1110, T1003.001, T1003.002, T1003.003, T1552
- **Discovery:** T1592, T1595, T1046, T1083
- **Lateral Movement:** T1021.002, T1610
- **Collection/Exfil:** T1530, T1048.003, T1567
- **C2:** T1090.003, T1071
- **Impact:** T1490, T1498, T1499
> Correlation (`KillChain`) sequences these across a **14-tactic** kill-chain ordering (named templates + generic progression detector).

## OWASP Top 10 (2021) — `Detection\Owasp`, live `/owasp` = 8/10
| ID | Category | Covered |
|---|---|---|
| A01 Broken Access Control | ✅ | path/recon/redirect actions |
| A02 Cryptographic Failures | ⚠ gap | flagged honestly (no prod rule) |
| A03 Injection | ✅ | sqli/xss/cmd/ldap/ssti/nosql |
| A04 Insecure Design | ⚠ gap | flagged honestly |
| A05 Security Misconfiguration | ✅ | recon.config/dotgit/header/xxe |
| A06 Vulnerable Components | ✅ | cve.* + KEV IOCs |
| A07 Auth Failures | ✅ | auth.brute/cred-stuffing/default |
| A08 Integrity Failures | ✅ | deser/upload/shell |
| A09 Logging/Monitoring | ✅ | recon/bot + T1562/T1070 |
| A10 SSRF | ✅ | ssrf.* |

## OWASP API Security Top 10 (2023) — `Detection\OwaspApi`, `/owasp-api`
| ID | Category | Signal | Status |
|---|---|---|---|
| API1 BOLA | `api.bola_enum` (sensor stateful) | observed, no prod rule | ⚠ active-gap capable |
| API2 Broken Auth | auth.*/`api.jwt_alg_confusion`/T1110/T1078 | ✅ covered |
| API3 Property-Level Authz | `api.mass_assignment`/proto_pollute/T1068 | ✅ signal |
| API4 Resource Consumption | `abuse.dos`/`api.graphql_batch`/T1499 | ✅ signal |
| API5 Function-Level Authz | recon.admin/dev_panel | ✅ signal |
| API6 Business Flows | bot.* | ⚠ gap |
| API7 SSRF | ssrf.*/T1190 | ✅ covered |
| API8 Misconfiguration | recon/header/xxe/cve | ✅ covered |
| API9 Inventory Mgmt | `api.graphql_introspection` | ✅ signal |
| API10 Unsafe Consumption | deser.*/code.serialized | ✅ signal |
> Classic injection is intentionally excluded from the API matrix (not an API-2023 category).

## AI Security (OWASP LLM Top 10 + MITRE ATLAS) — `category:llm`, 5 detections
| Rule | OWASP LLM | ATLAS/ATT&CK |
|---|---|---|
| `llm_prompt_injection` | LLM01 | ATLAS T0051 / T1190 |
| `llm_jailbreak` | LLM01 | ATLAS T0054 / T1562 |
| `llm_system_prompt_leak` | LLM07 | T1592 |
| `llm_sensitive_disclosure` | LLM06 | T1552 |
| `llm_insecure_tool_use` | LLM08 | ATLAS T0053 / T1059 |
> Ingest via `POST /api/v1/integrations` vendor `llm_app` (category `llm`).

## Cloud coverage — 9 detections (`category:cloud`)
AWS: root-account usage (T1078.004), console-login-without-MFA, IAM priv-esc (T1098), logging/GuardDuty disabled
(T1562.008), S3 public exposure (T1530), security-group open to 0.0.0.0/0 (T1190). GCP: IAM owner/editor grant
(T1098). Azure: risky/legacy sign-in (T1078.004). Kubernetes: pod exec/attach (T1609/T1610). Ingest: CloudTrail/
Azure/GCP/M365/**k8s_audit** via `Integrations\Normalizer`.

## Endpoint coverage — 17 `process` detections + YARA content
LSASS dump (T1003.001), registry-hive/NTDS dump (T1003.002/.003), psexec lateral (T1021.002), office-macro child
(T1566.001), encoded PowerShell (T1059.001), LOLBin proxy exec (T1218.*/T1047), scheduled-task persistence
(T1053.005), defense-evasion/disable-tools/clear-logs (T1562.001/T1070.001), shadow-copy ransomware (T1490),
Linux reverse shell (T1059.004), service/driver/WMI persistence. YARA: webshell, mimikatz, PowerShell cradle,
certutil/bitsadmin LOLBin, reverse-shell, encoded payloads.
