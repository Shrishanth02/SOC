# Spectranox — Security Coverage Report

**As of:** 2026-06-13. Coverage is computed from production detections, the web-sensor attack vocabulary,
the active threat-intel corpus, and live 30-day activity. All detection logic runs through the single
`Detection\Engine` (Sigma + IOC + YARA + UEBA) — one pipeline for web, API, endpoint, cloud and AI events.

## Framework coverage

| Framework | Surface | Status |
|-----------|---------|--------|
| **OWASP Top 10 (2021)** | `/owasp` — `Detection\Owasp::coverage()` | 8/10 covered live; A02 (Crypto), A04 (Insecure Design) flagged as honest gaps |
| **OWASP API Security Top 10 (2023)** | `/owasp-api` — `Detection\OwaspApi` | API2/API7/API8 covered by real techniques; new sensor signals for BOLA/mass-assignment/JWT/GraphQL; remaining are flagged detection-engineering gaps |
| **OWASP LLM Top 10** | AI-security Sigma packs (`category: llm`) | LLM01 (prompt injection/jailbreak), LLM06 (sensitive disclosure), LLM07 (system-prompt leak), LLM08 (insecure tool use) |
| **MITRE ATT&CK** | `Detection\Coverage` + per-rule technique tags | Endpoint (T1003/T1059/T1218/T1053/T1562/T1070), cloud (T1078.004/T1098/T1562.008/T1530/T1190), identity (T1110/T1078), correlation across 14 kill-chain tactics |
| **MITRE ATLAS** | AI-security packs | T0051 (prompt injection), T0053 (LLM tool abuse), T0054 (jailbreak) |

## Detection layers (all in one engine)
- **Signature/behavioral:** Sigma rules — 40 builtin files, 56 production detections (web, process, cloud, llm, persistence, service, driver, network, authentication).
- **Content:** pure-PHP YARA-lite (webshell, mimikatz, PowerShell cradle, LOLBin, reverse-shell, encoded payloads).
- **IOC:** 46,018 active indicators (abuse.ch Feodo C2, URLhaus, blocklist.de, **1,619 CISA KEV CVEs**), confidence-scored + aged.
- **Statistical/ML (UEBA):** Isolation Forest + DBSCAN peer-outliers + adaptive EWMA baselines + account-takeover / insider scoring.
- **Correlation:** multi-stage attack stories across a 14-tactic kill-chain ordering (named templates + generic progression detector); entity graph; campaign clustering; threat-actor attribution.

## Cross-cutting risk & identity posture
- **Unified entity risk** (`UEBA\EntityRisk.composite_risk`): per user/host/ip blend of behavioral risk + open-alert pressure + ASM exposure + threat-intel hits + attack-chain membership.
- **Zero-Trust identity trust** (`core\TrustScore`): continuous 0-100 trust per identity (MFA + login risk factors + UEBA + privilege) → allow / step-up / deny; privileged accounts held to a stricter bar.
- **Attack surface**: per-asset exposure scoring + TLS certificate inventory (expiry/self-signed) + SAN-derived subdomain discovery.

## Evasion resistance
Web sensor v3.2 normalizes payloads (recursive URL-decode, HTML-entity decode, base64 blob extraction) before
rule matching, so double/triple-encoded and base64-wrapped attacks are caught where the raw view missed them —
verified with zero false positives on benign input.

## Honest gaps (by design / infrastructure)
- OWASP web A02/A04 and several OWASP-API categories: no production detection yet — surfaced explicitly rather than hidden.
- True TLS JA3/JA4 fingerprinting: requires a fronting proxy (PHP `auto_prepend` can't read the ClientHello); proxy-provided hashes are passed through.
- Horizontal scale (OpenSearch cluster, Kafka): app-side adapters present; cluster is Requires VPS/Container Infrastructure.
