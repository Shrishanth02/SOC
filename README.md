# Spectranox — Unified SOC Platform

**Enterprise SIEM + XDR + EDR + SOAR + Threat Intelligence + UEBA + ASM +
AI-assisted security operations** in a single, dependency-light PHP/MySQL stack.
Multi-tenant and MSSP-ready, with an optional path to OpenSearch + Redis/Kafka
for internet-scale volume.

> Built to compete with upper-mid-market SIEM/XDR (Sentinel, Elastic Security,
> QRadar, Cortex XDR) while remaining deployable on a single host. See
> [ROADMAP_STATUS.md](ROADMAP_STATUS.md) for feature completion.

---

## Table of contents
1. [Project overview](#1-project-overview) · 2. [Key features](#2-key-features) ·
3. [Architecture](#3-architecture-overview) · 4. [Technology stack](#4-technology-stack) ·
5. [Installation](#5-installation) · 6. [Docker deployment](#6-docker-deployment) ·
7. [Production deployment](#7-production-deployment) · 8. [Configuration](#8-configuration) ·
9. [Multi-tenant / MSSP](#9-multi-tenant--mssp-setup) · 10. [Agent installation](#10-agent-installation) ·
11. [API usage](#11-api-usage-examples) · 12. [Detection engine](#12-detection-engine) ·
13. [SOAR](#13-soar) · 14. [Threat intelligence](#14-threat-intelligence) ·
15. [UEBA](#15-ueba) · 16. [AI Copilot](#16-ai-copilot) · 17. [Security features](#17-security-features) ·
18. [Diagrams](#18-diagrams) · 19. [Troubleshooting](#19-troubleshooting) · 20. [FAQ](#20-faq) ·
21. [Contributing](#21-contribution-guidelines) · 22. [License](#22-licensing) ·
23. [Version](#23-version-information) · 24. [Changelog](#24-changelog)

---

## 1. Project overview

Spectranox unifies the SOC tool-chain — log/event ingestion and search,
signature + behavioral detection, multi-stage correlation, endpoint telemetry
and response, threat intel, automated response playbooks, case management,
attack-surface management, dashboards, and compliance reporting — behind one
multi-tenant application. It runs on commodity PHP/MySQL hosting and scales out
to OpenSearch + a worker cluster when volume demands.

## 2. Key features

| Domain | Highlights |
|--------|-----------|
| **SIEM** | HTTP/agent ingestion, ECS-lite normalization, Sigma rule engine, KQL-lite + advanced hunting, real-time stream |
| **Detection 2.0** | rule versioning, simulation (shadow) mode, regression testing, dependency gating, performance scoring, ATT&CK coverage |
| **Correlation 2.0** | kill-chain attack stories, entity relationship graph, campaign detection, threat-actor tracking |
| **UEBA 2.0** | Isolation Forest + DBSCAN + EWMA, account-takeover + insider-threat detectors, peer-group outliers |
| **XDR / EDR** | cross-platform agent (Sysmon/ETW, auditd/eBPF, registry/service/driver/WMI), isolate/kill/quarantine response |
| **Threat Intel** | AbuseIPDB/VT/OTX/GreyNoise/CIRCL/MISP/OpenCTI, STIX 2.x + TAXII 2.1, enrichment + aging + scoring |
| **SOAR** | visual playbook builder, block-IP/disable-user/isolate/quarantine/ticket actions, Jira + ServiceNow |
| **Cases** | lifecycle + SLA, timeline reconstruction, per-case ATT&CK mapping, case linking, evidence |
| **ASM** | vulnerability inventory, exposure scoring, attack-surface graph, Nmap/Shodan/Censys |
| **Dashboards** | Executive / SOC / Threat / Compliance / MSSP, 1-second live refresh, ATT&CK heatmap |
| **Integrations** | unified ingestion for AWS/Azure/GCP/M365/Defender/CrowdStrike/Okta/Duo/Palo Alto/Fortinet/Check Point/Cisco |
| **MSSP** | tenant isolation + RBAC, branding, quotas, billing, usage metering |
| **Auth** | Argon2id, TOTP MFA, WebAuthn/passkeys, risk-based auth, session registry, JWT key rotation |
| **Compliance** | ISO 27001 / SOC 2 / PCI DSS / HIPAA / NIST CSF reporting engine, signed audit chain |
| **Scale** | DB/Redis-Streams/Kafka queue, worker clusters, OpenSearch data lake |

Per-area documentation lives in [`docs/`](docs/) (indexed in §18).

## 3. Architecture overview

```
                    ┌──────────────────────────────────────────────┐
   Agents / APIs ──▶│  Ingestion  /api/v1/{events,agent,integrations}│
   Vendor logs      │   → Normalizer (ECS-lite) → events            │
                    └───────────────┬──────────────────────────────┘
                                    ▼
   ┌──────────────┐   ┌──────────────────────────┐   ┌───────────────┐
   │  Detection   │──▶│ Correlation / UEBA / IOC │──▶│ Alerts /Cases │
   │ (Sigma 2.0)  │   │  (kill-chain, ML, intel) │   │  + SOAR       │
   └──────────────┘   └──────────────────────────┘   └───────────────┘
        │                       │                            │
        ▼                       ▼                            ▼
   MySQL (source of truth: config/users/cases/detections/audit)
   OpenSearch (optional: events/logs/telemetry — Task 5)
   Queue (db | Redis Streams | Kafka) + worker cluster (Task 17)
```

- **Front controller** `index.php` → `config/routes.php` → `views/` or `api/v1/`.
- **Core** (`core/`, `Spectranox\Core\*`): DB (prepared-only), Auth, Crypto,
  Audit (HMAC chain), Tenant scope, Sigma, Queue, SSRF, OpenSearch, WebAuthn.
- **Modules** (`modules/`, `Spectranox\Modules\*`): Detection, UEBA, Intel,
  Playbooks, Cases, ASM, Integrations, Compliance, MSSP, Search, Dashboard.
- **Workers**: `cli/worker.php` (cron, every minute) + `cli/queue_worker.php`
  (cluster). Tenant-scoped, server-side enforced; never trusts query strings.

## 4. Technology stack

- PHP 8.1+ (runs on 8.5) — **no framework**, clean PSR-4 core, **zero
  third-party Composer packages** (minimal supply-chain surface).
- MySQL 8 / MariaDB 10.5+.
- Tailwind CSS (locally compiled, no CDN) + Alpine.js + native EventSource.
- Optional: OpenSearch (data lake), Redis (queue/cache/rate-limit), APCu.
- Python 3.9+ endpoint agent (`psutil`, `requests`).
- Required PHP extensions: `pdo_mysql, json, openssl, mbstring, curl, hash,
  fileinfo` (verified by `php cli/security_scan.php`).

## 5. Installation

```bash
# 1. Configure
cp .env.example .env
php cli/keygen.php                 # writes APP_KEY + JWT_SECRET into .env
#    edit .env: DB_*, APP_URL, mail/intel keys as needed

# 2. Create database + load base schema
mysql -u root -p -e "CREATE DATABASE spectranox CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
mysql -u root -p spectranox < schema.sql

# 3. Apply numbered migrations (0001–0009; idempotent)
php cli/migrate.php

# 4. Seed default tenant, admin user, built-in detections
php cli/seed.php                   # prints the one-time admin password

# 5. Cron worker (every minute)
* * * * * cd /var/www/spectranox && /usr/bin/php cli/worker.php >> storage/logs/worker.log 2>&1

# 6. Point your web server at this directory and open https://your-host/
php cli/smoke_test.php             # end-to-end environment check
```

See [docs/INSTALL.md](docs/INSTALL.md) and
[DATABASE_MIGRATION_SUMMARY.md](DATABASE_MIGRATION_SUMMARY.md).

## 6. Docker deployment

```bash
docker compose up -d                              # app + MySQL → http://localhost:8080
docker compose --profile datalake up -d           # + OpenSearch + Dashboards (Task 5)
docker compose --profile scale up -d --scale queue-worker=4   # + Redis + worker cluster (Task 17)
```

The `datalake` and `scale` profiles are optional and **Require VPS/Container
Infrastructure**. The base stack runs anywhere.

## 7. Production deployment

- Terminate TLS at the web server; keep `ENFORCE_HTTPS=true`, `ENABLE_HSTS=true`.
- Run PHP-FPM behind Nginx/Apache; document root = repo root, deny `storage/`.
- Set strong `APP_KEY`/`JWT_SECRET` (via `cli/keygen.php`); rotate JWT keys with
  `JwtKeys::rotate()`.
- Schedule the cron worker; add `queue_worker` replicas for scale.
- Run `php cli/security_scan.php` in CI (secrets + dependency + supply-chain).
- Hostinger / shared-hosting notes: [docs/HOSTINGER.md](docs/HOSTINGER.md).
- Validation playbook: [DEPLOYMENT_TEST_PLAN.md](DEPLOYMENT_TEST_PLAN.md).

## 8. Configuration

All configuration is environment-based (`.env`; see `.env.example` for the full
annotated list). Key groups:

| Group | Vars |
|-------|------|
| App | `APP_ENV`, `APP_URL`, `APP_KEY`, `APP_TIMEZONE` |
| Database | `DB_HOST/PORT/NAME/USER/PASSWORD` |
| Auth | `JWT_SECRET`, `JWT_TTL`, `JWT_REFRESH_TTL`, `JWT_KEY_ROTATION`, `MAX_CONCURRENT_SESSIONS`, `SESSION_*` |
| Search | `SEARCH_DRIVER`, `OPENSEARCH_*` |
| Queue | `QUEUE_DRIVER`, `QUEUE_BUDGET_SECONDS`, `REDIS_*` |
| Intel | `ABUSEIPDB_API_KEY`, `VIRUSTOTAL_API_KEY`, `OTX_API_KEY`, `GREYNOISE_API_KEY` |
| ASM | `SHODAN_API_KEY`, `CENSYS_API_ID/SECRET` |
| AI | `ANTHROPIC_API_KEY`, `AI_REDACT_PII`, `AI_DAILY_BUDGET_USD` |
| Security | `ENFORCE_HTTPS`, `ENABLE_HSTS`, `RETENTION_*` |

## 9. Multi-tenant / MSSP setup

Every table except `tenants`/`system_settings` is tenant-scoped; scope is held
server-side (`core/Tenant.php`) and never read from the query string. MSSP
operators get per-tenant **branding** (name/color/logo, applied live),
**quotas** (events/day, users, assets — enforced at ingestion), **billing**,
and **usage metering**, plus an MSSP rollup dashboard. See [docs/archive/MSSP.md](docs/archive/MSSP.md).

## 10. Agent installation

```bash
pip install psutil requests
export SPECTRA_SOC_URL=https://your-soc   SPECTRA_API_KEY=<prefix>.<secret>
python3 agents/endpoint/agent.py          # run under systemd / a Windows service
```
Windows: install Sysmon with `agents/endpoint/sysmon-config.xml` and enable
PowerShell script-block logging. Linux: enable `auditd` (and `bpftrace` for
eBPF). Full guide: [docs/archive/ENDPOINT-AGENT.md](docs/archive/ENDPOINT-AGENT.md).

## 11. API usage examples

```bash
# Ingest an event (API key)
curl -X POST https://soc/api/v1/events -H "X-API-Key: <prefix.secret>" \
  -H 'Content-Type: application/json' \
  -d '{"category":"authentication","action":"login_failed","src_ip":"1.2.3.4","severity":"MEDIUM"}'

# Ingest a vendor record via the unified framework
curl -X POST https://soc/api/v1/integrations/ingest -H "X-API-Key: <prefix.secret>" \
  -d '{"vendor":"okta","records":[{"published":"…","eventType":"user.session.start","actor":{"alternateId":"a@b.c"},"outcome":{"result":"FAILURE"}}]}'

# Threat intel enrichment (session auth)
curl -X POST https://soc/api/v1/intel/enrich -d '{"value":"1.2.3.4"}'

# Advanced hunt (Sigma mode)
curl -X POST https://soc/api/v1/hunt -d '{"mode":"sigma","rule":"<YAML>"}'
```
Full reference: [docs/API.md](docs/API.md).

## 12. Detection engine

Sigma-compatible rules with versioning, **shadow/simulation** mode, a regression
testing framework, dependency gating, performance scoring, and an ATT&CK
coverage dashboard (`/detections/coverage`). See
[docs/archive/DETECTION-ENGINE.md](docs/archive/DETECTION-ENGINE.md). Correlation 2.0
(kill-chain stories, entity graph, campaigns, actors) is documented in
[docs/archive/CORRELATION-ENGINE.md](docs/archive/CORRELATION-ENGINE.md).

## 13. SOAR

Drag-free **visual playbook builder** (`/playbooks`) over a DAG engine, with
response actions (block IP, disable user, isolate endpoint, kill process,
quarantine file), ticketing (Jira/ServiceNow), and notifications
(Slack/Teams/email/webhook). See [docs/archive/SOAR.md](docs/archive/SOAR.md).

## 14. Threat intelligence

Multi-source enrichment + reputation aggregation, IOC aging/scoring, STIX 2.x
parser, TAXII 2.1 client, MISP/OpenCTI/GreyNoise/CIRCL connectors. See
[docs/archive/THREAT-INTEL.md](docs/archive/THREAT-INTEL.md).

## 15. UEBA

Pure-PHP Isolation Forest, DBSCAN, and EWMA models; adaptive per-entity risk;
account-takeover + insider-threat detectors; peer-group outliers (`/ueba`). See
[docs/archive/UEBA.md](docs/archive/UEBA.md).

## 16. AI Copilot

Optional Claude-powered alert summarization, NL→hunt query, rule generation, and
triage, with a PII redactor before any cloud call and per-tenant daily budget
enforcement (`core/AI.php`). Set `ANTHROPIC_API_KEY` to enable.

## 17. Security features

Argon2id passwords, TOTP MFA, **WebAuthn/passkeys**, risk-based auth
(GeoIP/impossible-travel), server-side session registry with hijack detection,
refresh-token rotation, JWT key rotation; CSP/HSTS/XFO/secure cookies, CSRF
double-submit, prepared-statements-only DB, **SSRF protection**, secret
detection + dependency/supply-chain audit (`php cli/security_scan.php`), and an
OWASP Top 10 attestation. See [docs/archive/SECURITY-AUTH.md](docs/archive/SECURITY-AUTH.md) and
[docs/archive/SECURITY-HARDENING.md](docs/archive/SECURITY-HARDENING.md).

## 18. Diagrams

ASCII architecture above; the ATT&CK coverage matrix (`/detections/coverage`),
attack-surface graph (`/attack-surface`), entity graph (`/correlation`), and
threat map (`/geomap`) render live in-app.

> **Canonical documentation:** the authoritative per-module guides are the 26 Word
> documents in [`docs/modules/`](docs/modules/) (Overview, Architecture, Data Flow,
> Navigation, User/Analyst/Administrator guides, Best Practices, Troubleshooting,
> Security, Operations, Common Mistakes, FAQ). See
> [`docs/FINAL_DOCUMENTATION_INVENTORY.md`](docs/FINAL_DOCUMENTATION_INVENTORY.md)
> for the complete map. The per-area notes below are historical design records
> retained under [`docs/archive/`](docs/archive/).

Full per-area design notes (archived):

| Area | Doc |
|------|-----|
| Auth & sessions | [SECURITY-AUTH.md](docs/archive/SECURITY-AUTH.md) |
| Detection engine | [DETECTION-ENGINE.md](docs/archive/DETECTION-ENGINE.md) |
| Correlation | [CORRELATION-ENGINE.md](docs/archive/CORRELATION-ENGINE.md) |
| UEBA | [UEBA.md](docs/archive/UEBA.md) |
| Data lake | [DATA-LAKE.md](docs/archive/DATA-LAKE.md) |
| Endpoint agent | [ENDPOINT-AGENT.md](docs/archive/ENDPOINT-AGENT.md) |
| Threat intel | [THREAT-INTEL.md](docs/archive/THREAT-INTEL.md) |
| Threat hunting | [THREAT-HUNTING.md](docs/archive/THREAT-HUNTING.md) |
| SOAR | [SOAR.md](docs/archive/SOAR.md) |
| Case management | [CASE-MANAGEMENT.md](docs/archive/CASE-MANAGEMENT.md) |
| ASM | [ASSET-ASM.md](docs/archive/ASSET-ASM.md) |
| Dashboards | [DASHBOARDS.md](docs/archive/DASHBOARDS.md) |
| MSSP | [MSSP.md](docs/archive/MSSP.md) |
| Integrations | [INTEGRATIONS.md](docs/archive/INTEGRATIONS.md) |
| Security hardening | [SECURITY-HARDENING.md](docs/archive/SECURITY-HARDENING.md) |
| Performance & scale | [PERFORMANCE-SCALE.md](docs/archive/PERFORMANCE-SCALE.md) |
| Compliance | [COMPLIANCE.md](docs/archive/COMPLIANCE.md) |
| Migrations | [DATABASE_MIGRATION_SUMMARY.md](DATABASE_MIGRATION_SUMMARY.md) |
| Deploy/validate | [DEPLOYMENT_TEST_PLAN.md](DEPLOYMENT_TEST_PLAN.md) |
| Upgrade guide | [UPGRADING.md](docs/UPGRADING.md) |
| Install | [INSTALL.md](docs/INSTALL.md) · API: [API.md](docs/API.md) |

## 19. Troubleshooting

- **`service_unavailable` / 503** — DB unreachable; check `DB_*`, run `php cli/smoke_test.php`.
- **Migrations show `FAIL`** — read the printed error; additive re-runs are safe (idempotent).
- **Passkeys fail origin check** — `APP_URL` must exactly match the browsed origin (HTTPS).
- **No GeoIP / risk scores** — outbound HTTPS blocked; impossible-travel degrades to "unknown" (fails open).
- **Sigma rule errors** — ensure `ext-mbstring` is installed (the matcher uses it).
- **Quota 429 on ingest** — tenant `events_day` quota hit; raise via `/api/v1/mssp/quotas`.

## 20. FAQ

- **Does it require external services?** No. MySQL + PHP is enough; OpenSearch,
  Redis, Kafka are optional scale-out (`Require VPS/Container Infrastructure`).
- **How big can it go?** Single-host handles small/mid volume; switch
  `SEARCH_DRIVER=opensearch` + `QUEUE_DRIVER=redis|kafka` and add workers for
  10M–50M+ events/day (see [PERFORMANCE-SCALE.md](docs/archive/PERFORMANCE-SCALE.md)).
- **Any third-party dependencies?** Zero Composer packages; only standard PHP
  extensions.

## 21. Contribution guidelines

- Match the existing PSR-4 core conventions (prepared-only DB, tenant scoping,
  guarded reads for additive columns).
- Every feature: production code (no placeholders), an additive migration if
  schema changes, tests in `tests/` (run `php tests/run.php`), and a doc.
- Run `php cli/security_scan.php` and `php -l` before submitting.

## 22. Licensing

Proprietary. © Spectranox 2026. All rights reserved.

## 23. Version information

- Platform: roadmap build, 2026-06-11 (Tasks 1–18 application-side complete; see
  [ROADMAP_STATUS.md](ROADMAP_STATUS.md), ~93%).
- Endpoint agent: 2.1.0. PHP ≥ 8.1. Schema: base + migrations `0001`–`0009`.
- Tests: `php tests/run.php` (70 passing, 303 assertions at this build).

## 24. Changelog

See [CHANGELOG.md](CHANGELOG.md) for the full per-task record.
