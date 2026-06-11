# Spectranox — Unified SOC Platform

Enterprise-grade SIEM + EDR + SOAR + Threat Intel + UEBA + AI-assisted security operations in a single deployable PHP/MySQL stack.

## Stack

- PHP 8.1+ (no framework — clean PSR-4 core)
- MySQL 8 / MariaDB 10.5+
- Tailwind CSS (locally compiled, no CDN)
- Alpine.js for interactivity, native EventSource for real-time
- Optional: Redis (rate-limit), APCu (cache)
- Python 3.9+ endpoint agent

## Quick start (5 minutes)

```bash
# 1. Configure
cp .env.example .env
php cli/keygen.php       # writes APP_KEY and JWT_SECRET into .env

# 2. Create database + load schema
mysql -u root -p -e "CREATE DATABASE spectranox CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;"
mysql -u root -p spectranox < schema.sql

# 3. Seed default tenant, admin user, built-in detections
php cli/seed.php

# 4. Run scheduled worker (cron every minute)
* * * * * cd /var/www/spectranox && /usr/bin/php cli/worker.php >> storage/logs/worker.log 2>&1

# 5. Point Apache/Nginx vhost at this directory and visit https://your-host/
```

Default seeded admin: `admin@spectranox.local` / displayed once on seed.

## Project layout

```
.
├── index.php                  Front controller
├── .env / .env.example        Environment config (never commit .env)
├── .htaccess                  Apache rewrite + security headers
├── schema.sql                 MySQL schema
├── composer.json              PSR-4 autoload
├── config/
│   ├── bootstrap.php          Env, autoload, session, headers
│   └── routes.php             Route map
├── core/                      Spectranox\Core\* — framework primitives
│   ├── DB.php                 PDO singleton, prepared-only
│   ├── Auth.php               Login, MFA, RBAC, JWT
│   ├── Csrf.php
│   ├── Crypto.php             AES-256-GCM, Argon2id
│   ├── Logger.php             Structured JSON logger
│   ├── Validator.php
│   ├── RateLimit.php
│   ├── Audit.php              Append-only signed audit log
│   ├── Tenant.php             Multi-tenant scope enforcement
│   ├── Mail.php               SMTP via socket
│   ├── Webhook.php            Slack/Teams/generic
│   ├── AI.php                 Claude API with PII redact
│   ├── Sigma.php              Sigma rule parser + evaluator
│   ├── Ulid.php
│   └── Http/Router.php, Request.php, Response.php, View.php
├── modules/                   Spectranox\Modules\* — business logic
│   ├── Detection/Engine.php
│   ├── Detection/Correlation.php
│   ├── Detection/Scoring.php
│   ├── Alerts/Manager.php
│   ├── Cases/Manager.php
│   ├── IOC/Matcher.php
│   ├── Intel/AbuseIPDB.php
│   ├── Intel/VirusTotal.php
│   ├── Intel/OTX.php
│   ├── Intel/FeedRunner.php
│   ├── Playbooks/Engine.php
│   ├── Playbooks/Actions.php
│   ├── UEBA/Baseline.php
│   ├── UEBA/Anomaly.php
│   ├── Reports/Generator.php
│   ├── Assets/Manager.php
│   └── EDR/CommandQueue.php
├── api/v1/                    REST endpoints
├── views/                     PHP templates
├── public/assets/             css, js, img
├── agents/
│   ├── spectranox_sensor.php  Web-app sensor (auto_prepend_file)
│   └── endpoint/agent.py      Cross-platform endpoint agent
├── detections/builtin/*.yml   Sigma-format rules shipped by default
├── playbooks/builtin/*.yml    Default playbooks
├── cli/                       migrate, seed, worker, keygen
└── storage/                   logs, sessions, exports, evidence, cache
```

## Capabilities matrix

| Domain | Capability | Status |
|---|---|---|
| SIEM | HTTP ingest, normalization, ECS-lite schema | ✓ |
| SIEM | Sigma rule engine (logsource + detection + condition) | ✓ |
| SIEM | Correlation (multi-stage, time-windowed) | ✓ |
| SIEM | IOC matching (IP/domain/hash/URL) | ✓ |
| SIEM | Search / threat hunt (KQL-lite) | ✓ |
| SIEM | Real-time stream (SSE) | ✓ |
| EDR | Endpoint agent (Python, cross-platform) | ✓ |
| EDR | Process / network / file / persistence telemetry | ✓ |
| EDR | Response actions: isolate, kill, quarantine, collect | ✓ |
| EDR | MITRE ATT&CK mapping | ✓ |
| EDR | Windows Sysmon / Security / PowerShell / driver / WMI collectors | ✓ |
| EDR | Linux auditd / privilege-escalation / eBPF collectors | ✓ |
| SOAR | Playbook DAG engine | ✓ |
| SOAR | Built-in actions (block_ip, email, slack, isolate_host, ai_summarize, enrich) | ✓ |
| SOAR | Visual playbook builder (action palette, step config, reorder) | ✓ |
| SOAR | Response: isolate endpoint, kill process, quarantine file, disable user | ✓ |
| SOAR | Ticketing: Jira + ServiceNow connectors | ✓ |
| SOAR | Triggered automatically from alerts | ✓ |
| TI | AbuseIPDB / VirusTotal / OTX / GreyNoise / CIRCL integration | ✓ |
| TI | MISP + OpenCTI connectors, STIX 2.x parser, TAXII 2.1 client | ✓ |
| TI | Feed runner (STIX2 / CSV / plain / MISP / TAXII / OpenCTI) | ✓ |
| TI | IOC enrichment, reputation aggregation, aging + scoring | ✓ |
| UEBA | Rolling baseline (mean/stddev) per entity+feature | ✓ |
| UEBA | Z-score anomaly detection | ✓ |
| AI | Alert summarization, NL hunt, rule generation, explain | ✓ |
| AI | PII redactor before cloud LLM call | ✓ |
| AI | Per-tenant daily budget enforcement | ✓ |
| Cases | Lifecycle states, SLA, notes, evidence, alert linking | ✓ |
| Auth | Argon2id passwords, TOTP MFA, RBAC, JWT for API | ✓ |
| Auth | WebAuthn / passkeys (ES256/RS256 verification) | ✓ |
| Auth | Risk-based auth: GeoIP anomaly + impossible-travel step-up/deny | ✓ |
| Auth | Server-side session registry: concurrent-session control + revocation | ✓ |
| Auth | Session hijack detection (device-fingerprint + IP binding) | ✓ |
| Auth | Refresh-token rotation with reuse detection | ✓ |
| Auth | JWT signing-key rotation (kid-based, env fallback) | ✓ |
| ASM | Vulnerability inventory, exposure scoring, attack-surface graph | ✓ |
| ASM | Nmap / Shodan / Censys connectors, external surface monitoring | ✓ |
| Integrations | Unified ingestion: AWS/Azure/GCP/M365/Defender/CrowdStrike/Okta/Duo/Palo Alto/Fortinet/Check Point/Cisco | ✓ |
| MSSP | Per-tenant branding, quotas + enforcement, billing, usage metering | ✓ |
| Multi-tenant | Server-side scope enforcement, per-tenant data + settings | ✓ |
| Audit | Append-only signed audit log of every privileged action | ✓ |
| Compliance | Exports for SOC2/ISO/GDPR/HIPAA/PCI evidence | ✓ |

## Cron

A single cron entry runs every minute and triggers all scheduled work:

```
* * * * * cd /var/www/spectranox && php cli/worker.php
```

The worker dispatches:
- Detection engine (evaluate new events against rules)
- Correlation engine (multi-stage rules)
- UEBA baseline rebuild (hourly)
- Threat intel feed refresh (per-feed interval)
- Notification queue flush
- Playbook step executor
- Retention enforcement (daily)

## Scaling to enterprise (next steps)

The codebase is shaped so you can lift-and-shift heavy components without rewriting:

| Today | Tomorrow |
|---|---|
| MySQL events table | OpenSearch (drop-in via `Modules\Search` adapter) |
| Cron worker | Kafka consumer (replace `cli/worker.php` loop) |
| File sessions | Redis sessions (change SESSION_DRIVER) |
| Single-node | K8s with provided Helm chart (in `infra/`) |

## Security defaults

- All queries via PDO prepared statements (DB.php refuses anything else)
- Argon2id for passwords, time-constant hash comparisons for API keys
- CSRF token on every form, double-submit cookie
- HTTPS enforced, HSTS, CSP, XFO, COOP, CORP, Referrer-Policy
- Tenant scope enforced server-side from session/API key, never from query string
- Audit log signed per-record with HMAC chain
- File uploads validated by magic bytes, stored outside web root, scanned for known-bad
- Rate limiting per-IP and per-user
- SSRF protection on all user-controllable outbound URLs (feeds, webhooks)
- Secret detection + dependency/supply-chain audit (`php cli/security_scan.php`)
- OWASP Top 10 (2021) attestation in `docs/SECURITY-HARDENING.md`

## License

Proprietary. Spectranox 2026.
