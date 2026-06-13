# Spectranox — Production Deployment Checklist

**Verified:** 2026-06-13. ☐ = owner action required · ✅ = verified in code/repo.

## 1. Database & migrations
- ✅ 19 migrations present (`migrations/0001`–`0019`), idempotent, `schema_migrations`-tracked.
- ☐ Run `php cli/migrate.php` on the target DB; confirm `Migrations complete.` (50 tables).
- ☐ Run `php cli/seed.php` once (idempotent): default tenant, admin, builtin detections, YARA, playbooks, 4 intel feeds, 8 hunt packs.

## 2. Worker cron (CRITICAL — drives all async analytics)
- ☐ Schedule the 1-minute worker in hPanel with the **absolute** interpreter:
  `/opt/alt/php81/usr/bin/php /home/.../public_html/cli/worker.php`
- ☐ Confirm a single instance (no duplicate cron). Drives: correlation (every min), UEBA baseline (min 5),
  behavior+peer+entity-risk (min 25/26), perf (15), IOC aging (35), ASM exposure (45) + cert scan (47),
  detection quality (50), retention (daily 02:10).
- ☐ Optional: queue worker (`cli/queue_worker.php`) if `QUEUE_DRIVER` ≠ db-sync.

## 3. Secrets & hygiene (MUST do before any public push)
- ✅ `.env` is gitignored.
- ☐ **`.env` is in git history (commit 0683805) — purge history + rotate all secrets.**
- ☐ Rotate the web-sensor API key (shared during development).
- ☐ Set strong `APP_KEY`, DB creds, session secret in `.env`.

## 4. Web server / sensor
- ✅ Front controller `index.php` → `config/routes.php` (171 routes).
- ☐ Deploy `agents/spectranox_sensor.php` (v3.2) to client sites via `auto_prepend_file`; set `SPECTRA_API_KEY`, `SPECTRA_SOC_URL`, `SPECTRA_MODE` (detect→block after validation).
- ☐ TLS on the SOC host; HSTS; deny direct access to `/config`, `/migrations`, `/storage`, `*.bak*`.

## 5. Optional integrations (graceful-degrade if unset)
- ☐ Provider keys: `ABUSEIPDB_API_KEY`, `VT_API_KEY`, `GREYNOISE_API_KEY`, `OTX_API_KEY`, `SHODAN_API_KEY`, `CENSYS_*`.
- ☐ AI copilot: `ANTHROPIC_API_KEY` (+ `AI_DAILY_BUDGET_USD`, `AI_REDACT_PII=true`).
- ☐ Notifications: `SLACK_WEBHOOK`, `TEAMS_WEBHOOK`.
- ☐ Cloud/identity log forwarding → `POST /api/v1/integrations` (vendors incl. `aws_cloudtrail`,`azure_signin`,`gcp_audit`,`m365`,`k8s_audit`,`llm_app`,`okta`,`crowdstrike`,…).

## 6. Retention & storage (tunable env)
- ✅ Batched daily prune across events/alerts/audit_log/login_history.
- ☐ Set `RETENTION_EVENTS` (90), `RETENTION_ALERTS` (365), `RETENTION_AUDIT` (2555), `RETENTION_LOGINS` (180) to policy.

## 7. Validation gate
- ✅ `php cli/_validate.sh` style: `php -l` on changed files + `php tests/run.php` (151/0/603).
- ☐ Post-deploy smoke: log in, ingest a test event, confirm an alert, run a hunt pack, open `/owasp`, `/ueba`, `/fleet` (super_admin).

## 8. Backups & rollback
- ✅ Migrations carry documented ROLLBACK comments.
- ☐ Schedule DB backups; snapshot before each migration batch.

## 9. Access control
- ✅ RBAC (9 roles) + capability matrix in `core/Auth.php`; MFA/WebAuthn; session hijack/geo risk; `super_admin`-only fleet/MSSP.
- ☐ Create least-privilege analyst accounts; enable MFA org-wide (Zero-Trust trust score penalizes non-MFA).
