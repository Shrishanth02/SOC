# Spectranox — Final MSSP Notification Readiness Report
**Date:** 2026-06-19 ~10:48 UTC · Evidence-based; every claim below was directly executed. Unverifiable items are marked **NOT VERIFIED**.

## Sender switch applied
`.env` (git-ignored): `MAIL_USER = MAIL_FROM = noreply@spectranox.com`, `MAIL_HOST=smtp.hostinger.com:465`, `MAIL_ENCRYPTION=ssl`, `MAIL_TO_SOC=soc@`, `MAIL_TO_IR=incident-response@`.

## Validation results — PASS/FAIL (directly executed)

| # | Test | Result | Evidence |
|---|---|---|---|
| 1 | `noreply@` SMTP authentication | **PASS** | `235 2.7.0 Authentication successful` |
| 2 | SMTP connectivity (ssl/465) | **PASS** | `220 ESMTP smtp.hostinger.com` |
| 3 | `.env` parse (password w/ `#`) | **PASS** | `MAIL_USER=noreply@…`, `pass_len=13`, port 465/ssl |
| 4 | Internal delivery (`noreply@`→`admin@`) | **PASS** | `250`; message present in `admin@` INBOX (IMAP) |
| 5 | External delivery (`noreply@`→Gmail) | **PASS** | `250` accepted for delivery |
| 6 | **SPF alignment** | **PASS** | `spf=pass smtp.mailfrom=noreply@spectranox.com` |
| 7 | **DKIM alignment** | **PASS** | `dkim=pass header.d=spectranox.com s=hostingermail-a` |
| 8 | **DMARC alignment** | **PASS** | `dmarc=pass (policy=none) header.from=spectranox.com` |
| 9 | HIGH → `soc@` | **PASS** | recipient builder → `[user, soc@]` |
| 10 | CRITICAL → `soc@` + `incident-response@` | **PASS** | recipient builder → `[user, soc@, incident-response@]` |
| 11 | No silent drop (tenant w/o opted-in user) | **PASS** | HIGH/no-user → `[soc@]` (was empty before) |
| 12 | Retry decision logic | **PASS** | all/partial→MARK_SENT; total-fail→LEAVE_NULL_RETRY |
| 13 | Worker: email step wired | **PASS** | `cli/worker.php:59 flushEmails(50)` |
| 14 | Worker: channel routing wired | **PASS** | `cli/worker.php:67 Router::flushChannels(50)` |
| 15 | Worker: digest wired | **PASS** | `cli/worker.php:161 Router::flushDigest()` |
| 16 | Worker liveness | **PASS** | `worker_cursor.json` advanced 10:32→10:36→10:47 autonomously |
| 17 | Delivery logging | **PARTIAL** | `Logger`(mail_sent/notif_email_*), `Audit`(notify.*), Router `notifications_queue` ledger; no per-recipient alert-email ledger row |
| 18 | Webhook transport (Slack-format) | **PASS** | `Webhook::post`/`::slack` → `ok=true status=200` to live endpoint |
| 19 | Webhook retry handling | **PASS** | `core/Webhook.php` 3× exponential backoff + SSRF guard |
| 20 | Channel tenant isolation | **PASS** | `Router::channelsFor` filters `tenant_id=:t OR ''` |
| 21 | **Slack LIVE delivery** | **NOT VERIFIED** | channels `enabled=0`, webhook EMPTY — no webhook configured |
| 22 | **Teams LIVE delivery** | **NOT VERIFIED** | channels `enabled=0`, webhook EMPTY — no webhook configured |
| 23 | Exact cron schedule | **NOT VERIFIED** | `crontab` CLI absent (Hostinger hPanel-managed); execution confirmed, cadence not readable |

## Notification flow diagram
```
Attack → sensor → /api/v1/events → Detection\Engine
   └─ Alerts\Manager::createOrCorrelate (entity-aware dedup)
        ├─ NEW alert → Service::dispatch → Inbox::record → `notifications` row
        │     ├─ Dashboard bell (15s poll)            → analyst
        │     └─ Browser Notification (if permitted)  → analyst
        └─ HIGH/CRITICAL → High-Alert-Auto-Case playbook → 1 incident case
                                  │
        WORKER (cli/worker.php, running, idempotent) ── asynchronously:
          ├─ flushEmails  → noreply@ → users(opt-in) + soc@ (HIGH/CRIT) + IR@ (CRIT)
          │                  at-least-once: mark sent only if ≥1 delivered; else retry ≤24h
          ├─ flushChannels→ Router::route → Slack/Teams/webhook  [DORMANT: no enabled channel]
          └─ flushDigest  → MEDIUM digest email                  [needs email channel]
   SMTP: ssl://smtp.hostinger.com:465, From noreply@, SPF+DKIM+DMARC = pass+aligned
```

## Remaining production gaps
1. **Slack/Teams live delivery — NOT VERIFIED.** Code wired + transport proven, but no webhook configured. Provide a webhook URL / enable a `notification_channels` row to activate + E2E test.
2. **DMARC `p=none`.** All streams checked are aligned; recommend `p=quarantine` + `rua` for 1–2 weeks, then `p=reject`. (DNS change — operator.)
3. **Worker cron cadence NOT VERIFIED** + cron line missing `>> storage/logs/worker.log` redirect (runs unlogged). Confirm/repair in hPanel.
4. **Per-recipient email delivery ledger** absent (logged only) — optional hardening for audit-grade delivery proof.
5. **No ack-timeout escalation** (CRITICAL unacknowledged → re-notify/PagerDuty) — recommended for 24×7.

## Go-Live recommendation
**GO for email + dashboard + browser notifications.** Directly verified end-to-end: `noreply@` auth, internal + external delivery, SPF/DKIM/DMARC pass+aligned, severity routing to SOC/IR, at-least-once retry, worker running. This covers the core MSSP alerting path for commercial launch.

**CONDITIONAL for Slack/Teams:** wiring + transport are production-ready and idempotent, but **must not be reported live until a real webhook is configured and an E2E message is observed.** Add the webhook, then validate.

**Before 24×7 SOC ops:** confirm cron cadence + logging (#3), move DMARC to quarantine (#2), add ack-timeout escalation (#5).

### Files / config used
`.env` (sender + SOC recipients) · `core/Mail.php` (SMTP + lastError + alias from) · `modules/Notifications/Inbox.php::flushEmails` (SOC routing + retry) · `modules/Notifications/Router.php::flushChannels` (channel routing) · `cli/worker.php:59/67/161` (worker steps) · `core/Webhook.php` (retry/SSRF) · `migrations/0022_notifications_routed.sql` (`notifications.routed_at`).
