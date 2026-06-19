# Spectranox — Notification System Audit, Remediation & Production Readiness
**Date:** 2026-06-19 · Evidence-based; unverifiable items marked **NOT VERIFIED**. Tests: **160/0** after changes.

---

## PHASE 1 — Email architecture review

| # | Item | Finding | Evidence |
|---|---|---|---|
| 1 | SMTP implementation | Minimal SMTP client, supports STARTTLS(587) **and** SSL(465) | `core/Mail.php` |
| 2 | Mail.php behavior | Returned bool, **swallowed errors** (log only), single hardcoded From | `core/Mail.php` (pre-fix) |
| 3 | Email generation | HIGH/CRITICAL HTML+text built in worker | `modules/Notifications/Inbox.php::flushEmails/emailHtml` |
| 4 | Queue processing | `flushEmails(50)` called by worker | `cli/worker.php:59` |
| 5 | SMTP auth flow | AUTH LOGIN (base64 user/pass) | `core/Mail.php` |
| 6 | MAIL_FROM | `env('MAIL_FROM')` | now `soc@spectranox.com` |
| 7 | MAIL_USER | `env('MAIL_USER')` | now `admin@spectranox.com` |
| 8 | Alias compatibility | From-override now supported for role aliases | `Mail::send($…, $fromOverride)` |
| 9–11 | SPF/DKIM/DMARC | **NOT VERIFIED** — DNS-level, outside the app. Recommend SPF `include:_spf.hostinger.com`, enable DKIM in hPanel, DMARC `p=quarantine`. | — |
| 12 | Hostinger compat | **Reachable & compatible** | live probe below |

**ROOT CAUSE (SEV: CRITICAL / IMPACT: no email delivery):** `.env` had **no `MAIL_*` keys** → `Mail::send()` returned at `mail_not_configured`. Emails were **never sent** (silent). 

**Live evidence (SOC host → Hostinger):**
```
ssl://smtp.hostinger.com:465  → CONNECT OK (467ms)  banner: 220 ESMTP smtp.hostinger.com
EHLO → 250 AUTH PLAIN LOGIN, SIZE 48811212, 8BITMIME …
```
After fix, config resolves: `host=smtp.hostinger.com port=465 enc=ssl from=soc@spectranox.com user_set=yes pass_set=no`.

**Answers:** SMTP functional? **Yes (reachable)**. Delivery functional? **Not until `MAIL_PASSWORD` set**. Emails being sent? **No (was unconfigured)**. Queued correctly? **Yes** (worker). Silent failures? **Yes — two:** (a) unconfigured returned false silently; (b) `flushEmails` sets `email_sent_at` even on send failure → **no retry** (permanent skip). Retry mechanism? **None** — documented; recommend a bounded retry/backoff.

**Fixes applied:** `.env` MAIL block (465/SSL, auth `admin@`, From `soc@` + alias vars); `core/Mail.php` now (i) captures `Mail::$lastError`, (ii) checks intermediate SMTP codes (MAIL FROM/RCPT/DATA), (iii) verifies STARTTLS, (iv) supports `$fromOverride` for aliases, (v) explicit `mail_password_not_set`.

**Remaining action (operational):** set `MAIL_PASSWORD` (admin@ mailbox); confirm worker cron runs (**NOT VERIFIED** — crontab not readable here).

---

## PHASE 2 — Send Test Email  ✅ implemented

- API: `api/v1/notifications.php?action=test_email` (auth + CSRF) → sends to the signed-in user's email, returns `{ok, result:PASS|FAIL, error, config}`, audited `notify.test_email`.
- Route: `POST /notifications/test-email` (`config/routes.php`).
- UI: "Send test email" button in the bell ▸ Preferences panel (`views/layouts/app.php`) → shows PASS/FAIL inline.
- **Validated (FAIL path, password unset):** `Mail::send()` → `false`, `lastError=mail_password_not_set`. Renders HTML + text. **PASS path requires `MAIL_PASSWORD`** (then the button will deliver and report PASS).

---

## PHASE 3 — Dashboard notification audit  ✅ functional
Create → `Inbox::record` on **new** alert (INFO skipped, 300s burst-dedup) · store `notifications` table · retrieve `GET /api/v1/notifications` (tenant/fleet scoped) · render + bell counter (`views/layouts/app.php`) · poll **15s** · ack / ack-all / **clear-all** all wired. DB: 5 notification rows present, `cnt` dedup working. **Why it seemed broken earlier:** old title-only alert dedup merged repeat attacks → no *new* alert → no notification; fixed by the entity-aware dedup shipped in `fff0d27`. **No code defect in the dashboard path.**

## PHASE 4 — Browser notification audit  ✅ functional
`Notification` API used; permission requested on toggle (`toggleBrowser()`); pref stored in `notification_prefs` (`browser`); fires on fresh unread when granted; click → `openAlert()` deep-links to the alert; duplicate-prevention via `seen` Set + `tag:n.id`; RBAC/tenant: feed is tenant-scoped server-side (`$scope`) so only authorized notifications reach the browser. File: `views/layouts/app.php`. **Implemented & functional.**

## PHASE 5 — Industry-standard model
Have: dashboard, browser, email (HIGH/CRIT), case auto-open, dedup/cooldown, digest+SLA via Router. Missing/partial: per-alert Slack/Teams **not wired** to the alert path; SPF/DKIM/DMARC (DNS); email retry. 
**Matrix aligned** to spec in `modules/Notifications/Router.php::DEFAULT_MATRIX`:
- CRITICAL → dashboard, browser, email, case, teams, slack
- HIGH → dashboard, browser, email, case, teams
- MEDIUM → dashboard, browser, digest
- LOW → dashboard
Email-alias routing (soc@ vs incident-response@) is now possible via `Mail::send` from-override. **Slack/Teams remain config-gated:** `Router::route()` is not called per-alert and `notification_channels` has no webhooks configured — wiring `Router::route()` into the async worker (like `flushEmails`) + adding channels is the documented next step (not enabled this pass: no webhook to validate against — would be unverifiable).

## PHASE 6 — End-to-end validation
| Stage | Evidence | State |
|---|---|---|
| Attack→Event→Detection→Alert | prior audit, real data, 160/0 | ✅ |
| Notification record | `Inbox::record` on new alert; 5 rows | ✅ |
| Queue | `flushEmails` in `cli/worker.php:59` | ✅ (cron NOT VERIFIED) |
| Dashboard | `/api/v1/notifications`, 15s poll | ✅ |
| Browser | `Notification` API on fresh unread | ✅ |
| Email | SMTP reachable; **needs `MAIL_PASSWORD`** | ⏳ |
| Case | incident-grouped case (commit `fff0d27`) | ✅ |
| Audit log | `notify.test_email`, `alert.created`, `case.created` | ✅ |

## PHASE 7 — Production readiness
**Ready:** dashboard, browser, in-app dedup, case grouping, SMTP code+config+reachability, Test-Email tool, aligned matrix.
**Blocking go-live for email:** set `MAIL_PASSWORD`; verify worker cron.
**Recommended:** SPF/DKIM/DMARC DNS; bounded email retry (don't mark `email_sent_at` on transient failure); wire `Router::route()` into the worker + configure Slack/Teams channels for full matrix.

### Files changed
`.env` (MAIL block) · `core/Mail.php` (lastError + intermediate codes + alias from) · `api/v1/notifications.php` (`test_email`) · `config/routes.php` (route) · `views/layouts/app.php` (button + `testEmail()`) · `modules/Notifications/Router.php` (matrix). Backups: `docs/_audit_backups_2026-06-19/*.bak2`.
