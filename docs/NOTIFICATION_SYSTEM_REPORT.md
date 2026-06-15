# Spectranox — SOC Notification System (Implementation Evidence)

**Date:** 2026-06-15
**Standard:** evidence-only. Every claim below is backed by source, schema, a
passing test, or a live run. Zero changes to event ingestion or the detection engine.

---

## 1. What was built (and what was reused)

A professional, enterprise-grade SOC notification layer added **without touching
alert generation**. The existing outbound channel store (`notification_channels`),
delivery ledger (`notifications_queue`) and `Router` are kept as **future-ready**
integration points (Slack/Teams/Discord/Webhook/PagerDuty/OpsGenie). The new
user-facing layer is the **in-app Inbox + per-user preferences + browser/sound**.

| Requirement | Implementation |
|---|---|
| Dashboard notifications | New `notifications` table + `Inbox` + header bell (badge, dropdown, history, click-to-open, acknowledge, auto-refresh 15 s) |
| Email | Async, per-user, opt-in — `Inbox::flushEmails()` in the worker (no SMTP on the alert path) |
| Browser notifications | Web Notification API; permission requested **only on enable**; click opens the alert; degrades if denied |
| Future channels | `notification_channels` (email/slack/teams/discord/webhook/pagerduty/opsgenie) + `Router` retained, not in default path |
| Severity routing | CRITICAL/HIGH → Dashboard + Email + Case; MEDIUM/LOW → Dashboard; **INFO → silent** |
| Sound | Critical-only by default (`sound_critical=1`), High optional; WebAudio beep; **10 s cooldown + per-id dedup** to stop sound storms |
| User preferences | `notification_prefs` (sound_critical, sound_high, browser, email) per user |
| Alert-fatigue protection | Dedup/cooldown/burst at the notification layer (5 min window, `cnt` collapse) **on top of** existing 1-hour alert dedup |
| Security | HTML-escaped at render (Alpine `x-text`) + `htmlspecialchars` in email; tenant-scoped; RBAC (`alert.read`); prefs changes audited |
| Performance | Hot path = one guarded indexed INSERT/UPDATE; email/case are async/worker |

### Severity routing (exact)
- **CRITICAL** → Dashboard (in-app) + Email (async, opt-in) + Case (existing auto-triage playbook)
- **HIGH** → Dashboard + Email + Case (existing high-auto-case playbook)
- **MEDIUM** → Dashboard
- **LOW** → Dashboard
- **INFO** → no notification (heartbeats stay silent)

---

## 2. Zero impact on existing alert processing (evidence)

- Event ingestion (`api/v1/events.php`) and the detection engine (`Detection\Engine`) were **not modified**.
- The only alert-path touch is the **pre-existing guarded hook** in
  `Alerts\Manager::createOrCorrelate()`, which now calls
  `Notifications\Service::dispatch()` instead of the old `Router::route()`:
  ```php
  try { \Spectranox\Modules\Notifications\Service::dispatch($insert); }
  catch (\Throwable $e) { Logger::warn('notify_dispatch_failed', [...]); }
  ```
  It runs **only for genuinely new alerts**, is wrapped in try/catch (a notification
  fault can never block or slow alert creation), and performs **one indexed SELECT +
  one INSERT/UPDATE**. SMTP and case creation are off the hot path (worker/playbooks).
- **Full test suite after the change: 160 passed / 0 failed / 645 assertions** (was 151 — no regressions).

---

## 3. Tests executed

`tests/Task20NotificationsTest.php` — run: `php tests/run.php Task20Notifications` → **9 passed / 0 failed**:

| Test | Verifies |
|---|---|
| `info_severity_never_notifies` | INFO raises **no** notification |
| `creates_for_low_to_critical` | LOW/MEDIUM/HIGH/CRITICAL each create one |
| `burst_suppression_and_dedup` | 3 identical → 1 notification with `cnt=3`; distinct detection → separate |
| `tenant_isolation` | Tenant A cannot see/ack Tenant B notifications |
| `acknowledge_flow` | unread→acknowledged; unread count drops; second ack no-op |
| `fleet_feed_spans_tenants` | super_admin fleet feed (null scope) includes all tenants |
| `prefs_defaults_and_roundtrip` | defaults (critical-sound on, others off); save/update persists |
| `email_html_is_escaped` | `<script>` in title is escaped in email HTML (XSS-safe) |
| `flush_emails_noop_without_smtp` | no SMTP → email flush is a no-op |

**Live end-to-end** (via the real HTTPS ingest API, then purged): CRITICAL cmd-injection
→ 1 CRITICAL notification; 3 SQLi from different IPs → collapsed to 1 alert (alert dedup)
→ 1 HIGH notification; INFO heartbeat → **no** notification. All marker test data removed
(residual = 0).

---

## 4. Files changed

**New:**
- `migrations/0020_notifications.sql` — `notifications` + `notification_prefs` (utf8mb4_unicode_ci, matching existing tables)
- `modules/Notifications/Inbox.php` — in-app feed, cooldown/dedup/burst, prefs, async email
- `modules/Notifications/Service.php` — single guarded dispatch entry point
- `api/v1/notifications.php` — list / ack / ack-all / prefs (get+save); tenant-scoped; CSRF; audit
- `tests/Task20NotificationsTest.php` — 9 tests
- `docs/NOTIFICATION_SYSTEM_REPORT.md` — this report

**Modified:**
- `modules/Alerts/Manager.php` — hook now calls `Service::dispatch` (guarded; unchanged otherwise)
- `cli/worker.php` — added `Inbox::flushEmails(50)` each cycle (async email; no-op without SMTP)
- `api/v1/notifications.php` routes in `config/routes.php` (5 routes)
- `views/layouts/app.php` — header notification bell + `notifBell()` JS (badge, dropdown, prefs, browser/sound)
- `schema.sql` — appended the two tables for fresh installs

---

## 5. Security & performance notes

- **XSS:** notification text is stored raw and only ever rendered via Alpine `x-text`
  (auto-escaped) or `htmlspecialchars` (email) or the Web Notification API (plain text).
  No notification content is interpolated into server-side HTML or `innerHTML`.
- **Tenant isolation:** all reads/writes scoped by `tenant_id`; analysts only see their
  tenant; cross-tenant (fleet) feed is restricted to a super_admin operator.
- **RBAC:** API gated by `alert.read`; prefs are per-user; mutations require CSRF.
- **Audit:** preference changes logged (`notify.prefs_updated`).
- **Performance:** hot path is a single indexed write; email is async (worker, budgeted,
  LIMIT 50/cycle); sound has a 10 s cooldown to prevent storms.

---

## 6. Operational recommendations

1. **Enable email:** set `MAIL_HOST/PORT/USER/PASSWORD/FROM` in `.env`. Then per-user
   email simply works for users who toggle "Email notifications" on (worker delivers,
   honoring prefs). No code change needed.
2. **Worker must be scheduled** (already required) — it delivers async email and digests.
3. **Browser notifications + sound** require each user to opt in via the bell's settings
   gear (browser permission is requested only then; autoplay sound may need one prior
   page interaction per browser policy — expected, degrades gracefully).
4. **Future channels** (Slack/Teams/PagerDuty/OpsGenie): the channel store + `Router`
   are ready; wire them into routing when needed (out of current scope).
5. **Per-user read state:** unread/acknowledge is currently per-tenant (team-ack). If you
   want per-analyst read state, that's a follow-up (a user×notification read table).
