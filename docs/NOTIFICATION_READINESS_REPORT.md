# Spectranox — Notification Readiness Report

**Date:** 2026-06-15
**Standard:** evidence-only. Every claim is verified from source, DB schema, or a live
test. No assumptions, no synthetic credentials.

---

## 1. Executive summary

**Before this work the notification subsystem was non‑functional end‑to‑end:** the
delivery primitives existed but nothing was configured, and the two notification
tables were unwired. **After this work** a channel‑driven, severity‑based router is
in place and tested; **delivery activates the moment an operator supplies real
endpoints** (SMTP recipient / Slack & Teams webhook URLs). No credentials were
invented.

| Area | Before | After |
|------|--------|-------|
| Severity routing | none | **implemented** (system_settings `notify.routing`) |
| `notification_channels` | 0 rows, not read by code | **6 disabled templates**, read by router |
| `notifications_queue` | 0 rows, no producer/consumer (dead) | **wired** as the delivery ledger |
| Email/Slack/Teams/webhook | primitives only, unconfigured | router dispatches via them |
| CRITICAL/HIGH case | CRITICAL only | **CRITICAL + HIGH** (new playbook) |

---

## 2. Audit (verified findings)

### 2.1 `notification_channels`
- Schema: `id, tenant_id, type ENUM('email','slack','teams','discord','webhook','pagerduty','opsgenie'), name, config(JSON), enabled, created_at`.
- **Rows before: 0.** Not referenced by any runtime delivery path — the playbook
  `notify_*` actions read the endpoint from the **step input**, not from this table
  (`modules/Playbooks/Actions.php:174‑201`). Only `cli/seed.php` could insert a Slack
  row *if* `SLACK_WEBHOOK` env was set (it was not), and `api/v1/clients.php` references
  it only for tenant‑deletion cascade. → **Effectively dead table.**

### 2.2 `notifications_queue`
- Schema: `id, tenant_id, channel_id NOT NULL, subject, body, meta, status ENUM('queued','sending','sent','failed'), attempts, last_error, created_at, sent_at`.
- **Rows ever: 0.** Grep of the entire live tree found **no producer and no consumer**
  (only `cli/clear_data.php` truncates it). → **Dead table.**

### 2.3 Email delivery + SMTP
- `core/Mail.php`: self‑contained SMTP client (EHLO/STARTTLS/AUTH LOGIN, multipart).
  Requires env `MAIL_HOST, MAIL_PORT, MAIL_USER, MAIL_PASSWORD, MAIL_FROM, MAIL_FROM_NAME, MAIL_ENCRYPTION`.
- **Config status:** **none set** — `.env` has no `MAIL_*` keys, so `Mail::send()` returns
  `false` with `mail_not_configured` (verified at `core/Mail.php:20‑23`). → **Email not deliverable until SMTP is configured.**

### 2.4 Slack integration
- `core/Webhook.php::slack($webhook,$text)` → SSRF‑guarded, SSL‑verified POST to a Slack
  Incoming Webhook URL. **Functional given a webhook URL; none stored.**

### 2.5 Teams integration
- `core/Webhook.php::teams($webhook,$title,$text,$color)` → MessageCard POST to a Teams
  Incoming Webhook URL. **Functional given a webhook URL; none stored.**

### 2.6 Webhook delivery
- `core/Webhook.php::post($url,$payload)` → generic HTTPS POST, **SSRF guard**
  (`core/Ssrf::validate`), `SSL_VERIFYPEER/HOST` on, 3 retries with backoff.
  **Functional and safe.**

### 2.7 Routing engine
- **None existed.** Routing was per‑playbook‑step. Only one enabled playbook
  (`Critical Alert Auto-Triage`) which even includes a `notify_slack` step — but with
  **no `webhook` in the step input** and no channel fallback, so it silently fails.

---

## 3. What was built (production‑ready, channel‑driven)

| Artifact | Path | Role |
|----------|------|------|
| `NotificationRouter` | `modules/Notifications/Router.php` | Severity‑routed dispatch; reads enabled channels; writes the `notifications_queue` ledger; digest queueing + `flushDigest()`. |
| Alert hook | `modules/Alerts/Manager.php` | Calls `Router::route()` for every **new** alert (guarded `try/catch`; never blocks alert creation; not run on dedup bumps). |
| Routing matrix | `system_settings` key `notify.routing` | The severity→channel map (below). |
| HIGH auto‑case | `data_playbooks/builtin/high_alert_autocase.json` (DB: enabled) | Opens a case for HIGH alerts (CRITICAL already covered by auto‑triage). |
| Channel templates | `notification_channels` (6 rows, **disabled**) | email/slack/teams per tenant; operator fills config + enables. |
| Setup script | `cli/notify_setup.php` | Idempotent: seeds matrix, registers HIGH playbook, creates disabled templates. |

### 3.1 Severity routing matrix (live in `system_settings`)

```json
{"CRITICAL":["email","teams","slack","case"],
 "HIGH":["email","case"],
 "MEDIUM":["dashboard","digest"],
 "LOW":["dashboard"],
 "INFO":["dashboard"]}
```

| Severity | Email | Teams | Slack | Case | Dashboard | Digest |
|----------|:-----:|:-----:|:-----:|:----:|:---------:|:------:|
| **CRITICAL** | ✓ | ✓ | ✓ | ✓ (auto‑triage playbook) | (visible) | — |
| **HIGH** | ✓ | — | — | ✓ (high_alert_autocase playbook) | (visible) | — |
| **MEDIUM** | — | — | — | — | ✓ | ✓ (queued summary email) |
| **LOW** | — | — | — | — | ✓ | — |

- **Case** is owned by playbooks (not the router) so a case is never double‑created;
  `a_open_case` is not idempotent, so the router deliberately does not create cases.
- **Dashboard** = the alert is already in the live queue (no delivery needed).
- **Digest** = MEDIUM alerts are queued (`status=queued`, `meta.kind=digest`) and batched
  into one email by `Router::flushDigest()`.

---

## 4. Test evidence (live, 2026-06-15)

**Test A — matrix routing with all channels DISABLED (no synthetic sends):**

```
CRITICAL -> outcomes={"email":"no_enabled_channel","teams":"no_enabled_channel","slack":"no_enabled_channel","case":"handled_by_playbook"}
HIGH     -> outcomes={"email":"no_enabled_channel","case":"handled_by_playbook"}
MEDIUM   -> outcomes={"dashboard":"in_app_visible","digest":"no_email_channel_for_digest"}
LOW      -> outcomes={"dashboard":"in_app_visible"}
notifications_queue rows after A = 0   ✓ (nothing sent, nothing fabricated)
```

**Test B — channels ENABLED with empty config, route a CRITICAL (wiring proof):**

```
outcomes: email=failed(channel_missing_recipient), teams=failed(channel_missing_webhook), slack=failed(channel_missing_webhook), case=handled_by_playbook
notifications_queue: 3 ledger rows written (email/teams/slack, status=failed, honest last_error)
```

The 3 rows prove the previously‑dead `notifications_queue` is now wired (real, truthful
failure records — no network calls, no fake success). Channels were then **re‑disabled**
and the 3 test rows **deleted**; final state: `notifications_queue = 0 rows`,
`channels enabled = 0`.

---

## 5. Channel readiness

| Channel | Code | Config present | Status | To activate |
|---------|:----:|:--------------:|--------|-------------|
| **Email** | ✓ `core/Mail.php` | ✗ no SMTP, no recipient | **NOT READY** | Set `MAIL_*` in `.env`; set email channel `config.to`; `enabled=1`. |
| **Slack** | ✓ `core/Webhook.php` | ✗ no webhook | **NOT READY** | Set slack channel `config.webhook=https://hooks.slack.com/…`; `enabled=1`. |
| **Teams** | ✓ `core/Webhook.php` | ✗ no webhook | **NOT READY** | Set teams channel `config.webhook=https://…webhook.office.com/…`; `enabled=1`. |
| **Webhook** | ✓ `core/Webhook.php` (SSRF‑guarded) | n/a | **READY (code)** | Add a `webhook` channel with `config.url`; `enabled=1`. |
| **Dashboard** | ✓ live queue | n/a | **READY** | None. |
| **Digest** | ✓ `flushDigest()` | depends on email | **READY (needs email channel)** | Configure email; schedule `flushDigest()` on the worker. |
| **Case** | ✓ playbooks | n/a | **READY** | None — CRITICAL + HIGH auto‑open cases. |

---

## 6. Remaining gaps / recommendations

1. **Supply real endpoints** to activate Email/Slack/Teams (see §5). This is the only
   thing standing between "wired" and "delivering"; I did not invent credentials.
2. **Schedule the digest flush:** call `NotificationRouter::flushDigest()` from the
   worker (e.g. hourly). Until then MEDIUM digests accumulate as `queued` rows.
3. **Channel management UI:** there is no admin screen for `notification_channels`
   today (managed via `cli/notify_setup.php` / DB). A small CRUD UI is recommended.
4. **Worker dependency:** the digest flush and case‑creating playbooks rely on the
   background worker running (see `SECURITY_FINDINGS_REPORT.md` F‑SEC‑02; the live
   pipeline test showed the worker processing within ~56 s).
5. **Optional:** retire the now‑redundant `notify_slack` step in the
   `Critical Alert Auto-Triage` playbook (the router owns Slack for CRITICAL).

---

## 7. Verdict

The notification subsystem is **wired and production‑ready in code**, configured with
the requested severity workflow, and verified by live test. **Delivery status:
PENDING OPERATOR CONFIGURATION** — add SMTP + Slack/Teams webhook URLs and enable the
channels to go live. Dashboard and Case routing are already active.
