# Operational Status — Cron / Worker Verification

_Spectranox SOC · 2026-06-12 04:13 UTC_

## Verdict: ❌ Cron jobs are **NOT firing**

The hPanel cron jobs have **not been added yet**, so all scheduled processing is
idle. This is a configuration step (hPanel UI) that only the account owner can
perform — it cannot be done from the shell.

### Evidence checked
| Check | Result |
|---|---|
| `storage/logs/worker.log` | **absent** (cron would create it) |
| `storage/logs/queue.log` | **absent** |
| `worker_cycle` entries in today's app log | **0** (a running cron writes one/minute) |
| `worker_cursor.json` | present, but from a **manual** `php cli/worker.php` run during this session — not cron |
| `CRON_SECRET` in `.env` | **not set** |
| `job_queue` rows / done | 0 / 0 |
| `attack_chains` / `campaigns` (correlation) | **0** / 0 |
| `ueba_baselines` / `ueba_entity_scores` (UEBA) | **0** / 0 |
| `alerts` SLA-breached | 8 (flagged by a manual worker run; not being re-swept) |

Both workers run **cleanly when invoked manually** (verified earlier:
`worker ok …`, `queue=default processed=…`) — the code is fine; it simply isn't
being **scheduled**.

---

## Action required (you, in hPanel → Advanced → Cron Jobs)

Add **two** jobs, **every minute** (`* * * * *`). Direct PHP-CLI is recommended
(no secret needed; avoids the `cron.php` HTTP double-bootstrap path):

**Job A — main worker** (correlation, playbooks, SLA sweeps, retention, intel feeds):
```
/usr/bin/php /home/u209569084/domains/socastra.spectranox.com/public_html/cli/worker.php >> /home/u209569084/domains/socastra.spectranox.com/public_html/storage/logs/worker.log 2>&1
```

**Job B — queue worker** (drains `job_queue`: async detection, enrichment, scans):
```
/usr/bin/php /home/u209569084/domains/socastra.spectranox.com/public_html/cli/queue_worker.php >> /home/u209569084/domains/socastra.spectranox.com/public_html/storage/logs/queue.log 2>&1
```
(`/usr/bin/php` → CloudLinux PHP 8.1.34. `storage/logs` is writable. Both
workers are self-budgeted/single-pass — LVE-safe.)

---

## What activates once the cron is live
- **Correlation** — `attack_chains`/`campaigns` populate; the live brute force
  from `106.222.231.180` should form a chain.
- **UEBA** — baselines + entity scores generate (limited value until endpoint/
  auth telemetry is ingested).
- **SLA** — breach sweep + escalation run continuously (8 breaches currently
  unworked).
- **Threat-intel feeds** — `FeedRunner::runDue()` pulls configured feeds (none
  configured yet — add 1–2 to see results).
- **Job queue** — async jobs process within ~1 minute.

## Confirmation procedure (after you add the jobs)
Tell me once added — I will verify within ~2 minutes:
1. `worker.log` / `queue.log` appear and grow.
2. `worker_cycle` entries appear (one per minute).
3. correlation/UEBA tables begin populating.

---

## Also fixed during this check (unrelated production crash)
Today's app log showed a **fatal on case creation** —
`Cases\Manager.php:25 substr(null)` (the **"Create case from alert" button**
posts `{from_alert: id}` with no title). **Fixed:**
- `Manager::create` title is now null-safe.
- `api/v1/cases.php` create now handles `from_alert` → derives title/severity
  from the alert, links it, returns the case id (UI redirects to `/cases/{id}`).
Verified end-to-end (case created + alert linked + cleaned up). _This is the
"Case" button from the Alert-Actions task — now working._

---

## Re-verification — 2026-06-12 ~05:00 UTC
Re-checked all worker/queue/correlation/UEBA/analytics signals empirically:

| Signal | State | Verdict |
|---|---|---|
| `storage/logs/worker.log` / `queue.log` | absent | cron still **not scheduled** |
| `job_queue` rows | **0** | worker/queue never ran |
| `attack_chains` rows | **0** | Correlation dormant (blocked) |
| `ueba_entity_scores` / `ueba_baselines` | **0 / 0** | UEBA dormant (blocked) |
| `events` freshest | 2026-06-10 08:59 | ingestion **stalled** ~2 days |
| `audit_log` freshest | 2026-06-12 04:36 | request/RBAC/audit **healthy** |
| `cli/worker.php` manual run | `exit 0, corr=0 ueba=0 (13ms)` | **code healthy**, no in-window data |

**Conclusion:** Both cron jobs remain **unscheduled**. The worker code is healthy
(clean manual run). Correlation/UEBA validation is **BLOCKED** on (1) scheduling
the worker cron and (2) fresh events resuming. See `docs/PLATFORM_HEALTH_REVIEW.md`
for the per-finding classification. **Action required (owner-only):** add the
hPanel cron lines documented above.

---

## Update — 2026-06-12 ~06:38 UTC: cron LIVE
Both workers are now firing every minute (verified via per-minute `worker_cycle`
app-log entries + `queue.log` creation), after switching the hPanel cron to
absolute-path commands using `/opt/alt/php81/usr/bin/php`. See
`docs/CRON_VERIFICATION_REPORT.md`. Remaining: (a) remove the duplicate worker
cron entry (worker currently runs 2×/min); (b) resume web-sensor ingestion so
Correlation/UEBA have fresh in-window events to process.
