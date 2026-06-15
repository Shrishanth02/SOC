# Cron Verification Report

_Spectranox SOC · 2026-06-12 ~05:51 UTC_

## Verdict
**❌ The workers are NOT executing every minute. No cron is firing.**
The scheduled `cli/worker.php` (Correlation/UEBA/playbooks/retention) and the
`cli/queue_worker.php` queue consumer are **not running on a schedule**. The only
worker execution on record today is a **single manual run** I triggered earlier
for validation.

---

## Evidence checked

### 1. `storage/logs/worker.log` → **ABSENT**
The cron command redirects stdout to `worker.log` (`… >> storage/logs/worker.log`).
The file **does not exist**. A directory listing of `storage/logs/` shows only
`app-*.log` and `php-*.log` (web request logs) — no `worker.log`.
→ If cron had ever run the command, this file would exist. It does not.

### 2. `storage/logs/queue.log` → **ABSENT**
Same as above for the queue consumer. **No `queue.log`** in `storage/logs/`.

### 3. Latest worker execution timestamp → **2026-06-12T04:59:53 (single, manual)**
The worker logs a `worker_cycle` line to the app log each run. The app log
(`app-2026-06-12.log`) contains **exactly one** such entry:
```
{"ts":"2026-06-12T04:59:53+00:00","level":"info","message":"worker_cycle",
 "ctx":{"playbook_runs":0,"correlation_alerts":0,"expired_commands":0,
 "stale_agents":0,"ueba_baselines":0,"intel_imported":0,"retention_deleted":0,
 "aborted":false,"duration_ms":13,"budget_ms":45000}}
```
That 04:59:53 entry is the **manual** run from the platform-health validation.
**No `worker_cycle` entries exist after it** — yet it is now ~05:51 UTC, i.e.
**~52 minutes / ~52 missed cycles** later. A 1-minute cron would have produced
~50 entries in that span. There are zero.
→ **Workers are not executing every minute.**

### 4. `job_queue` processing → **0 jobs (not being consumed)**
`job_queue` has **0 rows** (verified during the platform-health review at ~05:00;
unchanged). With no queue worker scheduled, nothing is enqueued/drained.
→ Queue processing is **inactive**.

### 5. Correlation execution → **not running (0 output)**
The single manual cycle reported `correlation_alerts: 0`, and `attack_chains` is
empty. The Correlation engine has **never run on a schedule**; the one manual run
found no in-window events to correlate (newest event is 2026-06-10).
→ Correlation is **not executing** (blocked on cron + stale ingestion).

### 6. UEBA execution → **not running (0 output)**
The single manual cycle reported `ueba_baselines: 0`; `ueba_entity_scores` and
`ueba_baselines` are both empty. UEBA baselining/scoring run inside the same
worker and have **never run on a schedule**.
→ UEBA is **not executing** (blocked on cron + stale ingestion).

---

## Summary table
| Check | Expected (cron healthy) | Observed | Status |
|---|---|---|---|
| `worker.log` exists & grows | yes, +1 block/min | **absent** | ❌ |
| `queue.log` exists & grows | yes | **absent** | ❌ |
| Latest `worker_cycle` | within last 60s | **04:59:53 (manual, ~52m ago)** | ❌ |
| `worker_cycle` count (last hour) | ~50 | **1 (manual)** | ❌ |
| `job_queue` consumed | drains to 0 continuously | **0 ever enqueued** | ❌ |
| Correlation (`attack_chains`) | populating | **0** | ❌ blocked |
| UEBA (`ueba_entity_scores`) | populating | **0** | ❌ blocked |

## Root cause
The hPanel cron jobs have **not been added**. `CRON_SECRET` is also unset in
`.env`. The worker **code is healthy** — the manual run completed cleanly
(`exit 0`, 13 ms, no errors) — so this is purely a **scheduling** gap (compounded
by stalled upstream event ingestion since 2026-06-10).

## Fix (owner-only — must be done in hPanel)
Add two cron jobs (every minute):
```
* * * * * cd /home/u209569084/domains/socastra.spectranox.com/public_html && /usr/bin/php cli/worker.php >> storage/logs/worker.log 2>&1
* * * * * cd /home/u209569084/domains/socastra.spectranox.com/public_html && /usr/bin/php cli/queue_worker.php default 50 >> storage/logs/queue.log 2>&1
```
(Confirm the PHP CLI path with `which php`; Hostinger is typically `/usr/bin/php`
or a versioned path like `/opt/alt/php81/usr/bin/php`.)

## How to confirm success after adding cron
Within ~2 minutes you should see:
1. `storage/logs/worker.log` **appears** and gains a line every minute.
2. `storage/logs/queue.log` **appears**.
3. New `worker_cycle` entries in the app log, one per minute.
4. Once fresh events ingest, `attack_chains` and `ueba_entity_scores` begin to
   populate.

> **Note:** even with cron running, Correlation/UEBA need **fresh events in the
> analysis window**. Ingestion has been stalled since 2026-06-10 (web sensor
> SFTP delivery), so resuming the sensor feed is also required for non-zero
> analytics. See `docs/PLATFORM_HEALTH_REVIEW.md`.

## Mandatory artifacts
- **Impact Analysis:** confirms analytics dormancy is a scheduling gap, not a
  code defect; identifies the exact owner action to revive workers.
- **Compatibility Report:** verification only — no code/schema change.
- **Regression Risk:** none (read-only checks; temp diagnostic script removed).
- **Migration Notes:** none.
- **Rollback:** n/a.

---

## UPDATE — 2026-06-12 ~06:38 UTC: cron is now LIVE ✅
After switching the hPanel cron commands to absolute paths (no `cd`/`&&`):
```
/opt/alt/php81/usr/bin/php /home/u209569084/domains/socastra.spectranox.com/public_html/cli/worker.php >> .../storage/logs/worker.log 2>&1
/opt/alt/php81/usr/bin/php /home/u209569084/domains/socastra.spectranox.com/public_html/cli/queue_worker.php default 50 >> .../storage/logs/queue.log 2>&1
```
the scheduler began firing. Confirmed by **autonomous** `worker_cycle` entries in
the app log at **06:33, 06:34, 06:36, 06:37, 06:38** (one per minute), and
`queue.log` being created at 06:34.

**PHP CLI path used:** `/opt/alt/php81/usr/bin/php` (PHP 8.1.34 — required version).

### Note: worker registered twice
`worker_cycle` timestamps appear in **pairs** (e.g. two at 06:37:03), indicating
the worker cron is registered **twice** (likely the old `cd &&` entry plus the new
absolute one). Harmless (worker is self-budgeted + idempotent) but wasteful —
recommend keeping exactly **one** worker job and **one** queue job.

### Analytics still 0 — expected (separate from cron)
`attack_chains` / `ueba_entity_scores` / `job_queue` remain 0 because the freshest
event is **2026-06-10** — there is nothing new in the analysis window. This is the
**ingestion** side (web-sensor SFTP delivery has stalled), not a cron problem.
Once fresh events resume, the now-running worker will populate them.
