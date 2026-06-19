# Worker Heartbeat Monitoring

The async pipeline (email, correlation/attack-chains, UEBA, SLA escalation,
digest, IOC aging, retention) runs only inside `cli/worker.php` on cron. If that
cron stops, all of it halts **silently**. Heartbeat monitoring makes that visible.

## Components
- **Table** `worker_heartbeat` (migration `0023_worker_heartbeat.sql`): one row per
  worker (`name='worker'`), `last_run_at`, `last_status`, `duration_ms`, `detail`.
- **`core/Heartbeat.php`** — `beat()` (called every run) and `status()` (read).
  - `STALE_SECONDS = 300` (5 min). `healthy = last_status=='ok' && age <= 300`.
  - Audit (`worker.health`) is written **only on a status transition** (ok⇄error /
    first run), never once per minute.
- **Worker** (`cli/worker.php`): calls `Heartbeat::beat('worker', ok|error, duration, stats)`
  on both the success path and the fatal-error catch.
- **Dashboard** (`api/v1/dashboard.php` → `stats.worker`; pill in `views/dashboard.php`):
  green "Worker healthy" when fresh, red "Worker stale/degraded" otherwise.

## Stale detection (>5 minutes)
`Heartbeat::status('worker')` returns `state ∈ {healthy, degraded, stale, never_run}`.
The dashboard pill turns red on anything but `healthy`.

## Recommended external dead-man (hPanel cron)
The dashboard pill only shows staleness when someone is looking. For true 24×7
coverage, add an external ping to the cron line so an outage pages you even if the
host is down:
```
* * * * * cd /home/u209569084/domains/socastra.spectranox.com/public_html \
  && /opt/alt/php81/usr/bin/php cli/worker.php >> storage/logs/worker.log 2>&1 \
  && curl -fsS https://hc-ping.com/<your-uuid> >/dev/null
```
Configure the healthchecks.io (or equivalent) check to alert if no ping for 5 min.

## Runbook — "Worker stale"
1. Confirm cron exists/enabled in hPanel → Advanced → Cron Jobs.
2. Run manually: `php cli/worker.php` — inspect output / `storage/logs/worker.log`.
3. Check `worker_heartbeat.last_status` + `detail`; check `Logger` `worker_failed`.
4. Verify DB connectivity and `WORKER_BUDGET_SECONDS`.
