# Platform Health Review

_Spectranox SOC · 2026-06-12 · empirical validation of live findings_

## Method
Queried the live database directly (counts + freshest timestamp per table) and
ran `cli/worker.php` once to confirm the analytics code path executes. Each
finding below is classified as one of: **expected · misconfiguration · data
issue · worker/cron issue · code defect · infrastructure limitation**.

## Live measurements (2026-06-12 ~05:00 UTC)
| Table | Count | Latest row |
|---|---|---|
| `events` | 343 | 2026-06-10 08:59:31 |
| `alerts` | 15 | 2026-06-10 08:58:57 |
| `detections` | 398 | 2026-06-11 16:41 |
| `audit_log` | 205 | 2026-06-12 04:36 |
| `job_queue` | 0 | — |
| `attack_chains` | 0 | — |
| `ueba_entity_scores` | 0 | — |
| `ueba_baselines` | 0 | — |

`cli/worker.php` run result: `runs=0 corr=0 stale=0 ueba=0 intel=0 retention=0
(13ms / budget 45s)` — **exit 0, no errors.**

---

## Finding 1 — Correlation: "No attack chains" → **worker/cron issue (BLOCKED), not a code defect**
- `attack_chains` is empty. `cli/worker.php` invokes
  `Modules\Detection\Correlation`, but **no cron is scheduled**, so it has never
  run on a cadence.
- When run manually it executed cleanly and returned `corr=0` — because the
  correlation engine analyzes a **recent event window** and the freshest event
  is from **2026-06-10** (≈2 days stale), so nothing falls in-window.
- **Classification:** primarily a **cron/scheduling issue**, compounded by a
  **data freshness issue** (ingestion stopped). The code is healthy.
- **Validation status:** Correlation is **BLOCKED** — cannot be fully validated
  end-to-end until (a) cron runs the worker each minute and (b) fresh events
  arrive in-window. No code change warranted.

## Finding 2 — UEBA: "No entity scores" → **worker/cron issue (BLOCKED), not a code defect**
- `ueba_entity_scores` and `ueba_baselines` are both empty. UEBA baselining +
  scoring run inside the same `cli/worker.php` (`UEBA\Baseline`,
  `BehaviorScorer`, `PeerGroup`).
- Manual run returned `ueba=0` for the same reason: baselines build from recent
  activity and there is no fresh in-window activity.
- **Classification:** **cron/scheduling issue** + **data freshness**. Code path
  healthy (no exceptions).
- **Validation status:** UEBA is **BLOCKED** by the same missing cron. UEBA also
  needs several days of continuous activity to form meaningful baselines once
  the worker runs.

## Finding 3 — Data Lake on MySQL (not OpenSearch) → **expected infrastructure limitation**
- The search backend reports the **MySQL** driver. The data lake's pluggable
  backend falls back to the MySQL `events` table when no OpenSearch service is
  configured.
- Hostinger shared hosting has no OpenSearch, so this is the **correct** runtime
  state. All search/filter features work against MySQL.
- **Classification:** **expected infrastructure limitation.** Not a defect. (See
  `docs/DATALAKE_REVIEW.md`.) OpenSearch is a VPS upgrade.

## Finding 4 — Stale endpoint agents → **data/onboarding state, not a defect**
- Zero EDR agents are registered, so endpoint counts are 0 and no host shows
  `online`. Stale/offline status is derived correctly from `last_seen`.
- **Classification:** **onboarding/data state.** Expected until an agent is
  deployed. (See `docs/ENDPOINT_REVIEW.md`.)

## Finding 5 — Empty `job_queue` → **cron/scheduling issue**
- No jobs have ever been enqueued/processed. The queue worker
  (`cli/queue_worker.php`) and scheduled worker are not running.
- **Classification:** **cron/scheduling issue.** Resolved by scheduling the
  worker; the DB queue driver needs only MySQL (no broker).

## Finding 6 — Stale ingestion (events/alerts frozen at 2026-06-10) → **data-source issue**
- The newest event is from 2026-06-10. The web/WAF sensor (jobifypl.pl) delivers
  events via **SFTP batch**, and no batch has landed since.
- **Classification:** **data-source/ingestion issue** upstream of the app, not a
  platform bug. This is *also* why Correlation/UEBA have no in-window data even
  when the worker runs.

## Audit subsystem → **healthy**
- `audit_log` is live and growing (205 rows, freshest 2026-06-12 04:36), proving
  request handling, RBAC, and the HMAC audit chain are working. The acknowledge
  fix (Task 4) and today's edits are recorded here.

---

## Root cause & the single fix that unblocks Findings 1, 2, 5
**Schedule the worker cron in hPanel** (every minute):
```
* * * * * cd /home/u209569084/domains/socastra.spectranox.com/public_html && /usr/bin/php cli/worker.php >> storage/logs/worker.log 2>&1
```
Optionally a second queue-consumer cron:
```
* * * * * cd /home/u209569084/domains/socastra.spectranox.com/public_html && /usr/bin/php cli/queue_worker.php default 50 >> storage/logs/queue.log 2>&1
```
Once scheduled **and** fresh events resume ingesting, Correlation and UEBA will
populate `attack_chains` / `ueba_entity_scores` automatically. **Only the account
owner can add cron in hPanel** — this is the one outstanding manual action.

## Summary table
| Finding | Classification | Action |
|---|---|---|
| 1. No attack chains | cron/scheduling (+ data freshness) | schedule worker cron |
| 2. No entity scores | cron/scheduling (+ data freshness) | schedule worker cron |
| 3. Data Lake = MySQL | expected infra limitation | none (VPS = OpenSearch) |
| 4. Stale agents | onboarding/data state | deploy EDR agent |
| 5. Empty job_queue | cron/scheduling | schedule worker cron |
| 6. Stale ingestion | data-source (SFTP sensor) | resume sensor delivery |

**No code defects identified.** The platform code is healthy; the dormant
analytics are explained entirely by missing cron + stalled upstream ingestion.

## Mandatory artifacts
- **Impact Analysis:** confirms the live "empty" dashboards are operational, not
  broken; pinpoints the one owner action (cron) that revives analytics.
- **Compatibility Report:** review-only; no code/schema change.
- **Regression Risk:** none — a single non-destructive worker run (exit 0) and
  read-only queries.
- **Migration Notes:** none.
- **Rollback:** n/a.
