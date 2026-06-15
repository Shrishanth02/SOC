# UEBA 2.0 (Task 4)

Advanced user & entity behavioral analytics built on the existing rolling
baselines. Pure-PHP ML (no external services) so it runs anywhere the platform
runs. Additive and guarded — installs without migration `0004` keep the
baseline z-score anomaly path unchanged.

## ML primitives (`modules/UEBA/ML`)

| Model | File | Use |
|-------|------|-----|
| Isolation Forest | `IsolationForest.php` | multivariate behavioral outliers |
| DBSCAN | `DBSCAN.php` | peer-group clustering; noise = peer outliers |
| EWMA time-series | `TimeSeries.php` | adaptive metric spike detection |

All three are dependency-free and unit-tested (`tests/Task4UebaTest.php`).

## Scoring pipeline (`modules/UEBA`)

- **BehaviorScorer** — builds a per-user feature matrix (event volume, failed/
  success logins, IP/host fan-out, after-hours, high-severity) over 14 days,
  runs the Isolation Forest across the population for a behavior score, folds in
  ATO and insider sub-scores, and persists an **adaptive** risk score
  (`ueba_entity_scores`, EWMA-blended with the prior). Classifies entities
  (user / service_account / admin) so service accounts are scored in context.
- **AccountTakeover** — impossible travel / new geography (from Task 1
  `login_history`), failed→success bursts, and many-source-IP sign-ins.
- **InsiderThreat** — after-hours ratio, data-access fan-out (exfil proxy),
  and sensitive/high-severity access.
- **PeerGroup** — groups users by role, z-normalizes features, runs DBSCAN, and
  flags noise-label users as peer outliers (`ueba_peer_groups`,
  `ueba_entity_scores.peer_outlier`).

## Storage

`ueba_entity_scores` (risk/behavior/ato/insider + factors per entity),
`ueba_peer_groups` (per-role feature stats + outliers), and adaptive
`ewma_value`/`ewma_var` columns on the existing `ueba_baselines`.

## Scheduling

The worker runs behavioral scoring + peer-group analysis hourly (minute 25),
across all active tenants. On-demand: `POST /api/v1/ueba/recompute`.

## API & UI

- `GET /api/v1/ueba/entities` — risk leaderboard.
- `GET /api/v1/ueba/entity?key=<user>` — full factor breakdown.
- `GET /api/v1/ueba/peer-groups` — peer baselines + outliers.
- UI `/ueba` — risk leaderboard + peer-group outlier view.

## Tests

`php tests/run.php Task4Ueba` — Isolation Forest outlier separation, c(n)
normalization, DBSCAN clustering + noise labeling, EWMA spike detection, and
account classification.
