# Detection Engine 2.0 (Task 2)

Enterprise detection capabilities layered on the existing Sigma engine. All
additions are backward compatible — installs without migration `0002` keep
evaluating production rules exactly as before (the engine falls back to the
pre-migration query and skips the new features).

## Capabilities

| Capability | Where |
|-----------|-------|
| Sigma rule engine | `core/Sigma.php` (pre-existing) |
| Custom rule builder | `views/detections/editor.php` (pre-existing) |
| ATT&CK mapping | `detections.mitre_tactics` / `mitre_techniques` |
| Rule versioning | `detection_versions` + auto-snapshot on create/update |
| Simulation (shadow) mode | `detection_simulations` — shadow rules log would-fire, don't alert |
| Rule testing framework | `Modules\Detection\RuleTester` + `detection_tests` |
| Rule dependency management | `Modules\Detection\DependencyManager` + `detections.depends_on` |
| Rule performance scoring | `Modules\Detection\PerformanceScorer` + `detections.perf_score` |
| ATT&CK coverage dashboard | `Modules\Detection\Coverage` + `/detections/coverage` |

## Simulation (shadow) mode

A rule with `status = 'shadow'` is evaluated against live traffic but records
matches into `detection_simulations` instead of creating alerts. This lets you
measure a rule's hit volume and false-positive shape before promoting it to
`production`. Promote via `POST /api/v1/detections/{id}/promote`.

> Behavior change vs. baseline: previously `shadow` rules created real alerts
> identical to `production`. They now simulate. Rollback: set such rules back to
> `production`, or drop migration `0002` to restore the prior code path.

## Rule versioning

Every create snapshots version 1; every update snapshots the prior body into
`detection_versions` (with an optional `change_note`) and increments
`detections.version`. History: `GET /api/v1/detections/{id}/versions`.

## Testing framework

Attach regression cases to a rule — a sample event plus the expected outcome:

```
POST /api/v1/detections/{id}/tests
{ "name": "encoded ps fires", "expect_match": true,
  "sample_event": { "category": "process", "process_name": "powershell.exe",
                    "command_line": "powershell -enc ZQ==" } }

POST /api/v1/detections/{id}/tests/run     # runs all cases, sets test_status
```

`test_status` resets to `untested` whenever the rule body changes, so edits
can't silently break coverage.

## Dependency management (meta-rules)

A rule may declare prerequisites: other rules (by `sigma_id`) that must have
recently fired for an overlapping entity before this rule alerts.

```
POST /api/v1/detections/{id}/dependencies
{ "depends_on": ["initial_access_phishing_link"] }
```

`DependencyManager::validate` rejects unknown dependencies and cycles. At
evaluation time, a production rule with `depends_on` only alerts when
`prerequisitesSatisfied` confirms a recent prerequisite alert sharing an
entity (24h window). Fails open if the check errors.

## Performance scoring

`perf_score` (0–100) = 0.6·fidelity + 0.4·productivity − cost_penalty:
- **fidelity** = 1 − (false-positive alert rate)
- **productivity** = firing frequency (dead rules score 0)
- **cost_penalty** = up to 20 pts for slow rules (sampled `avg_eval_us`)

Recompute on demand (`POST /api/v1/detections/recompute-perf`) or hourly via
the worker (minute 15). View: `GET /api/v1/detections/performance` (worst
first).

## ATT&CK coverage dashboard

`GET /api/v1/detections/coverage[?include_shadow=1]` aggregates production
(optionally shadow) rules by tactic/technique. UI at `/detections/coverage`
shows covered techniques per tactic, rule counts, and gap cells. This is
*coverage* (what you can detect); `/attack` shows *observed* technique activity.

## Detection sources

Rules target sources via Sigma `logsource.category`: `process`, `network`,
`authentication`, `web`, `file`, plus `cloud`, `email`, and `database` log
categories. The ingestion pipeline normalizes events to these categories
(see `api/v1/events.php`).

## Scale

`detections` is indexed by `(tenant_id, status)` and the engine compiles rules
once per worker cycle; the schema and pipeline support 1000+ rules. For very
large libraries on high event volume, see Task 17 (queue/worker clustering —
Requires VPS/Container Infrastructure).

## Tests

`php tests/run.php Task2Detection` — Sigma evaluation, dependency cycle
detection, topological ordering, and the performance-scoring formula.
