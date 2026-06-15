# Advanced Case Management (Task 10)

Completes the case workflow on top of the existing lifecycle/SLA/notes/evidence
baseline with timeline reconstruction, per-case ATT&CK mapping, and
case-to-case linking. Backward compatible — existing case features are unchanged.

## Timeline reconstruction
`Manager::timeline(tenant, caseId)` merges every relevant activity into one
chronological view: case open/close, attached alerts, the events those alerts
reference, analyst notes, and evidence uploads. The merge/sort is a pure,
unit-tested helper (`Manager::mergeTimeline`). UI: a vertical timeline on the
case page, color-coded by item type.

## ATT&CK mapping
`Manager::attackMapping(tenant, caseId)` aggregates the MITRE techniques/tactics
of the case's attached alerts (with counts) and persists them to
`cases.mitre_techniques`. UI: a technique chip cloud in the case sidebar.

## Case-to-case linking
`case_links` relates cases with a typed relation
(`related | duplicate | parent | child | merged_from`). `Manager::linkCase` /
`unlinkCase` / `links` manage and list links (both directions, tenant-scoped).
UI: a "Linked cases" panel with an inline link form.

## API
| Method | Path | Purpose |
|--------|------|---------|
| GET | `/api/v1/cases/{id}/timeline` | reconstructed timeline |
| GET | `/api/v1/cases/{id}/attack` | per-case ATT&CK mapping (and persist) |
| GET | `/api/v1/cases/{id}/links` | linked cases |
| POST | `/api/v1/cases/{id}/link` | link another case (`linked_case_id`, `relation`) |
| POST | `/api/v1/cases/{id}/unlink` | remove a link |

## Migration
`0006_task10_cases.sql` (additive): `case_links` table + `cases.mitre_techniques`
JSON column. No existing column/table changed.

## Tests
`php tests/run.php Task10Cases` — timeline merge ordering, skipping items
without timestamps, and field normalization.
