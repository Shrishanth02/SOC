# Threat Hunting Platform (Task 8)

SOC-analyst hunting on top of the existing KQL-lite search. Adds five hunt
modes via `Modules\Hunt\HuntEngine`, surfaced at `/hunt` and
`POST /api/v1/hunt` (the default/absent `mode` keeps the original KQL-lite path
unchanged).

## Hunt modes

| Mode | Request | What it does |
|------|---------|--------------|
| `kql` (default) | `{ q, window }` | field:value / wildcard / free-text event search (unchanged) |
| `sigma` | `{ mode:'sigma', rule:'<YAML>', hours }` | compile a pasted Sigma rule and find matching recent events |
| `ioc` | `{ mode:'ioc', values:[...], hours }` | hunt events containing IOC values (empty → hunt your IOC database) |
| `timeline` | `{ mode:'timeline', type, value, hours }` | chronological event timeline for an entity |
| `attack` | `{ mode:'attack', value:'T1059'|'Execution', hours }` | events + alerts for a technique or tactic |
| `entity` | `{ mode:'entity', type, value, hours }` | activity profile: counts by category, related entities, IOC match |

`type` ∈ `ip | user | host`. All hunts are tenant-scoped and bounded
(Sigma scan caps at 5000 events; results cap at the `limit`).

## API examples
```bash
# Sigma hunt
curl -X POST /api/v1/hunt -H 'Content-Type: application/json' -d '{
  "mode":"sigma","hours":168,
  "rule":"title: Enc PS\nlogsource:\n  category: process\ndetection:\n  sel:\n    command_line|contains: -enc\n  condition: sel\n"}'

# Entity profile
curl -X POST /api/v1/hunt -d '{"mode":"entity","type":"ip","value":"10.0.0.5","hours":720}'

# ATT&CK technique hunt
curl -X POST /api/v1/hunt -d '{"mode":"attack","value":"T1059.001"}'
```

## UI
`/hunt` gains mode tabs (KQL / Sigma / IOC / Timeline / ATT&CK / Entity). Sigma
shows a YAML textarea; timeline/entity show an entity-type selector; entity
renders a profile card (event counts, high-severity, first seen, related
entities, IOC match) above the results table. The existing "Ask AI" → query and
CSV export are retained.

## Tests
`php tests/run.php Task8Hunt` — entity-type → column mapping and ATT&CK
technique-vs-tactic detection (the routing logic). Sigma matching itself is
covered by the detection-engine tests.
