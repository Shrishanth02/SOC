# Security Data Lake (Task 5)

> **Requires VPS/Container Infrastructure** at runtime. The application side is
> fully implemented and ships enabled-on-config; without OpenSearch the platform
> transparently uses MySQL.

## Architecture

| Store | Holds | Why |
|-------|-------|-----|
| **MySQL** | config, users, tenants, cases, detections, metadata | relational source of truth |
| **OpenSearch** (optional) | events, logs, telemetry, alert mirror | high-volume time-series, 10M+/day |

A single environment switch (`SEARCH_DRIVER`) selects the backend. Code never
branches on it — `Modules\Search\SearchService` presents one interface.

## Components

- `core/OpenSearch.php` — curl client (index, bulk, search) with basic-auth and
  TLS controls; `enabled()` is false unless `SEARCH_DRIVER=opensearch` and a
  host is set. Never throws — callers fall back to MySQL.
- `Modules\Search\SearchService` — facade: write-through `indexEvent`, pure
  `buildQuery` DSL builder, and `searchEvents` with a MySQL fallback returning
  the identical shape.
- Ingestion (`api/v1/events.php`) write-through-indexes each normalized event
  to the lake when enabled (guarded, non-fatal — MySQL write always happens).
- `api/v1/search.php` + `/datalake` UI — backend status and event search.

## Index lifecycle (hot/warm/cold)

`deploy/opensearch/events-ilm-policy.json` defines an ISM policy:
hot (rollover 30 GB / 1 d) → warm (7 d, 0 replicas, force-merge) → cold (30 d,
read-only) → delete (90 d). `events-index-template.json` sets `best_compression`,
typed mappings (ip/keyword/date), and the rollover alias. See
`deploy/opensearch/README.md` for provisioning commands.

## Enabling

```
SEARCH_DRIVER=opensearch
OPENSEARCH_HOST=https://your-cluster:9200
OPENSEARCH_USER=admin
OPENSEARCH_PASS=•••
OPENSEARCH_INDEX_PREFIX=spectranox
```
Local dev cluster: `docker compose --profile datalake up -d`.

## Scale to 10M+ events/day

- Bulk indexing (`OpenSearch::bulk`) for batch ingestion paths.
- Rollover + ILM keep shards bounded; warm/cold tiers cut cost.
- 3-shard hot indices; scale shards/nodes with volume.
- MySQL retention (worker, Task baseline) still prunes the relational copy;
  OpenSearch retention is governed by the ISM delete phase.

## Tests

`php tests/run.php Task5Search` — driver selection (MySQL default) and the
query-DSL builder (tenant scoping, term/range filters, size clamping).
