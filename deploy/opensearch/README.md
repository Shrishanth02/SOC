# OpenSearch Security Data Lake — provisioning

> **Requires VPS/Container Infrastructure.** OpenSearch is an optional,
> high-volume event/log/telemetry store. Without it, Spectranox uses the MySQL
> `events` table (fine for small/medium volume). Enable it for 10M+ events/day.

## 1. Run OpenSearch
A single-node dev cluster ships in `docker-compose.yml` (service `opensearch`,
profile `datalake`):

```bash
docker compose --profile datalake up -d opensearch opensearch-dashboards
```

For production use a managed cluster (AWS OpenSearch Service) or a 3+ node
self-managed cluster with dedicated master/data/coordinating roles.

## 2. Load the ISM policy and index template

```bash
OS=https://localhost:9200
AUTH='-u admin:admin -k'

# Index State Management (hot/warm/cold/delete) policy
curl $AUTH -XPUT "$OS/_plugins/_ism/policies/spectranox-events-ilm" \
  -H 'Content-Type: application/json' \
  -d @deploy/opensearch/events-ilm-policy.json

# Index template (mappings + compression + rollover alias)
curl $AUTH -XPUT "$OS/_index_template/spectranox-events" \
  -H 'Content-Type: application/json' \
  -d @deploy/opensearch/events-index-template.json

# Bootstrap the first rollover index + write alias
curl $AUTH -XPUT "$OS/spectranox-events-000001" \
  -H 'Content-Type: application/json' \
  -d '{ "aliases": { "spectranox-events": { "is_write_index": true } } }'
```

## 3. Point Spectranox at it (`.env`)

```
SEARCH_DRIVER=opensearch
OPENSEARCH_HOST=https://localhost:9200
OPENSEARCH_USER=admin
OPENSEARCH_PASS=admin
OPENSEARCH_INDEX_PREFIX=spectranox
OPENSEARCH_VERIFY_TLS=false        # true in production with real certs
```

With `SEARCH_DRIVER=opensearch`, event ingestion write-through-indexes to the
data lake and `/datalake` + the search API query OpenSearch. Set back to
`mysql` (or unset) to fall back instantly — MySQL remains the source of truth
for config/users/cases.

## Storage tiers (ILM)
| Tier | Age | Behavior |
|------|-----|----------|
| hot  | 0–7d | active writes; rollover at 30 GB / 1 day |
| warm | 7–30d | 0 replicas, force-merged to 1 segment |
| cold | 30–90d | read-only |
| delete | >90d | removed (tune to your retention policy) |
