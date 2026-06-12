# Security Data Lake Review (Task 8)

_Spectranox SOC · 2026-06-12_

## What this module is
`views/datalake.php` is a free-text / `field:value` search over the security
event store. Backend: `GET /api/v1/search/status` (driver) and
`POST /api/v1/search` (query). Tenant-scoped.

## Backend driver — the "MySQL fallback" finding, classified
The status pill shows the active driver. On this deployment it reports **MySQL**
(not OpenSearch).

**Classification: expected infrastructure limitation, not a defect.**
- The data lake has a pluggable backend. When OpenSearch/Elasticsearch is not
  configured, it transparently falls back to querying the MySQL `events` table.
- On Hostinger shared hosting there is no OpenSearch service, so MySQL fallback
  is the correct, working configuration.
- All search/severity/category filters function against MySQL; results are
  identical in content, only full-text scale/speed differ.

## Change made this task — empty-state guidance
Previously the table only showed "No matching events" after a search and gave no
pre-search guidance or backend explanation. Added:
1. **Pre-search state** (`!searched`): explains how to query (`action:sqli*`),
   and — when the driver is MySQL — clarifies the fallback is expected and that
   OpenSearch is a VPS upgrade.
2. **Richer no-match state**: suggests broadening filters and notes events
   populate once the sensor/agent ingests (helps on fresh deploys).

No backend/query logic changed; this is presentation-only.

## How it works / processing flow
1. Events land in `events` (from web sensor, EDR agent, ingest API).
2. `search/status` reports the active driver + index name.
3. `search` builds a tenant-scoped query (free text → message/url/cmdline LIKE;
   `field:value` → column filters) with severity/category constraints, `size`
   capped at 200.
4. Hits render newest-first with severity, category, src_ip, user, message.

## Shared-hosting limits / VPS advantages
- **Shared hosting:** MySQL-backed search; fine for current event volume, but
  full-text scans get slower as the table grows.
- **VPS / OpenSearch:** inverted-index full-text, aggregations, sub-second search
  over millions of events, retention tiering. The fallback is forward-compatible
  — pointing the driver at OpenSearch requires no UI change.

## Mandatory artifacts
- **Impact Analysis:** clearer first-run UX; analysts understand the backend and
  how to query. The MySQL fallback is documented as normal.
- **Compatibility Report:** additive, presentation-only. No API/schema change.
- **Regression Risk:** very low — two template rows in `views/datalake.php`,
  `php -l` clean.
- **Migration Notes:** none.
- **Rollback:** restore `views/datalake.php.bak.tr`.
