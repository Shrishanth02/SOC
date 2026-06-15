# Threat Intelligence Platform (Task 7)

Enterprise TIP built on the existing intel modules. Adds MISP, OpenCTI, CIRCL,
and GreyNoise connectors, a STIX/TAXII pipeline, and an IOC
enrichment/reputation/aging/scoring layer. Backward compatible — the existing
AbuseIPDB / VirusTotal / OTX integrations and file-feed runner are unchanged.

## Connectors (`modules/Intel`)

| Provider | Module | Auth | Use |
|----------|--------|------|-----|
| AbuseIPDB | `AbuseIPDB` (existing) | key | IP reputation |
| VirusTotal | `VirusTotal` (existing) | key | IP/URL/file |
| AlienVault OTX | `OTX` (existing) | key | pulses |
| **GreyNoise** | `GreyNoise` | optional key | IP noise/RIOT classification |
| **CIRCL hashlookup** | `CIRCL` | none | known-file (benign) signal |
| **MISP** | `MISP` | key | `/attributes/restSearch` → IOCs |
| **OpenCTI** | `OpenCTI` | key | GraphQL indicators → IOCs |

## Standards: STIX / TAXII

- `Stix` — pure STIX 2.x indicator-pattern parser (shared, unit-tested);
  extracts IOCs from bundles / object lists and from individual patterns
  (handles compound `AND`/`OR`).
- `Taxii` — TAXII 2.1 client: discovery, list collections, poll a collection's
  objects (a STIX bundle) with optional `added_after` incremental polling.

Configure as feeds (`intel_feeds.format` now includes `taxii`, `misp_api`,
`opencti`) with provider settings in the new `intel_feeds.config` JSON:
```json
// TAXII feed config
{ "url": "https://server/taxii2/api1", "collection": "<uuid>", "auth": "Bearer <token>" }
// MISP feed config
{ "url": "https://misp.example", "apikey": "<key>", "tags": ["tlp:white"], "last": "7d" }
// OpenCTI feed config
{ "url": "https://opencti.example", "apikey": "<key>", "first": 200 }
```
The worker's feed runner polls due feeds automatically (existing schedule).

## Enrichment, reputation, aging, scoring

- `Enrichment::enrich(kind, value, tenant?)` — queries the providers relevant to
  the indicator kind, **caches** each provider result
  (`intel_enrichment_cache`, 6h TTL, rate-limit friendly), aggregates a
  per-provider reputation map + malicious-verdict count, computes a composite
  score, and persists `score`/`reputation`/`last_enriched_at` on the IOC.
- `IocScoring` (pure) — `agedConfidence` (half-life decay, default 30d) and
  `compositeScore` (aged confidence + provider verdicts + local hits). Stale
  indicators fall below `RETIRE_BELOW` and are retired.
- `Aging::run()` — worker maintenance (minute 35): recompute every enabled
  IOC's score, set `aged`, and disable expired / sub-threshold indicators.

## API

- `GET /api/v1/intel/lookup?value=…` — multi-source verdict (now incl.
  GreyNoise for IPs, CIRCL for hashes).
- `POST /api/v1/intel/enrich {value, kind?}` — full reputation + composite score.
- `POST /api/v1/intel/feeds/{id}/run` — run a feed now (incl. TAXII/MISP/OpenCTI).

## Configuration (`.env`)
Existing keys reused: `ABUSEIPDB_API_KEY`, `VIRUSTOTAL_API_KEY`, `OTX_API_KEY`,
`GREYNOISE_API_KEY` (already present). MISP/OpenCTI/TAXII credentials live in the
per-feed `config` JSON (not global env), so multiple instances can coexist.

## Migration
`0005_task7_intel.sql` (additive): `iocs.score/reputation/last_enriched_at/aged`,
`intel_feeds.config`, extended `intel_feeds.format` ENUM, and
`intel_enrichment_cache`. No existing column/table removed.

## Tests
`php tests/run.php Task7Intel` — STIX pattern parsing + bundle extraction, IOC
aging decay, composite scoring/retirement, and provider routing.
