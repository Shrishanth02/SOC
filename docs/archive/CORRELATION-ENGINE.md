# Correlation Engine 2.0 (Task 3)

Turns disconnected alerts into adversary narratives. Builds on the existing
event-level `Modules\Detection\Correlation` (multi-stage event patterns) with
alert-level correlation: kill-chain stories, an entity relationship graph,
campaign detection, and threat-actor tracking.

All stages run from the worker's per-tenant `Correlation::run` and are guarded
— a missing migration `0003` or transient error never breaks event
correlation. On-demand recompute: `POST /api/v1/correlation/recompute`.

## Components

| Capability | Module | Storage |
|-----------|--------|---------|
| Multi-stage event correlation | `Correlation` (pre-existing) | alerts |
| Kill-chain / ATT&CK-chain stories | `KillChain` | `attack_chains` |
| Entity relationship graph | `EntityGraph` | `entity_relationships` |
| Campaign detection | `CampaignDetector` | `campaigns`, `campaign_members` |
| Threat-actor tracking | `ThreatActorTracker` | `threat_actors`, `actor_sightings` |

## Kill-chain / attack stories

`KillChain` buckets recent tactic-tagged alerts by pivot entity (host → user →
IP), orders them in time, and matches named ATT&CK chain templates as ordered
**subsequences** of the observed tactic sequence. Examples shipped:

- Phishing → Execution → C2 (Initial Access → Execution → Command and Control)
- Credential Access → Lateral Movement → Persistence
- Initial Access → Privilege Escalation → Impact
- Discovery → Collection → Exfiltration
- Execution → Defense Evasion → Persistence

A match produces/updates an `attack_chains` row with the constituent alert ids
and a generated narrative (the "attack story"). API:
`GET /api/v1/correlation/chains`, `…/chains/{id}`.

## Entity relationship graph

`EntityGraph` derives an undirected co-occurrence graph: every pair of entities
appearing together in an alert becomes a weighted edge (`entity_relationships`,
weight increments on repeat). Pivot with
`GET /api/v1/correlation/graph?type=ip&value=1.2.3.4` → node + neighbours for
visualization. Edge extraction is deterministic/canonical so upserts are stable.

## Campaign detection

`CampaignDetector` clusters recent alerts that share infrastructure (IPs,
domains, hashes) via union-find. A cluster becomes a `campaign` only once it
crosses breadth thresholds (≥3 alerts AND ≥2 indicators shared by ≥2 alerts),
avoiding coincidental overlaps. Membership (alerts + indicators) is stored in
`campaign_members`. API: `GET /api/v1/correlation/campaigns`, `…/campaigns/{id}`.

## Threat-actor tracking

`ThreatActorTracker` matches alerts against operator/intel-defined actor
profiles (known ATT&CK techniques and known indicators — **never fabricated**).
A match records an `actor_sightings` row. Create actors via
`POST /api/v1/correlation/actors` or seed from threat-intel sync. API:
`GET /api/v1/correlation/actors`, `…/actors/{id}/sightings`.

## UI

`/correlation` — tabbed: Attack Stories, Campaigns, Threat Actors, Entity Graph
pivot. A "Recompute" button forces a correlation pass for the current tenant.

## Tests

`php tests/run.php Task3Correlation` — kill-chain ordered-subsequence matching,
entity-graph pairwise/canonical edge extraction, and campaign union-find
clustering (including transitive closure).
