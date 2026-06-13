# Spectranox — Final Performance Review (Verified 2026-06-13)

Context: shared hosting (MySQL/InnoDB, PHP 8.1, no Redis/Kafka/OpenSearch cluster).

## Query performance
- **Hot tables indexed for the real query patterns.** `events`: (tenant,time), (tenant,sev,time), (tenant,src_ip,time), (tenant,user,time), (tenant,action,time), **(tenant,mitre_technique,time)**, **(tenant,category,time)**. `alerts`: (tenant,status,sev), (tenant,created_at), **(tenant,severity,created_at)**, **(tenant,mitre_tactic,last_seen)**, (tenant,correlation_id). `iocs`: unique (tenant,kind,value), (kind,value,enabled). `login_history`: (user,time), (tenant,time), **(tenant,username,time)**. (Bold = added in mig 0019.)
- **EXPLAIN-verified:** KillChain tactic query → `idx_alerts_tactic` (range); technique hunt → `idx_events_technique` (range); UEBA category baseline → `idx_events_category` (range); alert severity/time → `idx_alerts_sev_time` (range). No full-table scans on the hot paths.
- **Residual:** `EntityRisk` alert-pressure uses JSON `LIKE` (worker-only, off hot path) — fine at current volume; generated-column index is the scale-up path.

## Ingestion hot path (`Detection\Engine::processEvent`)
- Rules (Sigma/YARA) loaded **once** per process in the constructor — not per event.
- Per event: IOC lookups (indexed, ≤5 single-row), in-memory Sigma/YARA matching, ≤2 UEBA baseline queries (indexed). Bounded, no N+1, **no external calls** on the hot path. Verified.

## Worker performance
- Runs every minute with a **45s deadline guard** (`WORKER_BUDGET_SECONDS`) and a per-tenant correlation **cursor** to prevent starvation. Heavy jobs are minute-gated (spread across the hour) so no single tick is overloaded.
- `EntityRisk`/`Anomaly` issue per-entity queries (worker-side, bounded by scored-entity count); acceptable on shared hosting, candidates for batching only at large tenant counts.

## Queue performance
- `Queue` abstraction supports db / redis / kafka drivers; db-sync default works on shared hosting; redis/kafka activate on infra without code change. Budgeted drain (`runQueued`) per worker tick.

## Storage growth & retention
- **Daily batched prune (02:10)** across **every** growth table — events (`RETENTION_EVENTS` 90d), alerts (365d), audit_log (2555d), **login_history (180d, newly covered)** — in bounded `LIMIT 5000` loops (≤10 per table, deadline-aware). Prevents table locks / runaway growth on shared hosting.
- IOC corpus (~46k) is bounded by feed contents + `Intel\Aging` retirement of stale indicators.

## Retention impact
- Pruning is incremental and capped per run; worst case it makes progress over successive nights rather than one long lock. Tunable entirely via `RETENTION_*` env.

## Verdict
Application-side performance is **production-ready for shared hosting** at small/medium tenant + event volumes.
The deliberate ceiling is single-node MySQL; horizontal scale (OpenSearch/Kafka) is infrastructure, with
app-side adapters already in place.
