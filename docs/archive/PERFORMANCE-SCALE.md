# Performance & Scale (Task 17)

> Application-side complete. High-throughput brokers (Redis, Kafka) and multi-
> node clusters **Require VPS/Container Infrastructure**. The default `db`
> driver needs only MySQL and already supports a multi-worker cluster.

## Event-queue architecture

`core/Queue.php` is a driver-agnostic queue:

| Driver | Backing | When |
|--------|---------|------|
| `db` (default) | MySQL `job_queue` with atomic row claiming | any deployment; multi-worker cluster, no extra infra |
| `redis` | Redis Streams + consumer groups | high-throughput fan-out (**Requires Infra**) |
| `kafka` | partitioned log | 50M+ events/day (**Requires Infra**; rdkafka) |

`redis`/`kafka` fall back to `db` automatically when the extension/broker is
unavailable, so configuration never breaks the app.

## Worker clusters & distributed processing

Run many `cli/queue_worker.php` processes across hosts/containers. Each claims
**disjoint** jobs:
- **db**: `SELECT` a candidate then `UPDATE … WHERE status='queued'` — the
  affected-row count picks a single winner, so no two workers run the same job.
  Stale `claimed` jobs (dead workers) are reclaimed after a visibility timeout.
- **redis**: a Streams consumer group distributes entries across consumers;
  each acknowledges its own.

```bash
# scale the worker cluster (Docker)
docker compose --profile scale up -d --scale queue-worker=8
# or under systemd / k8s: N replicas of `php cli/queue_worker.php default 55`
```

Retries use exponential backoff (`backoffSeconds`, capped at 1h) up to
`max_attempts`, then dead-letter (`status='failed'`).

## Horizontal scaling to 50M+ events/day

| Layer | Scale-out |
|-------|-----------|
| Ingest | stateless `api/v1/{events,integrations}` behind a load balancer |
| Queue | enqueue `process_event` jobs; switch `QUEUE_DRIVER=redis`/`kafka` |
| Workers | add `queue_worker` replicas (linear throughput) |
| Storage | OpenSearch data lake (Task 5) for events; MySQL for relational |
| Cache/limits | Redis for rate-limit + cache (`CACHE_DRIVER=redis`) |

The ingestion path can enqueue rather than process inline:
`Queue::push('default', ['type'=>'process_event','event_id'=>$id])` — then the
worker cluster runs detection asynchronously, decoupling ingest latency from
detection cost.

## Configuration (`.env`)
```
QUEUE_DRIVER=db            # db | redis | kafka
QUEUE_BUDGET_SECONDS=50
QUEUE_GROUP=spx-workers    # redis consumer group
REDIS_HOST=127.0.0.1
```

## Migration
`0009_task17_queue.sql` (additive): `job_queue` table (DB driver). Redis/Kafka
need no schema.

## Tests
`php tests/run.php Task17Queue` — backoff curve + cap, worker identity, and
driver selection/fallback.
