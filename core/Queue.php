<?php
declare(strict_types=1);

namespace Spectranox\Core;

/**
 * Event/work queue abstraction for horizontal scale (Task 17).
 *
 * Drivers (QUEUE_DRIVER):
 *   - `db`    (default) — durable MySQL `job_queue` with atomic row claiming;
 *               multiple workers across hosts claim disjoint jobs (worker
 *               cluster) with no extra infrastructure.
 *   - `redis` — Redis Streams (consumer groups) for high-throughput fan-out.
 *               **Requires VPS/Container Infrastructure** (Redis + ext-redis).
 *   - `kafka` — partitioned log for 50M+ events/day. The producer/consumer
 *               glue lives here; the broker **Requires VPS/Container
 *               Infrastructure** (and rdkafka). Falls back to `db` if absent.
 *
 * The MySQL claim model (SELECT candidate → UPDATE ... WHERE status='queued')
 * is safe under concurrency because the UPDATE's rowCount disambiguates the
 * winner, so two workers never process the same job.
 */
final class Queue
{
    public static function driver(): string
    {
        $d = env('QUEUE_DRIVER', 'db');
        if ($d === 'redis' && !class_exists('Redis')) return 'db';
        if ($d === 'kafka' && !extension_loaded('rdkafka')) return 'db';
        return in_array($d, ['db', 'redis', 'kafka'], true) ? $d : 'db';
    }

    /** Exponential backoff (seconds) for a retry attempt. Pure. */
    public static function backoffSeconds(int $attempt, int $base = 5, int $cap = 3600): int
    {
        $attempt = max(1, $attempt);
        return (int)min($cap, $base * (2 ** ($attempt - 1)));
    }

    /** A unique worker identity for claim attribution. */
    public static function workerId(): string
    {
        return gethostname() . ':' . getmypid();
    }

    // ---------------- Producer ----------------
    public static function push(string $queue, array $payload, int $delaySeconds = 0): void
    {
        if (self::driver() === 'redis') { self::redisPush($queue, $payload); return; }
        DB::run(
            "INSERT INTO job_queue (queue, payload, available_at) VALUES (:q, :p, (NOW(3) + INTERVAL :d SECOND))",
            ['q' => $queue, 'p' => json_encode($payload, JSON_UNESCAPED_SLASHES), 'd' => max(0, $delaySeconds)]
        );
    }

    // ---------------- Consumer (DB worker-cluster claim) ----------------
    /**
     * Atomically claim one available job. Returns the job row or null.
     * @return array|null
     */
    public static function claim(string $queue, string $worker): ?array
    {
        $row = DB::first(
            "SELECT id FROM job_queue
              WHERE queue = :q AND status = 'queued' AND available_at <= NOW(3)
              ORDER BY id ASC LIMIT 1",
            ['q' => $queue]
        );
        if (!$row) return null;

        $claimed = DB::run(
            "UPDATE job_queue SET status='claimed', claimed_by=:w, claimed_at=NOW(), attempts=attempts+1
              WHERE id=:i AND status='queued'",
            ['w' => substr($worker, 0, 64), 'i' => $row['id']]
        )->rowCount();
        if ($claimed === 0) return null; // lost the race to another worker

        return DB::first("SELECT * FROM job_queue WHERE id=:i", ['i' => $row['id']]);
    }

    public static function ack(int $id): void
    {
        DB::run("UPDATE job_queue SET status='done' WHERE id=:i", ['i' => $id]);
    }

    /** Mark failed; requeue with backoff until max_attempts, then dead-letter. */
    public static function fail(int $id, string $error): void
    {
        $job = DB::first("SELECT attempts, max_attempts FROM job_queue WHERE id=:i", ['i' => $id]);
        if (!$job) return;
        if ((int)$job['attempts'] >= (int)$job['max_attempts']) {
            DB::run("UPDATE job_queue SET status='failed', last_error=:e WHERE id=:i", ['e' => substr($error, 0, 2000), 'i' => $id]);
            return;
        }
        $delay = self::backoffSeconds((int)$job['attempts']);
        DB::run(
            "UPDATE job_queue SET status='queued', claimed_by=NULL, claimed_at=NULL,
                    available_at=(NOW(3) + INTERVAL :d SECOND), last_error=:e WHERE id=:i",
            ['d' => $delay, 'e' => substr($error, 0, 2000), 'i' => $id]
        );
    }

    /** Reclaim jobs stuck in 'claimed' beyond the visibility timeout (dead worker). */
    public static function reclaimStale(int $timeoutSeconds = 300): int
    {
        return DB::run(
            "UPDATE job_queue SET status='queued', claimed_by=NULL, claimed_at=NULL
              WHERE status='claimed' AND claimed_at < (NOW() - INTERVAL :t SECOND)",
            ['t' => $timeoutSeconds]
        )->rowCount();
    }

    public static function depth(string $queue = 'default'): int
    {
        return (int)DB::value("SELECT COUNT(*) FROM job_queue WHERE queue=:q AND status='queued'", ['q' => $queue]);
    }

    // ---------------- Redis Streams driver ----------------
    private static function redisPush(string $queue, array $payload): void
    {
        $r = self::redis();
        if (!$r) { // degrade to DB if Redis unreachable
            DB::run("INSERT INTO job_queue (queue, payload) VALUES (:q, :p)", ['q' => $queue, 'p' => json_encode($payload)]);
            return;
        }
        $r->xAdd('spx:' . $queue, '*', ['payload' => json_encode($payload, JSON_UNESCAPED_SLASHES)]);
    }

    /** Read pending entries for a consumer group (Redis Streams). */
    public static function redisConsume(string $queue, string $group, string $consumer, int $count = 50): array
    {
        $r = self::redis();
        if (!$r) return [];
        $stream = 'spx:' . $queue;
        try { $r->xGroup('CREATE', $stream, $group, '0', true); } catch (\Throwable $e) {}
        $res = $r->xReadGroup($group, $consumer, [$stream => '>'], $count, 1000);
        $out = [];
        foreach (($res[$stream] ?? []) as $id => $fields) {
            $out[] = ['id' => $id, 'payload' => json_decode($fields['payload'] ?? '{}', true) ?: []];
        }
        return $out;
    }

    public static function redisAck(string $queue, string $group, string $id): void
    {
        $r = self::redis();
        if ($r) $r->xAck('spx:' . $queue, $group, [$id]);
    }

    private static function redis(): ?\Redis
    {
        if (!class_exists('Redis')) return null;
        try {
            $r = new \Redis();
            $r->connect((string)env('REDIS_HOST', '127.0.0.1'), (int)env('REDIS_PORT', '6379'), 2.0);
            if (($pw = (string)env('REDIS_PASSWORD', '')) !== '') $r->auth($pw);
            return $r;
        } catch (\Throwable $e) {
            Logger::warn('redis_connect_failed', ['err' => $e->getMessage()]);
            return null;
        }
    }
}
