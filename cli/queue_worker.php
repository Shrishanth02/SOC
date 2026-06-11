<?php
/**
 * Spectranox queue worker (Task 17) — horizontal-scale consumer.
 *
 *   php cli/queue_worker.php [queue] [budget_seconds]
 *
 * Run N of these across hosts/containers to form a worker cluster. Each claims
 * disjoint jobs (atomic DB claim, or a Redis Streams consumer group), so
 * throughput scales linearly with worker count. Self-budgeted for cron/LVE.
 *
 * Drivers: QUEUE_DRIVER = db (default) | redis | kafka. The brokers
 * **Require VPS/Container Infrastructure**; `db` needs only MySQL.
 */
declare(strict_types=1);

define('BASE_PATH', dirname(__DIR__));
require BASE_PATH . '/config/bootstrap.php';

use Spectranox\Core\{Queue, DB, Logger};
use Spectranox\Modules\Detection\Engine as DetectionEngine;

$queue  = $argv[1] ?? 'default';
$budget = (int)($argv[2] ?? env('QUEUE_BUDGET_SECONDS', '50'));
$worker = Queue::workerId();
$deadline = microtime(true) + $budget;
$driver = Queue::driver();

$processed = 0; $failed = 0;

// One worker per cycle reclaims stale jobs (dead-worker recovery) on the db driver.
if ($driver === 'db') { try { Queue::reclaimStale(300); } catch (\Throwable $e) {} }

$engine = null;
$handle = function (array $payload) use (&$engine): void {
    $type = $payload['type'] ?? 'noop';
    switch ($type) {
        case 'process_event':
            $engine ??= new DetectionEngine();
            $eid = $payload['event_id'] ?? null;
            if ($eid) {
                $row = DB::first("SELECT * FROM events WHERE id=:i", ['i' => $eid]);
                if ($row) $engine->processEvent($row);
            }
            break;
        case 'noop':
        default:
            // Extension point: register more job types here.
            break;
    }
};

if ($driver === 'redis') {
    $group = (string)env('QUEUE_GROUP', 'spx-workers');
    while (microtime(true) < $deadline) {
        $jobs = Queue::redisConsume($queue, $group, $worker, 50);
        if (!$jobs) break;
        foreach ($jobs as $job) {
            try { $handle($job['payload']); Queue::redisAck($queue, $group, $job['id']); $processed++; }
            catch (\Throwable $e) { $failed++; Logger::warn('queue_job_failed', ['err' => $e->getMessage()]); }
        }
    }
} else {
    // DB worker-cluster claim loop.
    while (microtime(true) < $deadline) {
        $job = Queue::claim($queue, $worker);
        if (!$job) { break; }
        try {
            $handle(json_decode((string)$job['payload'], true) ?: []);
            Queue::ack((int)$job['id']);
            $processed++;
        } catch (\Throwable $e) {
            Queue::fail((int)$job['id'], $e->getMessage());
            $failed++;
        }
    }
}

$depth = $driver === 'db' ? Queue::depth($queue) : -1;
Logger::info('queue_worker_cycle', ['driver' => $driver, 'queue' => $queue, 'processed' => $processed, 'failed' => $failed, 'depth' => $depth, 'worker' => $worker]);
fprintf(STDOUT, "[%s] queue=%s driver=%s processed=%d failed=%d depth=%d\n", date('c'), $queue, $driver, $processed, $failed, $depth);
