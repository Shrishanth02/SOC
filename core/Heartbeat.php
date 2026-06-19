<?php
declare(strict_types=1);

namespace Spectranox\Core;

/**
 * Worker liveness heartbeat. The worker calls beat() every run; the dashboard
 * reads status() to surface health. A heartbeat older than STALE_SECONDS means
 * the cron has stopped and the async pipeline (email, correlation, UEBA, SLA,
 * digest) is silently halted. Audit is written ONLY on a status transition
 * (ok⇄error / first run) — never once per minute.
 */
final class Heartbeat
{
    public const STALE_SECONDS = 300; // 5 minutes

    /** Record a run. $status = 'ok' | 'error'. Never throws to the caller. */
    public static function beat(string $name, string $status = 'ok', ?int $durationMs = null, array $detail = []): void
    {
        try {
            $prev = DB::first("SELECT last_status FROM worker_heartbeat WHERE name = :n", ['n' => $name]);
            DB::run(
                "REPLACE INTO worker_heartbeat (name, last_run_at, last_status, duration_ms, detail)
                 VALUES (:n, NOW(), :s, :d, :t)",
                ['n' => $name, 's' => $status, 'd' => $durationMs, 't' => json_encode($detail, JSON_UNESCAPED_SLASHES)]
            );
            $prevStatus = $prev['last_status'] ?? null;
            if ($prevStatus !== $status) {
                Audit::log('worker.health', 'worker', $name, $status === 'ok' ? 'success' : 'failure',
                    ['status' => $status, 'previous' => $prevStatus]);
            }
        } catch (\Throwable $e) {
            Logger::warn('heartbeat_failed', ['name' => $name, 'err' => $e->getMessage()]);
        }
    }

    /**
     * Health of a named worker for dashboards/health checks.
     * @return array{name:string,healthy:bool,state:string,age_seconds:?int,last_run_at:?string,last_status:?string,duration_ms:?int}
     */
    public static function status(string $name = 'worker'): array
    {
        $r = DB::first(
            "SELECT last_run_at, last_status, duration_ms, TIMESTAMPDIFF(SECOND, last_run_at, NOW()) AS age
               FROM worker_heartbeat WHERE name = :n",
            ['n' => $name]
        );
        if (!$r) {
            return ['name' => $name, 'healthy' => false, 'state' => 'never_run',
                    'age_seconds' => null, 'last_run_at' => null, 'last_status' => null, 'duration_ms' => null];
        }
        $age = (int)$r['age'];
        $stale = $age > self::STALE_SECONDS;
        $healthy = $r['last_status'] === 'ok' && !$stale;
        return [
            'name'        => $name,
            'healthy'     => $healthy,
            'state'       => $healthy ? 'healthy' : ($stale ? 'stale' : 'degraded'),
            'age_seconds' => $age,
            'last_run_at' => $r['last_run_at'],
            'last_status' => $r['last_status'],
            'duration_ms' => $r['duration_ms'] !== null ? (int)$r['duration_ms'] : null,
        ];
    }
}
