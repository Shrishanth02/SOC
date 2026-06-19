<?php
/**
 * Worker heartbeat monitoring — liveness + stale detection.
 * DB-backed but isolated to the 'test_hb' name; cleaned up after.
 */
declare(strict_types=1);

use Spectranox\Core\Heartbeat;
use Spectranox\Core\DB;

return [
    'heartbeat_fresh_is_healthy' => function (): void {
        Heartbeat::beat('test_hb', 'ok', 100, ['x' => 1]);
        $s = Heartbeat::status('test_hb');
        assertTrue($s['healthy'] === true, 'fresh ok beat is healthy');
        assertEquals('healthy', $s['state'], 'state healthy');
        assertTrue($s['age_seconds'] <= 5, 'age near zero');
        DB::run("DELETE FROM worker_heartbeat WHERE name='test_hb'");
    },

    'heartbeat_error_status_not_healthy' => function (): void {
        Heartbeat::beat('test_hb', 'error', null, ['err' => 'boom']);
        $s = Heartbeat::status('test_hb');
        assertTrue($s['healthy'] === false, 'error status is not healthy');
        assertEquals('degraded', $s['state'], 'recent error = degraded (not stale)');
        DB::run("DELETE FROM worker_heartbeat WHERE name='test_hb'");
    },

    'heartbeat_stale_when_old' => function (): void {
        // Simulate an old run (10 min ago) → must be reported stale/unhealthy.
        DB::run("REPLACE INTO worker_heartbeat (name,last_run_at,last_status) VALUES ('test_hb', NOW()-INTERVAL 600 SECOND, 'ok')");
        $s = Heartbeat::status('test_hb');
        assertTrue($s['healthy'] === false, 'old heartbeat is unhealthy');
        assertEquals('stale', $s['state'], 'state stale when > STALE_SECONDS');
        assertTrue($s['age_seconds'] >= 300, 'age exceeds 5min threshold');
        DB::run("DELETE FROM worker_heartbeat WHERE name='test_hb'");
    },

    'heartbeat_never_run' => function (): void {
        $s = Heartbeat::status('nonexistent_worker_xyz');
        assertTrue($s['healthy'] === false, 'never-run worker is unhealthy');
        assertEquals('never_run', $s['state'], 'state never_run');
    },
];
