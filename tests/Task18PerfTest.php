<?php
/**
 * Task 18 — Performance & Scale (schema regression guard).
 *
 * Asserts the hot-path composite indexes added in migration 0019 exist, so a
 * future schema change can't silently drop them and regress query plans. Skips
 * cleanly if the DB isn't reachable in the test environment.
 */
declare(strict_types=1);

use Spectranox\Core\DB;

function _indexExists(string $table, string $name): bool
{
    try {
        return DB::first("SHOW INDEX FROM `$table` WHERE Key_name = :k", ['k' => $name]) !== null;
    } catch (\Throwable $e) {
        return false; // DB unavailable — handled by the skip guard in the test
    }
}

function _dbReachable(): bool
{
    try { DB::value('SELECT 1'); return true; } catch (\Throwable $e) { return false; }
}

return [
    'hot_path_indexes_present' => function (): void {
        if (!_dbReachable()) return; // environment without DB — skip
        $expected = [
            ['login_history', 'idx_lh_tenant_user_time'],
            ['alerts', 'idx_alerts_sev_time'],
            ['alerts', 'idx_alerts_tactic'],
            ['events', 'idx_events_technique'],
            ['events', 'idx_events_category'],
        ];
        foreach ($expected as [$tbl, $idx]) {
            assertTrue(_indexExists($tbl, $idx), "index $tbl.$idx present (migration 0019)");
        }
    },
    'correlation_backlink_index_present' => function (): void {
        if (!_dbReachable()) return;
        assertTrue(_indexExists('alerts', 'alerts_correlation'), 'alerts.alerts_correlation present (migration 0012)');
    },
];
