<?php
/**
 * Task 14 — MSSP Multi-Tenant Platform unit tests (database-free).
 *
 * Covers the pure quota-check logic and branding/quota default constants.
 */
declare(strict_types=1);

use Spectranox\Modules\MSSP\TenantManager;

return [
    'quota_unlimited_when_zero' => function (): void {
        $r = TenantManager::checkQuota(0, 999999);
        assertTrue($r['allowed'], 'limit 0 = unlimited');
        assertEquals(-1, $r['remaining'], 'unlimited remaining sentinel');
    },

    'quota_within_and_over_limit' => function (): void {
        $within = TenantManager::checkQuota(100, 40);
        assertTrue($within['allowed'], 'under limit allowed');
        assertEquals(60, $within['remaining'], 'remaining headroom');

        $atLimit = TenantManager::checkQuota(100, 100);
        assertTrue(!$atLimit['allowed'], 'at limit denied');
        assertEquals(0, $atLimit['remaining'], 'no headroom at limit');

        $over = TenantManager::checkQuota(100, 150);
        assertTrue(!$over['allowed'], 'over limit denied');
        assertEquals(0, $over['remaining'], 'remaining floored at 0');
    },

    'defaults_present' => function (): void {
        assertEquals('Spectranox', TenantManager::DEFAULT_BRANDING['product_name'], 'default product name');
        assertTrue(array_key_exists('max_events_day', TenantManager::DEFAULT_QUOTAS), 'events quota key');
        assertEquals(0, TenantManager::DEFAULT_QUOTAS['max_users'], 'default unlimited users');
    },
];
