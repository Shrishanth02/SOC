<?php
/**
 * Task 13 — Enterprise Dashboard unit tests (database-free).
 *
 * Covers the pure composite risk-score helper and variant routing guards.
 */
declare(strict_types=1);

use Spectranox\Modules\Dashboard\DashboardService;

return [
    'risk_score_weighting' => function (): void {
        assertEquals(0, DashboardService::riskScore(0, 0, 0), 'no alerts → 0');
        // 2 critical (30) + 3 high (18) + 5 active (10) = 58
        assertEquals(58, DashboardService::riskScore(2, 3, 5), 'weighted sum');
        // Clamped to 100.
        assertEquals(100, DashboardService::riskScore(50, 0, 0), 'clamped at 100');
        // Critical weighted heavier than high.
        assertTrue(DashboardService::riskScore(1, 0, 0) > DashboardService::riskScore(0, 1, 0), 'critical > high weight');
    },

    'mssp_variant_requires_super_admin' => function (): void {
        $denied = DashboardService::build('mssp', 'T1', false);
        assertEquals('forbidden', $denied['error'] ?? '', 'non-super denied');
        $unknown = DashboardService::build('nope', 'T1', false);
        assertEquals('unknown_dashboard', $unknown['error'] ?? '', 'unknown variant rejected');
    },
];
