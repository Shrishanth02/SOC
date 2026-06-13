<?php
/**
 * Task 17 — MSSP fleet enhancements (database-free).
 *
 * Validates the pure rollup math added to TenantManager: quota utilization
 * percent and the fused fleet risk posture (alert pressure + unified entity
 * risk + asset exposure → risk/level).
 */
declare(strict_types=1);

use Spectranox\Modules\MSSP\TenantManager;

return [
    'usage_pct' => function (): void {
        assertNull(TenantManager::usagePct(500, 0), 'unlimited quota → null');
        assertEquals(50.0, TenantManager::usagePct(50, 100), '50/100 → 50%');
        assertEquals(100.0, TenantManager::usagePct(250, 100), 'over quota caps at 100%');
    },
    'fleet_risk_from_alerts' => function (): void {
        $r = TenantManager::fleetRisk(2, 1, 5); // 2 crit, 1 high, 5 open
        assertTrue($r['risk'] >= 50, "alert pressure raises risk (got {$r['risk']})");
        assertEquals('healthy', TenantManager::fleetRisk(0, 0, 0)['level'], 'quiet tenant is healthy');
    },
    'fleet_risk_surfaces_quiet_but_risky_tenant' => function (): void {
        // No open alerts, but a high-risk entity (composite 90) must still surface.
        $r = TenantManager::fleetRisk(0, 0, 0, 90.0, 0.0);
        assertTrue($r['risk'] >= 60, "entity risk surfaces a quiet tenant (got {$r['risk']})");
        assertTrue($r['level'] !== 'healthy', 'not marked healthy when a risky entity exists');
    },
    'fleet_risk_exposure_contribution' => function (): void {
        // High asset exposure alone elevates the tenant.
        $r = TenantManager::fleetRisk(0, 0, 0, 0.0, 100.0);
        assertTrue($r['risk'] >= 55, "exposure contributes to fleet risk (got {$r['risk']})");
    },
];
