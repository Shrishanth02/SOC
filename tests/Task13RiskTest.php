<?php
/**
 * Task 13 — Unified entity risk (database-free).
 *
 * Validates the pure composite-risk math in UEBA\EntityRisk: alert pressure from
 * severity counts, the max-leaning weighted blend, attack-chain boost, clamping,
 * and that a single strong signal is never buried.
 */
declare(strict_types=1);

use Spectranox\Modules\UEBA\EntityRisk;

return [
    'alert_pressure_scales_with_severity' => function (): void {
        assertEquals(0.0, EntityRisk::alertPressure(0, 0, 0), 'no alerts → 0');
        assertEquals(45.0, EntityRisk::alertPressure(1, 0, 0), 'one critical → 45');
        assertTrue(EntityRisk::alertPressure(3, 0, 0) === 100.0, 'three criticals cap at 100');
        assertTrue(EntityRisk::alertPressure(0, 1, 0) < EntityRisk::alertPressure(1, 0, 0), 'high < critical');
    },
    'composite_max_leaning' => function (): void {
        // A single dominant signal (intel=90) must not be diluted to a low blend.
        $r = EntityRisk::composite(0, 0, 0, 90, false);
        assertTrue($r['score'] >= 63.0, "dominant intel signal preserved (got {$r['score']})");
    },
    'composite_attack_chain_boost' => function (): void {
        $base = EntityRisk::composite(40, 20, 10, 0, false)['score'];
        $boosted = EntityRisk::composite(40, 20, 10, 0, true)['score'];
        assertTrue($boosted > $base, 'attack-chain membership raises risk');
        assertTrue(abs(($boosted - $base) - 25.0) < 0.01, 'boost is +25');
    },
    'composite_clamped_and_factored' => function (): void {
        $r = EntityRisk::composite(100, 100, 100, 100, true);
        assertEquals(100.0, $r['score'], 'never exceeds 100');
        assertTrue($r['factors']['attack_chain'] === true, 'factors record chain membership');
        assertEquals(100.0, $r['factors']['ueba'], 'factors echo clamped inputs');
        // Negative / overflow inputs are clamped before blending.
        $c = EntityRisk::composite(-10, 0, 0, 0, false);
        assertEquals(0.0, $c['score'], 'negative inputs clamp to 0');
    },
];
