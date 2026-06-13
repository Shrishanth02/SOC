<?php
/**
 * Task 15 — Zero Trust Analytics (database-free).
 *
 * Validates the pure continuous-trust computation: strong posture scores high,
 * weak posture / accumulating risk signals erode trust, MFA matters, and
 * privileged identities are held to a stricter step-up/deny bar.
 */
declare(strict_types=1);

use Spectranox\Core\TrustScore;

return [
    'strong_posture_is_trusted' => function (): void {
        // MFA on, no behavioural/ATO/login risk, clean factors → full trust, allow.
        $r = TrustScore::compute(true, 0.0, 0.0, 0.0, []);
        assertEquals(100, $r['trust'], 'ideal posture is fully trusted');
        assertEquals('allow', $r['recommendation']);
    },
    'no_mfa_reduces_trust' => function (): void {
        $with = TrustScore::compute(true, 0.0, 0.0, 0.0, [])['trust'];
        $without = TrustScore::compute(false, 0.0, 0.0, 0.0, [])['trust'];
        assertTrue($without < $with, 'missing MFA lowers trust');
        assertEquals(70, $without, 'no-MFA costs 30 points');
    },
    'impossible_travel_forces_deny' => function (): void {
        // A hard signal (impossible travel) plus high ATO collapses trust → deny.
        $r = TrustScore::compute(true, 60.0, 80.0, 70.0, ['impossible_travel' => ['kmh' => 5000]]);
        assertTrue($r['trust'] < 40, "impossible travel + ATO collapses trust (got {$r['trust']})");
        assertEquals('deny', $r['recommendation']);
    },
    'privileged_held_to_stricter_bar' => function (): void {
        // Same moderate trust: a normal user is allowed, a privileged one is stepped up.
        $normal = TrustScore::compute(true, 30.0, 0.0, 0.0, [], false);
        $priv   = TrustScore::compute(true, 30.0, 0.0, 0.0, [], true);
        assertEquals($normal['trust'], $priv['trust'], 'same score');
        assertEquals('allow', $normal['recommendation'], 'normal user allowed at trust ' . $normal['trust']);
        assertEquals('step_up', $priv['recommendation'], 'privileged stepped up at the same trust');
    },
    'role_privilege_classification' => function (): void {
        assertTrue(TrustScore::isPrivileged('super_admin'));
        assertTrue(TrustScore::isPrivileged('tenant_admin'));
        assertTrue(!TrustScore::isPrivileged('analyst_l1'));
        assertTrue(!TrustScore::isPrivileged('viewer'));
    },
];
