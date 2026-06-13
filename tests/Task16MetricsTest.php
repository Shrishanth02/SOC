<?php
/**
 * Task 16 — SOC metrics / executive scorecard (database-free).
 *
 * Validates the pure posture-scorecard math in Dashboard\Metrics: grade bands
 * and the weighted KPI blend (risk, SLA, MTTR, triage, critical backlog).
 */
declare(strict_types=1);

use Spectranox\Modules\Dashboard\Metrics;

return [
    'grade_bands' => function (): void {
        assertEquals('A', Metrics::grade(95));
        assertEquals('B', Metrics::grade(82));
        assertEquals('C', Metrics::grade(75));
        assertEquals('D', Metrics::grade(61));
        assertEquals('F', Metrics::grade(40));
    },
    'ideal_posture_scores_high' => function (): void {
        // Low risk, perfect SLA, instant MTTR, full triage, no critical backlog → A.
        $s = Metrics::scorecard(0.0, 100.0, 0.0, 0, 100.0);
        assertEquals(100, $s['score'], 'ideal posture is 100');
        assertEquals('A', $s['grade']);
    },
    'worst_posture_scores_low' => function (): void {
        // Max risk, no SLA, slow MTTR, no triage, heavy critical backlog → F/0.
        $s = Metrics::scorecard(100.0, 0.0, 48.0, 10, 0.0);
        assertEquals(0, $s['score'], 'worst posture is 0');
        assertEquals('F', $s['grade']);
    },
    'factors_sum_to_score' => function (): void {
        $s = Metrics::scorecard(40.0, 80.0, 6.0, 1, 70.0);
        $sum = array_sum($s['factors']);
        assertTrue(abs($sum - $s['score']) <= 1.0, "factors (~$sum) reconcile with score {$s['score']}");
        assertTrue($s['score'] > 0 && $s['score'] < 100, 'mixed KPIs land mid-range');
    },
    'sla_improves_score' => function (): void {
        $low  = Metrics::scorecard(30.0, 20.0, 4.0, 0, 80.0)['score'];
        $high = Metrics::scorecard(30.0, 100.0, 4.0, 0, 80.0)['score'];
        assertTrue($high > $low, 'better SLA compliance raises the posture score');
    },
];
