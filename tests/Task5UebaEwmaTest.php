<?php
/**
 * Task 5 — UEBA adaptive EWMA baselines (database-free).
 *
 * Validates the EWMA behaviour that Baseline::rebuild persists (ewma_value/var)
 * and Anomaly::score consumes: a sudden spike scores high, while gradual organic
 * drift is absorbed by the adaptive mean (fewer false positives), and the EWMA
 * mean tracks an upward trend.
 */
declare(strict_types=1);

use Spectranox\Modules\UEBA\ML\TimeSeries;

/** Fold a series through TimeSeries::update, returning [finalState, lastZ]. */
function ewma_fold(array $series, float $alpha = 0.3): array
{
    $state = [];
    $z = 0.0;
    foreach ($series as $v) {
        $r = TimeSeries::update($state, (float)$v, $alpha);
        $state = $r['state'];
        $z = $r['z'];
    }
    return [$state, $z];
}

return [
    'spike_scores_high' => function (): void {
        // Stable baseline around 5, then a sudden spike to 60.
        $stable = array_fill(0, 30, 5.0);
        [$state] = ewma_fold($stable);
        $r = TimeSeries::update($state, 60.0, 0.3);
        assertTrue($r['z'] > 5.0, "sudden spike should score a high z (got {$r['z']})");
    },
    'gradual_drift_absorbed' => function (): void {
        // Slow organic growth 5 -> ~20 over many steps: EWMA adapts, so the final
        // step's z stays low (this is the false-positive reduction vs a static mean).
        $ramp = [];
        for ($i = 0; $i < 60; $i++) $ramp[] = 5.0 + $i * 0.25;
        [, $lastZ] = ewma_fold($ramp);
        assertTrue(abs($lastZ) < 3.0, "gradual drift should NOT flag as anomalous (got $lastZ)");
    },
    'ewma_mean_tracks_trend' => function (): void {
        // After a sustained higher level, the EWMA mean moves well above the old base.
        $series = array_merge(array_fill(0, 20, 5.0), array_fill(0, 20, 25.0));
        [$state] = ewma_fold($series);
        assertTrue($state['mean'] > 18.0, "EWMA mean should track the new level (got {$state['mean']})");
    },
    'early_samples_not_flagged' => function (): void {
        // With <2 samples there is no baseline yet, so z must be 0 (no cold-start FPs).
        $r = TimeSeries::update([], 100.0, 0.3);
        assertEquals(0.0, $r['z'], 'first observation must not be scored');
    },
];
