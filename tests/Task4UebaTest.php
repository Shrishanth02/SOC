<?php
/**
 * Task 4 — UEBA 2.0 ML unit tests (database-free).
 *
 * Validates the pure ML primitives: Isolation Forest scores a clear outlier
 * higher than a tight normal cluster; DBSCAN separates clusters and labels
 * sparse points as noise; EWMA time-series flags a spike.
 */
declare(strict_types=1);

use Spectranox\Modules\UEBA\ML\{IsolationForest, DBSCAN, TimeSeries};
use Spectranox\Modules\UEBA\BehaviorScorer;

return [
    'isolation_forest_flags_outlier' => function (): void {
        // Tight cluster around (0,0) plus one far outlier.
        $data = [];
        for ($i = 0; $i < 60; $i++) {
            $data[] = [mt_rand(-100, 100) / 100.0, mt_rand(-100, 100) / 100.0];
        }
        $data[] = [50.0, 50.0]; // obvious outlier
        $outlierIdx = count($data) - 1;

        $forest = new IsolationForest(numTrees: 100, subSample: 64);
        $forest->fit($data);
        $scores = $forest->scoreAll($data);

        $outlierScore = $scores[$outlierIdx];
        $clusterAvg = array_sum(array_slice($scores, 0, 60)) / 60.0;
        assertTrue($outlierScore > $clusterAvg, "outlier ($outlierScore) > cluster avg ($clusterAvg)");
        assertTrue($outlierScore > 0.5, 'outlier scores anomalous (>0.5)');
    },

    'isolation_forest_cfactor_monotonic' => function (): void {
        assertEquals(0.0, IsolationForest::cFactor(1), 'c(1)=0');
        assertTrue(IsolationForest::cFactor(256) > IsolationForest::cFactor(16), 'c grows with n');
    },

    'dbscan_clusters_and_noise' => function (): void {
        // Two dense clusters + one isolated noise point.
        $points = [
            [0, 0], [0.1, 0], [0, 0.1], [0.1, 0.1],      // cluster A
            [10, 10], [10.1, 10], [10, 10.1], [10.1, 10.1], // cluster B
            [50, 50],                                       // noise
        ];
        $labels = (new DBSCAN(eps: 0.5, minPts: 3))->fit($points);
        // The isolated point must be noise.
        assertEquals(-1, $labels[8], 'isolated point is noise');
        // The two clusters must have distinct, non-negative labels.
        assertTrue($labels[0] >= 0 && $labels[4] >= 0, 'dense points clustered');
        assertTrue($labels[0] !== $labels[4], 'two separate clusters');
    },

    'timeseries_ewma_flags_spike' => function (): void {
        // Stable series then a spike.
        $series = [10, 11, 9, 10, 10, 11, 9, 10, 50];
        $z = TimeSeries::scoreSeries($series, 0.3);
        assertTrue(end($z) > 3.0, 'spike has high z-score: ' . end($z));
        assertTrue(abs($z[3]) < 2.0, 'stable points have low z');
    },

    'behavior_scorer_classifies_accounts' => function (): void {
        assertEquals('service_account', BehaviorScorer::classify('svc-backup'));
        assertEquals('service_account', BehaviorScorer::classify('WIN-DC01$'));
        assertEquals('admin', BehaviorScorer::classify('administrator'));
        assertEquals('user', BehaviorScorer::classify('alice'));
    },
];
