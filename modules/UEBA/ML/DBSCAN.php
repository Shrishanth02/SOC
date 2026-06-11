<?php
declare(strict_types=1);

namespace Spectranox\Modules\UEBA\ML;

/**
 * DBSCAN density clustering (Ester et al. 1996) — pure PHP.
 *
 * Groups dense regions of feature space into clusters and labels sparse points
 * as noise (-1). In UEBA the noise points are the behavioral outliers — peers
 * that don't fit any normal cluster.
 *
 * Operates on numeric feature vectors with Euclidean distance.
 */
final class DBSCAN
{
    public function __construct(
        private float $eps = 0.5,
        private int $minPts = 3,
    ) {}

    /**
     * @param array<int,array<int,float>> $points
     * @return array<int,int> label per point: cluster id (0..k) or -1 for noise
     */
    public function fit(array $points): array
    {
        $n = count($points);
        $labels = array_fill(0, $n, -2); // -2 = undefined
        $cluster = -1;

        for ($i = 0; $i < $n; $i++) {
            if ($labels[$i] !== -2) continue;
            $neighbors = $this->regionQuery($points, $i);
            if (count($neighbors) < $this->minPts) {
                $labels[$i] = -1; // noise (may later be claimed as border)
                continue;
            }
            $cluster++;
            $labels[$i] = $cluster;
            // Expand cluster.
            $seeds = $neighbors;
            for ($s = 0; $s < count($seeds); $s++) {
                $q = $seeds[$s];
                if ($labels[$q] === -1) $labels[$q] = $cluster;       // border point
                if ($labels[$q] !== -2) continue;
                $labels[$q] = $cluster;
                $qNeighbors = $this->regionQuery($points, $q);
                if (count($qNeighbors) >= $this->minPts) {
                    foreach ($qNeighbors as $qn) if (!in_array($qn, $seeds, true)) $seeds[] = $qn;
                }
            }
        }
        return $labels;
    }

    /** @return array<int,int> indices within eps of point $i (excluding itself handled by caller) */
    private function regionQuery(array $points, int $i): array
    {
        $out = [];
        foreach ($points as $j => $p) {
            if (self::distance($points[$i], $p) <= $this->eps) $out[] = $j;
        }
        return $out;
    }

    public static function distance(array $a, array $b): float
    {
        $sum = 0.0;
        $len = min(count($a), count($b));
        for ($i = 0; $i < $len; $i++) { $d = $a[$i] - $b[$i]; $sum += $d * $d; }
        return sqrt($sum);
    }
}
