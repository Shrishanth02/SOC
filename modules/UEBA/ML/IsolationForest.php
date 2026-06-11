<?php
declare(strict_types=1);

namespace Spectranox\Modules\UEBA\ML;

/**
 * Isolation Forest (Liu, Ting & Zhou 2008) — pure PHP, no dependencies.
 *
 * Anomalies are "few and different", so they isolate with shorter random-split
 * paths. We build an ensemble of isolation trees on random sub-samples and
 * score a point by its average path length, normalized to [0,1] where >0.5
 * indicates increasing anomalousness.
 *
 * Operates on numeric feature vectors (each sample = float[]).
 */
final class IsolationForest
{
    private array $trees = [];
    private int $sampleSize = 0;
    private float $cNorm = 1.0;

    public function __construct(
        private int $numTrees = 100,
        private int $subSample = 256,
    ) {}

    /** @param array<int,array<int,float>> $data */
    public function fit(array $data): void
    {
        $n = count($data);
        if ($n === 0) return;
        $this->sampleSize = min($this->subSample, $n);
        $this->cNorm = self::cFactor($this->sampleSize);
        $heightLimit = (int)ceil(log(max(2, $this->sampleSize), 2));

        $this->trees = [];
        for ($i = 0; $i < $this->numTrees; $i++) {
            $sample = self::subsample($data, $this->sampleSize);
            $this->trees[] = $this->buildTree($sample, 0, $heightLimit);
        }
    }

    /** Anomaly score in [0,1]; ~0.5 = normal, →1 = anomalous. */
    public function score(array $point): float
    {
        if (!$this->trees) return 0.5;
        $sum = 0.0;
        foreach ($this->trees as $tree) {
            $sum += $this->pathLength($point, $tree, 0);
        }
        $avg = $sum / count($this->trees);
        return 2 ** (-$avg / max(1e-9, $this->cNorm));
    }

    /** @return array<int,float> scores aligned to input order */
    public function scoreAll(array $data): array
    {
        return array_map(fn($p) => $this->score($p), $data);
    }

    // ---------------- internals ----------------

    private function buildTree(array $data, int $depth, int $limit): array
    {
        $n = count($data);
        if ($depth >= $limit || $n <= 1) {
            return ['leaf' => true, 'size' => $n];
        }
        $dims = count($data[0]);
        $feature = random_int(0, $dims - 1);
        $col = array_column($data, $feature);
        $min = min($col); $max = max($col);
        if ($min === $max) return ['leaf' => true, 'size' => $n];

        $split = $min + (mt_rand() / mt_getrandmax()) * ($max - $min);
        $left = []; $right = [];
        foreach ($data as $row) {
            if ($row[$feature] < $split) $left[] = $row; else $right[] = $row;
        }
        if (!$left || !$right) return ['leaf' => true, 'size' => $n];

        return [
            'leaf' => false, 'feature' => $feature, 'split' => $split,
            'left' => $this->buildTree($left, $depth + 1, $limit),
            'right' => $this->buildTree($right, $depth + 1, $limit),
        ];
    }

    private function pathLength(array $point, array $node, int $depth): float
    {
        if ($node['leaf']) {
            return $depth + self::cFactor($node['size']);
        }
        $branch = $point[$node['feature']] < $node['split'] ? $node['left'] : $node['right'];
        return $this->pathLength($point, $branch, $depth + 1);
    }

    /** Average path length of unsuccessful BST search — the normalization c(n). */
    public static function cFactor(int $n): float
    {
        if ($n <= 1) return 0.0;
        $h = log($n - 1) + 0.5772156649015329; // harmonic number approximation
        return 2.0 * $h - (2.0 * ($n - 1) / $n);
    }

    private static function subsample(array $data, int $size): array
    {
        $n = count($data);
        if ($size >= $n) return $data;
        $keys = array_rand($data, $size);
        if (!is_array($keys)) $keys = [$keys];
        return array_values(array_map(fn($k) => $data[$k], $keys));
    }
}
