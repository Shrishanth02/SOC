<?php
declare(strict_types=1);

namespace Spectranox\Modules\Detection;

use Spectranox\Core\DB;

/**
 * Per-rule performance scoring.
 *
 * Combines fidelity (how often a rule's alerts survive triage vs. are closed
 * false-positive), productivity (does it ever fire), and cost (evaluation
 * time) into a 0–100 health score. Low scores flag rules that are noisy,
 * dead, or expensive — the inputs a detection engineer needs to tune a
 * 1000+ rule library.
 */
final class PerformanceScorer
{
    /**
     * Record a sampled evaluation cost (microseconds) for a rule using an
     * online running average. Sampled by the engine to bound write volume.
     */
    public static function recordEval(string $detectionId, float $micros): void
    {
        DB::run(
            "UPDATE detections
                SET avg_eval_us = ROUND(((COALESCE(avg_eval_us,0) * eval_samples) + :us) / (eval_samples + 1)),
                    eval_samples = eval_samples + 1
              WHERE id = :i",
            ['us' => (int)round($micros), 'i' => $detectionId]
        );
    }

    /**
     * Recompute and persist perf_score for one rule.
     * @return array{score:float, fidelity:float, productivity:float, cost_penalty:float, fp_rate:float}
     */
    public static function recompute(string $detectionId): array
    {
        $d = DB::first("SELECT id, hit_count, avg_eval_us FROM detections WHERE id = :i", ['i' => $detectionId]);
        if (!$d) return ['score' => 0, 'fidelity' => 0, 'productivity' => 0, 'cost_penalty' => 0, 'fp_rate' => 0];

        // Alert dispositions attributed to this detection.
        $total = (int)DB::value("SELECT COUNT(*) FROM alerts WHERE detection_id = :i", ['i' => $detectionId]);
        $fp    = (int)DB::value("SELECT COUNT(*) FROM alerts WHERE detection_id = :i AND status = 'false_positive'", ['i' => $detectionId]);

        $fpRate = $total > 0 ? $fp / $total : 0.0;
        $result = self::computeScore($fpRate, (int)$d['hit_count'], (int)($d['avg_eval_us'] ?? 0));

        DB::run("UPDATE detections SET perf_score = :p, fp_rate = :f WHERE id = :i",
                ['p' => $result['score'], 'f' => round($fpRate, 4), 'i' => $detectionId]);

        return $result;
    }

    /**
     * Pure scoring function: fidelity (1 - FP rate), productivity (firing),
     * minus an evaluation-cost penalty. Extracted for testability.
     * @return array{score:float, fidelity:float, productivity:float, cost_penalty:float, fp_rate:float}
     */
    public static function computeScore(float $fpRate, int $hits, int $us): array
    {
        $fpRate = max(0.0, min(1.0, $fpRate));
        $fidelity = (1.0 - $fpRate) * 100.0;          // 100 = no false positives
        // Productivity: dead rules (0 hits) score low; saturates quickly.
        $productivity = $hits === 0 ? 0.0 : min(100.0, 40.0 + log(1 + $hits) * 15.0);
        // Cost penalty: cheap rules ~0; very expensive (>5ms) lose up to 20 pts.
        $costPenalty = $us <= 0 ? 0.0 : min(20.0, ($us / 5000.0) * 20.0);
        $score = max(0.0, min(100.0, round(0.6 * $fidelity + 0.4 * $productivity - $costPenalty, 2)));
        return [
            'score' => $score,
            'fidelity' => round($fidelity, 2),
            'productivity' => round($productivity, 2),
            'cost_penalty' => round($costPenalty, 2),
            'fp_rate' => round($fpRate, 4),
        ];
    }

    /** Recompute every rule's score (worker job). Returns count updated. */
    public static function recomputeAll(?string $tenantId = null): int
    {
        $sql = "SELECT id FROM detections";
        $params = [];
        if ($tenantId !== null) { $sql .= " WHERE tenant_id = :t OR tenant_id IS NULL"; $params['t'] = $tenantId; }
        $ids = array_column(DB::all($sql, $params), 'id');
        foreach ($ids as $id) self::recompute($id);
        return count($ids);
    }
}
