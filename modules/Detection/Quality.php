<?php
declare(strict_types=1);

namespace Spectranox\Modules\Detection;

use Spectranox\Core\DB;

/**
 * Detection quality, alert-fatigue, and multi-layer classification (Task 1,
 * Detection Engine 3.0). Pure analytics over data we already store — runs in
 * the worker (async, off the ingestion hot path), never inline in processEvent.
 *
 *  - layerOf():   classifies a rule into one of the engine's detection layers
 *                 (signature / threat_intel / behavioral / sequence / campaign / risk).
 *  - quality():   0–100 health score from tested-state, FP rate, performance,
 *                 ATT&CK mapping, and whether it actually fires.
 *  - fatigue():   0–100 alert-fatigue from 30-day alert volume vs. how often
 *                 analysts engaged (ack/triage/close). High volume + low
 *                 engagement = noisy rule that needs tuning.
 *  - recompute(): writes the scores back onto the detections table.
 */
final class Quality
{
    /** Map a detection rule to its detection layer. */
    public static function layerOf(array $d): string
    {
        $sid  = strtolower((string)($d['sigma_id'] ?? ''));
        $cat  = strtolower((string)($d['category'] ?? ''));
        $tech = strtolower((string)($d['mitre_techniques'] ?? ''));

        if (str_contains($sid, 'ioc') || str_contains($cat, 'ioc') || str_contains($cat, 'intel')) return 'threat_intel';
        if (str_contains($cat, 'ueba') || str_contains($cat, 'behavior') || str_contains($cat, 'anomaly')) return 'behavioral';
        if (str_contains($cat, 'correlat') || str_contains($cat, 'killchain') || str_contains($tech, 't1078') && str_contains($cat, 'sequence')) return 'sequence';
        if (str_contains($cat, 'campaign')) return 'campaign';
        if (str_contains($cat, 'risk')) return 'risk';
        return 'signature';
    }

    /** 0–100 quality/health score for a detection row. */
    public static function quality(array $d): float
    {
        $score = 50.0;

        // Tested & passing?
        $ts = (string)($d['test_status'] ?? 'untested');
        if (in_array($ts, ['passed', 'tested', 'passing'], true)) $score += 15;
        elseif ($ts === 'failed') $score -= 25;
        else $score -= 10; // untested

        // False-positive rate (0..1). Lower is better.
        if (isset($d['fp_rate']) && $d['fp_rate'] !== null) {
            $fp = (float)$d['fp_rate'];
            if ($fp >= 0.30) $score -= 20;
            elseif ($fp >= 0.10) $score -= 8;
            else $score += 8;
        }

        // ATT&CK technique mapped?
        $tech = trim((string)($d['mitre_techniques'] ?? ''), "[]\" \t");
        if ($tech !== '') $score += 10;

        // Documented known false positives (rule was thought through).
        if (!empty($d['false_positives'])) $score += 5;

        // Performance: avg eval time (µs). Faster is better; only if sampled.
        if (!empty($d['eval_samples']) && isset($d['avg_eval_us'])) {
            $us = (float)$d['avg_eval_us'];
            if ($us > 0 && $us < 200) $score += 5;
            elseif ($us > 2000) $score -= 5;
        }

        // Does it actually fire? A production rule that never matches may be dead
        // OR simply has no matching traffic — small penalty, not punitive.
        if (($d['status'] ?? '') === 'production' && (int)($d['hit_count'] ?? 0) === 0) $score -= 5;

        return round(max(0, min(100, $score)), 2);
    }

    /**
     * 0–100 alert-fatigue score. Higher = noisier/more fatiguing.
     * @param int   $alerts30d  alerts this rule produced in the last 30 days
     * @param float $ackRatio   0..1 fraction analysts engaged with (triaged/closed)
     */
    public static function fatigue(int $alerts30d, float $ackRatio): float
    {
        if ($alerts30d <= 0) return 0.0;
        $volume = min(1.0, $alerts30d / 50.0);          // 50+ alerts = full volume weight
        $ackRatio = max(0.0, min(1.0, $ackRatio));
        return round(100.0 * $volume * (1.0 - $ackRatio), 2);
    }

    /**
     * Recompute quality/fatigue/layer for all detections (optionally one tenant).
     * Returns the number of rules scored. Safe to run repeatedly.
     */
    public static function recompute(?string $tenantId = null): int
    {
        $where = 'status IN (\'production\',\'shadow\',\'testing\')';
        $params = [];
        if ($tenantId !== null) { $where .= ' AND (tenant_id IS NULL OR tenant_id = :t)'; $params['t'] = $tenantId; }

        $rules = DB::all("SELECT * FROM detections WHERE $where", $params);
        $n = 0;
        foreach ($rules as $d) {
            // Alert volume + engagement over 30 days for this rule.
            $a = DB::first(
                "SELECT COUNT(*) total,
                        SUM(CASE WHEN status IN ('triaged','in_progress','suppressed','closed','false_positive') THEN 1 ELSE 0 END) acted
                   FROM alerts
                  WHERE detection_id = :d AND created_at >= NOW() - INTERVAL 30 DAY",
                ['d' => $d['id']]
            ) ?: ['total' => 0, 'acted' => 0];
            $total = (int)($a['total'] ?? 0);
            $acted = (int)($a['acted'] ?? 0);
            $ackRatio = $total > 0 ? $acted / $total : 0.0;

            DB::run(
                "UPDATE detections
                    SET detection_layer = :layer,
                        quality_score   = :q,
                        fatigue_score   = :f,
                        alerts_30d      = :a30,
                        ack_ratio       = :ar,
                        last_scored_at  = NOW()
                  WHERE id = :id",
                [
                    'layer' => self::layerOf($d),
                    'q'     => self::quality($d),
                    'f'     => self::fatigue($total, $ackRatio),
                    'a30'   => $total,
                    'ar'    => round($ackRatio * 100, 2),
                    'id'    => $d['id'],
                ]
            );
            $n++;
        }
        return $n;
    }
}
