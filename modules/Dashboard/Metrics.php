<?php
declare(strict_types=1);

namespace Spectranox\Modules\Dashboard;

/**
 * SOC operational-metrics math (Task 16). Pure, testable helpers used by the
 * executive dashboard to turn raw KPIs (risk, SLA, MTTR, triage rate, open
 * criticals) into a single security-posture scorecard + letter grade.
 */
final class Metrics
{
    /** Letter grade from a 0-100 posture score. Pure. */
    public static function grade(float $score): string
    {
        if ($score >= 90) return 'A';
        if ($score >= 80) return 'B';
        if ($score >= 70) return 'C';
        if ($score >= 60) return 'D';
        return 'F';
    }

    /**
     * Executive security-posture scorecard (0-100 + grade) from operational KPIs.
     * Higher is better. Each component contributes a capped number of points so a
     * single bad dimension can't tank or inflate the whole. Pure / testable.
     *
     * @param float $risk        composite alert risk (0-100, higher = worse)
     * @param float $slaPct      SLA compliance percent (0-100, higher = better)
     * @param float $mttrHours   mean time to resolve, hours (lower = better)
     * @param int   $openCritical open critical alerts (fewer = better)
     * @param float $triageRate  percent of alerts triaged/actioned (0-100, higher = better)
     * @return array{score:int, grade:string, factors:array<string,float>}
     */
    public static function scorecard(float $risk, float $slaPct, float $mttrHours, int $openCritical, float $triageRate): array
    {
        // Posture (30): inverse of current alert risk.
        $posture = (1 - self::clamp01($risk / 100)) * 30;
        // SLA (25): direct compliance.
        $sla = self::clamp01($slaPct / 100) * 25;
        // Responsiveness (20): MTTR vs a 24h reference (0h→full, ≥24h→0).
        $resp = (1 - self::clamp01($mttrHours / 24)) * 20;
        // Triage discipline (15).
        $triage = self::clamp01($triageRate / 100) * 15;
        // Critical backlog (10): 0 open crit → full; ≥5 → 0.
        $backlog = (1 - self::clamp01($openCritical / 5)) * 10;

        $score = (int)round($posture + $sla + $resp + $triage + $backlog);
        $score = max(0, min(100, $score));

        return [
            'score'  => $score,
            'grade'  => self::grade($score),
            'factors' => [
                'posture'        => round($posture, 1),
                'sla'            => round($sla, 1),
                'responsiveness' => round($resp, 1),
                'triage'         => round($triage, 1),
                'backlog'        => round($backlog, 1),
            ],
        ];
    }

    private static function clamp01(float $v): float
    {
        return $v < 0 ? 0.0 : ($v > 1 ? 1.0 : $v);
    }
}
