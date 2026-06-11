<?php
declare(strict_types=1);

namespace Spectranox\Modules\Intel;

/**
 * IOC scoring + aging (pure, testable).
 *
 * Threat intel decays: an IP that was malicious 6 months ago is often
 * reassigned. `agedConfidence` halves a value's confidence every `halfLife`
 * days; `compositeScore` blends aged confidence with live provider verdicts and
 * local hit frequency into a 0–100 score the platform uses to prioritize and
 * to retire stale indicators.
 */
final class IocScoring
{
    public const DEFAULT_HALF_LIFE_DAYS = 30.0;
    public const RETIRE_BELOW = 15.0; // score under which an IOC is aged-out

    /** Exponential confidence decay with age. */
    public static function agedConfidence(float $confidence, float $ageDays, float $halfLife = self::DEFAULT_HALF_LIFE_DAYS): float
    {
        if ($ageDays <= 0) return $confidence;
        return round($confidence * (2 ** (-$ageDays / max(0.1, $halfLife))), 2);
    }

    /**
     * Composite 0–100 score.
     * @param array<int,bool> $providerVerdicts true = provider says malicious
     */
    public static function compositeScore(float $baseConfidence, array $providerVerdicts, int $hitCount, float $ageDays, float $halfLife = self::DEFAULT_HALF_LIFE_DAYS): float
    {
        $aged = self::agedConfidence($baseConfidence, $ageDays, $halfLife);
        $maliciousCount = count(array_filter($providerVerdicts));
        $providerBoost = min(40.0, $maliciousCount * 20.0);
        $hitBoost = $hitCount > 0 ? min(15.0, log(1 + $hitCount) * 5.0) : 0.0;
        $score = 0.5 * $aged + $providerBoost + $hitBoost;
        return round(max(0.0, min(100.0, $score)), 2);
    }

    public static function shouldRetire(float $score): bool
    {
        return $score < self::RETIRE_BELOW;
    }

    /** Days between a timestamp and now. */
    public static function ageDays(?string $firstSeen): float
    {
        if (!$firstSeen) return 0.0;
        $ts = strtotime($firstSeen);
        if ($ts === false) return 0.0;
        return max(0.0, (time() - $ts) / 86400.0);
    }
}
