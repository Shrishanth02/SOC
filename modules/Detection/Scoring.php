<?php
declare(strict_types=1);

namespace Spectranox\Modules\Detection;

final class Scoring
{
    public static function baseFor(string $severity): float
    {
        return match (strtoupper($severity)) {
            'CRITICAL' => 90,
            'HIGH'     => 70,
            'MEDIUM'   => 45,
            'LOW'      => 25,
            default    => 10,
        };
    }

    /** Decay an existing risk score given hours since last seen. */
    public static function decay(float $score, float $hoursSince, float $halfLifeH = 24): float
    {
        $lambda = log(2) / $halfLifeH;
        return round($score * exp(-$lambda * $hoursSince), 2);
    }

    /** Composite: severity + IOC confidence + frequency + recency. */
    public static function composite(string $severity, int $confidence, int $hitCount, float $hoursSinceFirst): float
    {
        $base = self::baseFor($severity);
        $conf = $confidence / 100;
        $freq = min(20, log(1 + $hitCount) * 5);
        $rec  = self::decay($base, $hoursSinceFirst);
        return round(min(100, $rec + $freq) * (0.5 + 0.5 * $conf), 2);
    }
}
