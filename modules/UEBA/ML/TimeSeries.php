<?php
declare(strict_types=1);

namespace Spectranox\Modules\UEBA\ML;

/**
 * Online time-series anomaly detection via EWMA (exponentially weighted moving
 * average + variance). Adaptive: the baseline tracks gradual drift while still
 * flagging sudden spikes. Pure / stateless across calls — the caller persists
 * the returned state.
 */
final class TimeSeries
{
    /**
     * Update the EWMA state with a new observation and report its z-score
     * against the *prior* baseline (so a spike is scored before it pollutes
     * the mean).
     *
     * @param array{mean?:float,var?:float,n?:int} $state
     * @return array{z:float, mean:float, var:float, n:int, state:array}
     */
    public static function update(array $state, float $value, float $alpha = 0.3): array
    {
        $mean = $state['mean'] ?? $value;
        $var  = $state['var'] ?? 1.0;
        $n    = (int)($state['n'] ?? 0);

        $std = sqrt(max(1e-6, $var));
        $z = $n < 2 ? 0.0 : ($value - $mean) / max(0.5, $std);

        // EWMA update of mean and variance.
        $diff = $value - $mean;
        $newMean = $mean + $alpha * $diff;
        $newVar  = (1 - $alpha) * ($var + $alpha * $diff * $diff);
        $newState = ['mean' => $newMean, 'var' => $newVar, 'n' => $n + 1];

        return ['z' => round($z, 3), 'mean' => $newMean, 'var' => $newVar, 'n' => $n + 1, 'state' => $newState];
    }

    /**
     * Score a full series at once, returning the per-point z-scores. Useful for
     * batch backtesting a metric (e.g. hourly login counts for a user).
     * @param array<int,float> $series
     * @return array<int,float>
     */
    public static function scoreSeries(array $series, float $alpha = 0.3): array
    {
        $state = [];
        $out = [];
        foreach ($series as $v) {
            $r = self::update($state, (float)$v, $alpha);
            $out[] = $r['z'];
            $state = $r['state'];
        }
        return $out;
    }
}
