<?php
declare(strict_types=1);

namespace Spectranox\Modules\UEBA;

use Spectranox\Core\DB;

/**
 * Insider-threat scoring for a user.
 *
 * Weights behaviors associated with malicious or negligent insiders:
 * disproportionate after-hours activity, broad data-access fan-out (an
 * exfiltration proxy: many distinct destinations / hosts touched), and access
 * to sensitive/high-severity resources. Operates on the same rolling feature
 * row built by BehaviorScorer to avoid re-querying.
 *
 * @return array{score:float, factors:array<string,mixed>}
 */
final class InsiderThreat
{
    public static function scoreUser(string $tenantId, string $user, array $featureRow = []): array
    {
        $score = 0.0;
        $factors = [];

        $events = (int)($featureRow['event_count'] ?? 0);
        $afterHours = (int)($featureRow['after_hours'] ?? 0);
        $distinctDst = (int)($featureRow['distinct_dst_ip'] ?? 0);
        $distinctHosts = (int)($featureRow['distinct_hosts'] ?? 0);
        $highSev = (int)($featureRow['high_sev'] ?? 0);

        if ($events > 0) {
            $ahRatio = $afterHours / $events;
            if ($ahRatio > 0.5 && $events >= 20) { $score += 30; $factors['after_hours_ratio'] = round($ahRatio, 2); }
            elseif ($ahRatio > 0.3 && $events >= 20) { $score += 15; $factors['after_hours_ratio'] = round($ahRatio, 2); }
        }

        // Data-access fan-out (exfiltration proxy).
        if ($distinctDst >= 25)  { $score += 30; $factors['data_fanout_dst'] = $distinctDst; }
        elseif ($distinctDst >= 10) { $score += 15; $factors['data_fanout_dst'] = $distinctDst; }
        if ($distinctHosts >= 15) { $score += 15; $factors['host_fanout'] = $distinctHosts; }

        // Sensitive / high-severity touches.
        if ($highSev >= 5) { $score += 20; $factors['high_severity_access'] = $highSev; }

        return ['score' => round(min(100.0, $score), 2), 'factors' => $factors];
    }
}
