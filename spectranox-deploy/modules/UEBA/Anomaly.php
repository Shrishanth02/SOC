<?php
declare(strict_types=1);

namespace Spectranox\Modules\UEBA;

use Spectranox\Core\DB;

/**
 * Real-time per-event anomaly score:
 *   z = (current_5m_count - mean) / std
 */
final class Anomaly
{
    public static function score(array $event): ?array
    {
        $tid = $event['tenant_id'] ?? null;
        if (!$tid) return null;

        // pick the most relevant feature based on event shape
        $candidates = [];
        if (($event['category'] ?? '') === 'authentication' && ($event['outcome'] ?? '') === 'failure' && !empty($event['src_ip'])) {
            $candidates[] = ['ip', $event['src_ip'], 'failed_logins'];
        }
        if (($event['category'] ?? '') === 'web' && !empty($event['src_ip'])) {
            $candidates[] = ['ip', $event['src_ip'], 'http_errors'];
        }
        if (in_array(($event['severity'] ?? ''), ['HIGH','CRITICAL'], true) && !empty($event['src_ip'])) {
            $candidates[] = ['ip', $event['src_ip'], 'critical_events'];
        }
        if (empty($candidates)) return null;

        $best = null;
        foreach ($candidates as [$type, $key, $feature]) {
            $b = DB::first(
                "SELECT mean_value, std_value FROM ueba_baselines
                 WHERE tenant_id = :t AND entity_type = :et AND entity_key = :k AND feature = :f",
                ['t' => $tid, 'et' => $type, 'k' => $key, 'f' => $feature]
            );
            if (!$b) continue;

            $current = (int)DB::value(
                "SELECT COUNT(*) FROM events
                  WHERE tenant_id = :t AND src_ip = :ip
                    AND occurred_at >= NOW() - INTERVAL 5 MINUTE",
                ['t' => $tid, 'ip' => $key]
            );
            $z = ($current - (float)$b['mean_value']) / max(0.5, (float)$b['std_value']);
            if ($best === null || $z > $best['z']) {
                $best = [
                    'entity_type' => $type,
                    'entity_key'  => $key,
                    'feature'     => $feature,
                    'current'     => $current,
                    'mean'        => (float)$b['mean_value'],
                    'std'         => (float)$b['std_value'],
                    'z'           => round($z, 2),
                ];
            }
        }
        return $best;
    }
}
