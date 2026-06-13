<?php
declare(strict_types=1);

namespace Spectranox\Modules\UEBA;

use Spectranox\Core\DB;

/**
 * Real-time per-event anomaly score. Deviation is measured against both the
 * long-run mean/std and the adaptive EWMA baseline; the EWMA z is preferred
 * when available because it tracks gradual drift (fewer false positives on
 * organic growth) while still flagging sudden spikes.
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
                "SELECT mean_value, std_value, ewma_value, ewma_var FROM ueba_baselines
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
            $zStatic = ($current - (float)$b['mean_value']) / max(0.5, (float)$b['std_value']);
            $zEwma = null;
            if (isset($b['ewma_value'], $b['ewma_var']) && $b['ewma_value'] !== null) {
                $ewmaStd = sqrt(max(1e-6, (float)$b['ewma_var']));
                $zEwma = ($current - (float)$b['ewma_value']) / max(0.5, $ewmaStd);
            }
            // Prefer the adaptive EWMA deviation when present (drift-aware, fewer FPs).
            $z = $zEwma ?? $zStatic;
            if ($best === null || $z > $best['z']) {
                $best = [
                    'entity_type' => $type,
                    'entity_key'  => $key,
                    'feature'     => $feature,
                    'current'     => $current,
                    'mean'        => (float)$b['mean_value'],
                    'std'         => (float)$b['std_value'],
                    'ewma'        => isset($b['ewma_value']) ? (float)$b['ewma_value'] : null,
                    'z'           => round($z, 2),
                    'z_static'    => round($zStatic, 2),
                    'z_ewma'      => $zEwma !== null ? round($zEwma, 2) : null,
                ];
            }
        }
        return $best;
    }
}
