<?php
declare(strict_types=1);

namespace Spectranox\Modules\UEBA;

use Spectranox\Core\{DB, Ulid};
use Spectranox\Modules\UEBA\ML\TimeSeries;

/**
 * Rolling rebuild of per-entity baselines.
 * For each (entity_type, entity_key, feature) computes mean + stddev
 * over the past 14 days of 5-minute buckets, plus an adaptive EWMA
 * mean/variance (recency-weighted) so the baseline tracks gradual drift
 * while Anomaly scoring stays sensitive to sudden spikes.
 */
final class Baseline
{
    /** EWMA smoothing factor for adaptive baselines. */
    public const EWMA_ALPHA = 0.3;

    public const WINDOW_DAYS = 14;

    public const FEATURES = [
        'failed_logins'      => ["category='authentication' AND outcome='failure'", 'src_ip'],
        'success_logins'     => ["category='authentication' AND outcome='success'", 'user_name'],
        'unique_dst_ips'     => ["category='network'", 'src_ip'],
        'http_errors'        => ["category='web' AND http_status >= 400", 'src_ip'],
        'critical_events'    => ["severity IN ('CRITICAL','HIGH')", 'src_ip'],
    ];

    public static function rebuildAllTenants(): int
    {
        $tenants = DB::all("SELECT id FROM tenants WHERE status='active'");
        $n = 0;
        foreach ($tenants as $t) $n += self::rebuild($t['id']);
        return $n;
    }

    public static function rebuild(string $tenantId): int
    {
        $count = 0;
        foreach (self::FEATURES as $feature => [$filter, $groupBy]) {
            $entityType = match ($groupBy) {
                'src_ip', 'dst_ip' => 'ip',
                'user_name'        => 'user',
                'host_name'        => 'host',
                default            => 'ip',
            };

            $sql = "SELECT `$groupBy` AS k,
                           AVG(c) AS mean_v,
                           STDDEV_POP(c) AS std_v,
                           COUNT(*) AS samples
                    FROM (
                       SELECT `$groupBy`, FLOOR(UNIX_TIMESTAMP(occurred_at) / 300) AS bucket, COUNT(*) AS c
                       FROM events
                       WHERE tenant_id = :t
                         AND occurred_at >= NOW() - INTERVAL :d DAY
                         AND `$groupBy` IS NOT NULL
                         AND $filter
                       GROUP BY `$groupBy`, bucket
                    ) sub
                    GROUP BY `$groupBy`";
            $rows = DB::all($sql, ['t' => $tenantId, 'd' => self::WINDOW_DAYS]);

            // Adaptive EWMA per entity over the ordered bucket series (same active
            // buckets STDDEV_POP uses). Final mean/var feed the dormant ewma_* columns.
            $ewma = self::ewmaByEntity($tenantId, $groupBy, $filter);

            foreach ($rows as $r) {
                $std = (float)($r['std_v'] ?? 0);
                if ($std < 0.5) $std = 0.5; // smoothing
                $e = $ewma[(string)$r['k']] ?? null;
                $ewmaMean = $e['mean'] ?? (float)$r['mean_v'];
                $ewmaVar  = $e['var']  ?? ($std * $std);
                DB::run(
                    "INSERT INTO ueba_baselines (id, tenant_id, entity_type, entity_key, feature, mean_value, std_value, sample_size, ewma_value, ewma_var)
                     VALUES (:id, :t, :et, :k, :f, :m1, :s1, :n1, :ev1, :evar1)
                     ON DUPLICATE KEY UPDATE mean_value = :m2, std_value = :s2, sample_size = :n2, ewma_value = :ev2, ewma_var = :evar2",
                    [
                        'id' => Ulid::generate(),
                        't'  => $tenantId,
                        'et' => $entityType,
                        'k'  => $r['k'],
                        'f'  => $feature,
                        'm1' => (float)$r['mean_v'], 'm2' => (float)$r['mean_v'],
                        's1' => $std,                's2' => $std,
                        'n1' => (int)$r['samples'],  'n2' => (int)$r['samples'],
                        'ev1' => $ewmaMean,          'ev2' => $ewmaMean,
                        'evar1' => $ewmaVar,         'evar2' => $ewmaVar,
                    ]
                );
                $count++;
            }
        }
        return $count;
    }

    /**
     * Final EWMA mean/variance per entity over the chronologically-ordered
     * active 5-minute bucket counts. Returns [entity_key => ['mean'=>..,'var'=>..]].
     */
    private static function ewmaByEntity(string $tenantId, string $groupBy, string $filter): array
    {
        $sql = "SELECT `$groupBy` AS k, COUNT(*) AS c
                FROM events
                WHERE tenant_id = :t
                  AND occurred_at >= NOW() - INTERVAL :d DAY
                  AND `$groupBy` IS NOT NULL
                  AND $filter
                GROUP BY `$groupBy`, FLOOR(UNIX_TIMESTAMP(occurred_at) / 300)
                ORDER BY `$groupBy`, FLOOR(UNIX_TIMESTAMP(occurred_at) / 300)";
        $rows = DB::all($sql, ['t' => $tenantId, 'd' => self::WINDOW_DAYS]);

        $out = [];
        $state = [];
        $cur = null;
        foreach ($rows as $r) {
            $k = (string)$r['k'];
            if ($k !== $cur) { $cur = $k; $state = []; }
            $res = TimeSeries::update($state, (float)$r['c'], self::EWMA_ALPHA);
            $state = $res['state'];
            $out[$k] = ['mean' => $res['mean'], 'var' => $res['var']];
        }
        return $out;
    }
}
