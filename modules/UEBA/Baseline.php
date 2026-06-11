<?php
declare(strict_types=1);

namespace Spectranox\Modules\UEBA;

use Spectranox\Core\{DB, Ulid};

/**
 * Rolling rebuild of per-entity baselines.
 * For each (entity_type, entity_key, feature) computes mean + stddev
 * over the past 14 days of 5-minute buckets.
 */
final class Baseline
{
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

            foreach ($rows as $r) {
                $std = (float)($r['std_v'] ?? 0);
                if ($std < 0.5) $std = 0.5; // smoothing
                DB::run(
                    "INSERT INTO ueba_baselines (id, tenant_id, entity_type, entity_key, feature, mean_value, std_value, sample_size)
                     VALUES (:id, :t, :et, :k, :f, :m1, :s1, :n1)
                     ON DUPLICATE KEY UPDATE mean_value = :m2, std_value = :s2, sample_size = :n2",
                    [
                        'id' => Ulid::generate(),
                        't'  => $tenantId,
                        'et' => $entityType,
                        'k'  => $r['k'],
                        'f'  => $feature,
                        'm1' => (float)$r['mean_v'], 'm2' => (float)$r['mean_v'],
                        's1' => $std,                's2' => $std,
                        'n1' => (int)$r['samples'],  'n2' => (int)$r['samples'],
                    ]
                );
                $count++;
            }
        }
        return $count;
    }
}
