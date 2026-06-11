<?php
declare(strict_types=1);

namespace Spectranox\Modules\UEBA;

use Spectranox\Core\{DB, Ulid};
use Spectranox\Modules\UEBA\ML\DBSCAN;

/**
 * Peer-group analysis.
 *
 * Groups users by role and compares each user's behavior against their peers.
 * Per group it computes feature means/stddevs and runs DBSCAN over normalized
 * feature vectors — users that fall into the "noise" label don't fit any dense
 * peer cluster and are flagged as peer outliers (a classic "this account
 * behaves unlike everyone with the same job" signal).
 */
final class PeerGroup
{
    public const WINDOW_DAYS = 14;
    private const MIN_GROUP = 4;

    public static function runAllTenants(): int
    {
        $n = 0;
        foreach (DB::all("SELECT id FROM tenants WHERE status='active'") as $t) $n += self::run($t['id']);
        return $n;
    }

    /** @return int peer groups processed */
    public static function run(string $tenantId): int
    {
        // username -> feature vector
        $features = self::featuresByUser($tenantId);
        if (!$features) return 0;

        // username -> role
        $roles = [];
        foreach (DB::all("SELECT username, role FROM users WHERE tenant_id = :t", ['t' => $tenantId]) as $u) {
            $roles[$u['username']] = $u['role'];
        }

        // Bucket users by role group.
        $groups = [];
        foreach ($features as $user => $vec) {
            $role = $roles[$user] ?? 'unknown';
            $groups['role:' . $role][$user] = $vec;
        }

        $processed = 0;
        foreach ($groups as $groupKey => $members) {
            if (count($members) < self::MIN_GROUP) continue;

            $keys = array_keys($members);
            $vectors = array_values($members);
            $normalized = self::normalize($vectors);

            // DBSCAN: eps tuned for normalized space; outliers = label -1.
            $labels = (new DBSCAN(eps: 1.2, minPts: 2))->fit($normalized);
            $outliers = [];
            foreach ($labels as $i => $lab) if ($lab === -1) $outliers[] = $keys[$i];

            $stats = self::featureStats($vectors);
            self::persistGroup($tenantId, $groupKey, count($members), $stats, $outliers);

            // Flag outliers on their entity scores.
            foreach ($outliers as $user) {
                DB::run(
                    "UPDATE ueba_entity_scores SET peer_outlier = 1
                      WHERE tenant_id = :t AND entity_type = 'user' AND entity_key = :k",
                    ['t' => $tenantId, 'k' => $user]
                );
            }
            $processed++;
        }
        return $processed;
    }

    /** @return array<string,array<int,float>> */
    private static function featuresByUser(string $tenantId): array
    {
        $rows = DB::all(
            "SELECT user_name AS k,
                    COUNT(*) AS event_count,
                    SUM(category='authentication' AND outcome='failure') AS failed_logins,
                    COUNT(DISTINCT src_ip) AS distinct_src_ip,
                    COUNT(DISTINCT dst_ip) AS distinct_dst_ip,
                    SUM(HOUR(occurred_at) < 6 OR HOUR(occurred_at) >= 20) AS after_hours,
                    SUM(severity IN ('HIGH','CRITICAL')) AS high_sev
               FROM events
              WHERE tenant_id = :t AND user_name IS NOT NULL AND user_name <> ''
                AND occurred_at >= NOW() - INTERVAL :d DAY
              GROUP BY user_name LIMIT 5000",
            ['t' => $tenantId, 'd' => self::WINDOW_DAYS]
        );
        $out = [];
        foreach ($rows as $r) {
            $out[(string)$r['k']] = [
                (float)$r['event_count'], (float)$r['failed_logins'], (float)$r['distinct_src_ip'],
                (float)$r['distinct_dst_ip'], (float)$r['after_hours'], (float)$r['high_sev'],
            ];
        }
        return $out;
    }

    /** Z-normalize each feature column so DBSCAN distances are scale-free. */
    private static function normalize(array $vectors): array
    {
        $cols = count($vectors[0] ?? []);
        $means = array_fill(0, $cols, 0.0);
        $stds  = array_fill(0, $cols, 0.0);
        $n = count($vectors);
        for ($c = 0; $c < $cols; $c++) {
            $col = array_column($vectors, $c);
            $m = array_sum($col) / $n;
            $var = 0.0; foreach ($col as $v) $var += ($v - $m) ** 2;
            $means[$c] = $m; $stds[$c] = sqrt($var / $n) ?: 1.0;
        }
        return array_map(function ($v) use ($means, $stds, $cols) {
            $z = [];
            for ($c = 0; $c < $cols; $c++) $z[] = ($v[$c] - $means[$c]) / $stds[$c];
            return $z;
        }, $vectors);
    }

    private static function featureStats(array $vectors): array
    {
        $names = ['event_count', 'failed_logins', 'distinct_src_ip', 'distinct_dst_ip', 'after_hours', 'high_sev'];
        $n = count($vectors);
        $stats = [];
        foreach ($names as $c => $name) {
            $col = array_column($vectors, $c);
            $m = array_sum($col) / $n;
            $var = 0.0; foreach ($col as $v) $var += ($v - $m) ** 2;
            $stats[$name] = ['mean' => round($m, 2), 'std' => round(sqrt($var / $n), 2)];
        }
        return $stats;
    }

    private static function persistGroup(string $tenantId, string $groupKey, int $members, array $stats, array $outliers): void
    {
        DB::run(
            "INSERT INTO ueba_peer_groups (id, tenant_id, group_key, entity_type, member_count, feature_stats, outliers)
             VALUES (:id, :t, :g, 'user', :n, :s, :o)
             ON DUPLICATE KEY UPDATE member_count = :n2, feature_stats = :s2, outliers = :o2",
            [
                'id' => Ulid::generate(), 't' => $tenantId, 'g' => $groupKey, 'n' => $members,
                's' => json_encode($stats), 'o' => json_encode(array_values($outliers)),
                'n2' => $members, 's2' => json_encode($stats), 'o2' => json_encode(array_values($outliers)),
            ]
        );
    }
}
