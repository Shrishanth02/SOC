<?php
declare(strict_types=1);

namespace Spectranox\Modules\UEBA;

use Spectranox\Core\{DB, Ulid};
use Spectranox\Modules\UEBA\ML\IsolationForest;

/**
 * UEBA 2.0 behavioral scoring orchestrator.
 *
 * Builds a per-user behavioral feature matrix over a rolling window, runs an
 * Isolation Forest across the population to find multivariate outliers, folds
 * in account-takeover and insider-threat sub-scores, and persists an adaptive
 * per-entity risk score (`ueba_entity_scores`). Adaptive: the new risk is
 * blended with the prior (EWMA) so scores track behavior without thrashing.
 */
final class BehaviorScorer
{
    public const WINDOW_DAYS = 14;
    private const ALPHA = 0.4; // adaptive blend toward the new observation

    /** Feature names, in vector order. */
    public const FEATURES = [
        'event_count', 'failed_logins', 'success_logins',
        'distinct_src_ip', 'distinct_dst_ip', 'distinct_hosts',
        'after_hours', 'high_sev',
    ];

    public static function runAllTenants(): int
    {
        $n = 0;
        foreach (DB::all("SELECT id FROM tenants WHERE status='active'") as $t) $n += self::run($t['id']);
        return $n;
    }

    /** @return int entities scored */
    public static function run(string $tenantId): int
    {
        $vectors = self::featureMatrix($tenantId);
        if (count($vectors) < 1) return 0;

        $matrix = array_values(array_map(fn($v) => $v['vec'], $vectors));

        // Isolation Forest across the population (needs a few samples to mean
        // anything; with 1-2 entities everything is "normal").
        $behaviorScores = array_fill(0, count($matrix), 0.0);
        if (count($matrix) >= 8) {
            $forest = new IsolationForest(numTrees: 80, subSample: 256);
            $forest->fit($matrix);
            foreach ($forest->scoreAll($matrix) as $i => $s) {
                // Map IF score (0.5 normal → 1 anomalous) to 0-100 behavior score.
                $behaviorScores[$i] = max(0.0, min(100.0, ($s - 0.5) * 200.0));
            }
        }

        $count = 0;
        foreach (array_values($vectors) as $i => $entity) {
            $user = $entity['key'];
            $class = self::classify($user);
            $behavior = round($behaviorScores[$i], 2);
            $ato = AccountTakeover::scoreUser($tenantId, $user);
            $insider = InsiderThreat::scoreUser($tenantId, $user, $entity['raw']);

            // Composite risk: weighted max-leaning blend of the signals.
            $risk = min(100.0, 0.45 * $behavior + 0.30 * $ato['score'] + 0.25 * $insider['score']);
            $risk = max($risk, 0.6 * max($behavior, $ato['score'], $insider['score'])); // don't bury a single strong signal

            self::persist($tenantId, 'user', $user, $class, $risk, $behavior, $ato, $insider);
            $count++;
        }
        return $count;
    }

    /** @return array<int,array{key:string,vec:array<int,float>,raw:array}> */
    private static function featureMatrix(string $tenantId): array
    {
        $rows = DB::all(
            "SELECT user_name AS k,
                    COUNT(*) AS event_count,
                    SUM(category='authentication' AND outcome='failure') AS failed_logins,
                    SUM(category='authentication' AND outcome='success') AS success_logins,
                    COUNT(DISTINCT src_ip) AS distinct_src_ip,
                    COUNT(DISTINCT dst_ip) AS distinct_dst_ip,
                    COUNT(DISTINCT host_name) AS distinct_hosts,
                    SUM(HOUR(occurred_at) < 6 OR HOUR(occurred_at) >= 20) AS after_hours,
                    SUM(severity IN ('HIGH','CRITICAL')) AS high_sev
               FROM events
              WHERE tenant_id = :t AND user_name IS NOT NULL AND user_name <> ''
                AND occurred_at >= NOW() - INTERVAL :d DAY
              GROUP BY user_name
              LIMIT 5000",
            ['t' => $tenantId, 'd' => self::WINDOW_DAYS]
        );
        $out = [];
        foreach ($rows as $r) {
            $vec = [];
            foreach (self::FEATURES as $f) $vec[] = (float)($r[$f] ?? 0);
            $out[] = ['key' => (string)$r['k'], 'vec' => $vec, 'raw' => $r];
        }
        return $out;
    }

    /** Heuristic entity classification (service accounts behave differently). */
    public static function classify(string $name): string
    {
        $n = strtolower($name);
        if (str_ends_with($n, '$')) return 'service_account';
        if (preg_match('/(^|[_\-.])(svc|service|system|daemon|bot|automation|backup)([_\-.]|$)/', $n)) return 'service_account';
        if (preg_match('/(admin|root|administrator)/', $n)) return 'admin';
        return 'user';
    }

    private static function persist(string $tenantId, string $type, string $key, string $class, float $risk, float $behavior, array $ato, array $insider): void
    {
        $prior = DB::first(
            "SELECT risk_score FROM ueba_entity_scores WHERE tenant_id = :t AND entity_type = :et AND entity_key = :k",
            ['t' => $tenantId, 'et' => $type, 'k' => $key]
        );
        if ($prior) {
            // Adaptive EWMA blend with the prior score.
            $risk = (1 - self::ALPHA) * (float)$prior['risk_score'] + self::ALPHA * $risk;
        }
        $factors = [
            'behavior' => $behavior,
            'ato' => $ato['score'], 'ato_factors' => $ato['factors'],
            'insider' => $insider['score'], 'insider_factors' => $insider['factors'],
        ];
        DB::run(
            "INSERT INTO ueba_entity_scores (id, tenant_id, entity_type, entity_key, entity_class, risk_score, behavior_score, ato_score, insider_score, factors, model)
             VALUES (:id, :t, :et, :k, :c, :r, :b, :a, :i, :f, 'isolation_forest')
             ON DUPLICATE KEY UPDATE entity_class=:c2, risk_score=:r2, behavior_score=:b2, ato_score=:a2, insider_score=:i2, factors=:f2, model='isolation_forest'",
            [
                'id' => Ulid::generate(), 't' => $tenantId, 'et' => $type, 'k' => substr($key, 0, 255),
                'c' => $class, 'r' => round($risk, 2), 'b' => $behavior, 'a' => $ato['score'], 'i' => $insider['score'],
                'f' => json_encode($factors),
                'c2' => $class, 'r2' => round($risk, 2), 'b2' => $behavior, 'a2' => $ato['score'], 'i2' => $insider['score'],
                'f2' => json_encode($factors),
            ]
        );
    }
}
