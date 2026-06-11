<?php
declare(strict_types=1);

namespace Spectranox\Modules\Detection;

use Spectranox\Core\DB;
use Spectranox\Modules\Alerts\Manager as AlertManager;

/**
 * Multi-stage correlation. Run on a schedule by the worker.
 * Each correlation pattern is a tiny declarative spec.
 */
final class Correlation
{
    public const PATTERNS = [
        [
            'name'      => 'Successful brute force',
            'severity'  => 'CRITICAL',
            'mitre'     => ['Credential Access', 'T1110'],
            'window_s'  => 600,
            'stages'    => [
                ['action' => 'login_failed', 'min' => 10, 'group_by' => 'src_ip'],
                ['action' => 'login_success', 'min' => 1,  'group_by' => 'src_ip'],
            ],
        ],
        [
            'name'      => 'Port scan followed by exploitation attempt',
            'severity'  => 'HIGH',
            'mitre'     => ['Reconnaissance', 'T1595'],
            'window_s'  => 300,
            'stages'    => [
                ['category' => 'network', 'action' => 'port_probe', 'min' => 20, 'group_by' => 'src_ip'],
                ['category' => 'web', 'severity' => 'HIGH', 'min' => 1, 'group_by' => 'src_ip'],
            ],
        ],
        [
            'name'      => 'Suspicious file write followed by execution',
            'severity'  => 'HIGH',
            'mitre'     => ['Execution', 'T1059'],
            'window_s'  => 120,
            'stages'    => [
                ['category' => 'file', 'action' => 'file_created', 'min' => 1, 'group_by' => 'host_name'],
                ['category' => 'process', 'action' => 'process_created', 'min' => 1, 'group_by' => 'host_name'],
            ],
        ],
    ];

    public static function run(string $tenantId): int
    {
        $fired = 0;
        foreach (self::PATTERNS as $p) {
            $fired += self::evaluate($tenantId, $p);
        }

        // Correlation Engine 2.0 (Task 3). Each stage is guarded so a missing
        // migration 0003 or a transient error never breaks event correlation.
        try { KillChain::detect($tenantId); }          catch (\Throwable $e) { \Spectranox\Core\Logger::warn('killchain_failed', ['err' => $e->getMessage()]); }
        try { EntityGraph::rebuild($tenantId); }        catch (\Throwable $e) { \Spectranox\Core\Logger::warn('entitygraph_failed', ['err' => $e->getMessage()]); }
        try { CampaignDetector::detect($tenantId); }    catch (\Throwable $e) { \Spectranox\Core\Logger::warn('campaign_failed', ['err' => $e->getMessage()]); }
        try { ThreatActorTracker::track($tenantId); }   catch (\Throwable $e) { \Spectranox\Core\Logger::warn('actor_track_failed', ['err' => $e->getMessage()]); }

        return $fired;
    }

    private static function evaluate(string $tenantId, array $pattern): int
    {
        $window = (int)$pattern['window_s'];
        $stages = $pattern['stages'];
        $groupBy = $stages[0]['group_by'] ?? 'src_ip';

        // build per-stage event lookup grouped by key, in the last $window seconds
        $groupedByStage = [];
        foreach ($stages as $idx => $s) {
            $filters = [
                'tenant_id' => $tenantId,
                'category'  => $s['category'] ?? null,
                'action'    => $s['action'] ?? null,
                'severity'  => $s['severity'] ?? null,
            ];
            $rows = self::queryEvents($filters, $window, $s['group_by']);
            foreach ($rows as $row) {
                $groupedByStage[$idx][$row['k']] = ['count' => (int)$row['cnt'], 'last' => $row['last_at']];
            }
        }

        if (empty($groupedByStage[0])) return 0;

        $fired = 0;
        foreach ($groupedByStage[0] as $key => $first) {
            if ($first['count'] < ($stages[0]['min'] ?? 1)) continue;
            $ok = true;
            for ($i = 1; $i < count($stages); $i++) {
                $hit = $groupedByStage[$i][$key] ?? null;
                if (!$hit || $hit['count'] < ($stages[$i]['min'] ?? 1)) { $ok = false; break; }
                if (strtotime($hit['last']) < strtotime($first['last']) - $window) { $ok = false; break; }
            }
            if (!$ok) continue;

            AlertManager::createOrCorrelate([
                'tenant_id'      => $tenantId,
                'title'          => $pattern['name'],
                'description'    => "Multi-stage correlation matched for $groupBy=$key",
                'severity'       => $pattern['severity'],
                'risk_score'     => Scoring::baseFor($pattern['severity']) + 5,
                'confidence'     => 80,
                'entities'       => self::entitiesForKey($groupBy, $key),
                'mitre_tactic'   => $pattern['mitre'][0] ?? null,
                'mitre_technique'=> $pattern['mitre'][1] ?? null,
                'event_ids'      => [],
                'source_type'    => 'correlation',
            ]);
            $fired++;
        }
        return $fired;
    }

    private static function queryEvents(array $filters, int $windowS, string $groupBy): array
    {
        $clauses = ["tenant_id = :tid", "occurred_at > (NOW() - INTERVAL :w SECOND)"];
        $params = ['tid' => $filters['tenant_id'], 'w' => $windowS];
        foreach (['category', 'action', 'severity'] as $f) {
            if (!empty($filters[$f])) { $clauses[] = "$f = :$f"; $params[$f] = $filters[$f]; }
        }
        $where = implode(' AND ', $clauses);
        $sql = "SELECT `$groupBy` AS k, COUNT(*) AS cnt, MAX(occurred_at) AS last_at
                FROM events WHERE $where AND `$groupBy` IS NOT NULL
                GROUP BY `$groupBy`";
        return DB::all($sql, $params);
    }

    private static function entitiesForKey(string $groupBy, string $key): array
    {
        return match ($groupBy) {
            'src_ip', 'dst_ip' => ['ips' => [$key]],
            'user_name'        => ['users' => [$key]],
            'host_name'        => ['hosts' => [$key]],
            default            => [],
        };
    }
}
