<?php
declare(strict_types=1);

namespace Spectranox\Modules\Detection;

use Spectranox\Core\{DB, Ulid};

/**
 * Entity relationship graph.
 *
 * Derives a co-occurrence graph from alert entities: every pair of entities
 * seen together in an alert becomes a weighted edge. Powers pivoting ("what
 * else touched this host?") and feeds campaign detection.
 */
final class EntityGraph
{
    private const WINDOW_HOURS = 168; // 7 days
    private const ENTITY_KEYS = ['ips' => 'ip', 'users' => 'user', 'hosts' => 'host',
                                 'hashes' => 'hash', 'domains' => 'domain', 'urls' => 'url'];

    /**
     * Extract undirected entity pairs from an alert's entities map. (pure)
     * Returns canonical edges [['src_type','src_value','dst_type','dst_value'], ...]
     * with each pair ordered deterministically so the upsert key is stable.
     * @return array<int,array{0:string,1:string,2:string,3:string}>
     */
    public static function edgesFromEntities(array $entities): array
    {
        $nodes = [];
        foreach (self::ENTITY_KEYS as $key => $type) {
            foreach (($entities[$key] ?? []) as $v) {
                $v = (string)$v;
                if ($v !== '') $nodes[] = [$type, $v];
            }
        }
        $edges = [];
        $n = count($nodes);
        for ($i = 0; $i < $n; $i++) {
            for ($j = $i + 1; $j < $n; $j++) {
                [$at, $av] = $nodes[$i];
                [$bt, $bv] = $nodes[$j];
                // Deterministic ordering: by "type|value" string.
                if ("$at|$av" <= "$bt|$bv") $edges[] = [$at, $av, $bt, $bv];
                else                        $edges[] = [$bt, $bv, $at, $av];
            }
        }
        return $edges;
    }

    /** Rebuild/refresh edges for a tenant from recent alerts. Returns edges touched. */
    public static function rebuild(string $tenantId): int
    {
        $alerts = DB::all(
            "SELECT entities FROM alerts
              WHERE tenant_id = :t AND last_seen >= (NOW() - INTERVAL :h HOUR)
              ORDER BY last_seen DESC LIMIT 5000",
            ['t' => $tenantId, 'h' => self::WINDOW_HOURS]
        );
        $touched = 0;
        foreach ($alerts as $a) {
            $ents = json_decode((string)($a['entities'] ?? '{}'), true) ?: [];
            foreach (self::edgesFromEntities($ents) as [$st, $sv, $dt, $dv]) {
                self::upsertEdge($tenantId, $st, $sv, $dt, $dv);
                $touched++;
            }
        }
        return $touched;
    }

    private static function upsertEdge(string $tenantId, string $st, string $sv, string $dt, string $dv): void
    {
        DB::run(
            "INSERT INTO entity_relationships (id, tenant_id, src_type, src_value, dst_type, dst_value, relation, weight)
             VALUES (:id, :t, :st, :sv, :dt, :dv, 'co_occurred', 1)
             ON DUPLICATE KEY UPDATE weight = weight + 1, last_seen = CURRENT_TIMESTAMP(3)",
            ['id' => Ulid::generate(), 't' => $tenantId, 'st' => $st, 'sv' => substr($sv, 0, 255),
             'dt' => $dt, 'dv' => substr($dv, 0, 255)]
        );
    }

    /**
     * Neighbours of an entity (one hop), heaviest edges first.
     * @return array<int,array>
     */
    public static function neighbors(string $tenantId, string $type, string $value, int $limit = 50): array
    {
        $rows = DB::all(
            "SELECT src_type, src_value, dst_type, dst_value, relation, weight, last_seen
               FROM entity_relationships
              WHERE tenant_id = :t AND (
                    (src_type = :st AND src_value = :sv) OR (dst_type = :dt AND dst_value = :dv))
              ORDER BY weight DESC LIMIT :lim",
            ['t' => $tenantId, 'st' => $type, 'sv' => $value, 'dt' => $type, 'dv' => $value, 'lim' => $limit]
        );
        $out = [];
        foreach ($rows as $r) {
            $isSrc = ($r['src_type'] === $type && $r['src_value'] === $value);
            $out[] = [
                'type'   => $isSrc ? $r['dst_type'] : $r['src_type'],
                'value'  => $isSrc ? $r['dst_value'] : $r['src_value'],
                'relation' => $r['relation'],
                'weight' => (int)$r['weight'],
                'last_seen' => $r['last_seen'],
            ];
        }
        return $out;
    }

    /** A node + its neighbours, as a graph payload for visualization. */
    public static function subgraph(string $tenantId, string $type, string $value, int $limit = 50): array
    {
        $neighbors = self::neighbors($tenantId, $type, $value, $limit);
        $nodes = [['id' => "$type:$value", 'type' => $type, 'value' => $value, 'center' => true]];
        $edges = [];
        foreach ($neighbors as $n) {
            $nid = "{$n['type']}:{$n['value']}";
            $nodes[] = ['id' => $nid, 'type' => $n['type'], 'value' => $n['value'], 'center' => false];
            $edges[] = ['from' => "$type:$value", 'to' => $nid, 'weight' => $n['weight'], 'relation' => $n['relation']];
        }
        return ['nodes' => $nodes, 'edges' => $edges];
    }
}
