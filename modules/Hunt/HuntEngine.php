<?php
declare(strict_types=1);

namespace Spectranox\Modules\Hunt;

use Spectranox\Core\{DB, Sigma};

/**
 * Threat-hunting engine. Provides the hunt modes a SOC analyst needs beyond
 * free-text KQL-lite search: Sigma search, IOC hunt, timeline reconstruction,
 * ATT&CK hunt, and entity hunt. All methods are tenant-scoped and bounded.
 */
final class HuntEngine
{
    private const SCAN_CAP = 5000;

    /** Compile a pasted Sigma rule and find matching recent events. */
    public static function sigmaSearch(string $tid, string $yaml, int $hours, int $limit): array
    {
        $parsed = Sigma::parseYaml($yaml);
        $matcher = Sigma::compile($parsed);
        $events = self::recentEvents($tid, $hours, self::SCAN_CAP);
        $hits = [];
        foreach ($events as $e) {
            if (Sigma::logsourceMatches($parsed, $e) && $matcher($e)) {
                $hits[] = $e;
                if (count($hits) >= $limit) break;
            }
        }
        return ['mode' => 'sigma', 'title' => $parsed['title'] ?? 'sigma', 'evaluated' => count($events),
                'count' => count($hits), 'data' => $hits];
    }

    /**
     * Hunt events that contain any of the supplied IOC values. With no values,
     * pulls the tenant's enabled IOCs and hunts those.
     * @param array<int,string> $values
     */
    public static function iocHunt(string $tid, array $values, int $hours, int $limit): array
    {
        if (!$values) {
            $values = array_column(
                DB::all("SELECT value FROM iocs WHERE (tenant_id IS NULL OR tenant_id=:t) AND enabled=1 LIMIT 500", ['t' => $tid]),
                'value'
            );
        }
        $values = array_values(array_unique(array_filter(array_map('trim', $values))));
        if (!$values) return ['mode' => 'ioc', 'count' => 0, 'data' => []];

        $hits = [];
        foreach ($values as $v) {
            if (count($hits) >= $limit) break;
            $rows = DB::all(
                "SELECT * FROM events
                  WHERE tenant_id = :t AND occurred_at >= NOW() - INTERVAL :h HOUR
                    AND (src_ip = :v1 OR dst_ip = :v2 OR file_hash_sha256 = :v3
                         OR user_name = :v4 OR http_url LIKE :vl)
                  ORDER BY occurred_at DESC LIMIT 50",
                ['t' => $tid, 'h' => $hours, 'v1' => $v, 'v2' => $v, 'v3' => strtolower($v),
                 'v4' => $v, 'vl' => '%' . $v . '%']
            );
            foreach ($rows as $r) { $r['_ioc'] = $v; $hits[] = $r; if (count($hits) >= $limit) break; }
        }
        return ['mode' => 'ioc', 'iocs_hunted' => count($values), 'count' => count($hits), 'data' => $hits];
    }

    /** Chronological timeline of an entity's events. */
    public static function timeline(string $tid, string $type, string $value, int $hours, int $limit): array
    {
        $col = self::entityColumn($type);
        if ($col === null) return ['mode' => 'timeline', 'count' => 0, 'data' => []];
        $rows = DB::all(
            "SELECT id, occurred_at, category, action, severity, outcome, src_ip, dst_ip,
                    user_name, host_name, process_name, message, mitre_technique
               FROM events
              WHERE tenant_id = :t AND `$col` = :v AND occurred_at >= NOW() - INTERVAL :h HOUR
              ORDER BY occurred_at ASC LIMIT :l",
            ['t' => $tid, 'v' => $value, 'h' => $hours, 'l' => $limit]
        );
        return ['mode' => 'timeline', 'entity' => "$type:$value", 'count' => count($rows), 'data' => $rows];
    }

    /** Hunt by ATT&CK technique or tactic across events and alerts. */
    /** True if the value looks like an ATT&CK technique id (e.g. T1059, T1059.001). */
    public static function isTechnique(string $value): bool
    {
        return (bool)preg_match('/^T\d{4}(\.\d{3})?$/i', trim($value));
    }

    public static function attackHunt(string $tid, string $value, int $hours, int $limit): array
    {
        $isTechnique = self::isTechnique($value);
        $col = $isTechnique ? 'mitre_technique' : 'mitre_tactic';
        $events = DB::all(
            "SELECT id, occurred_at, category, action, severity, src_ip, user_name, host_name, mitre_tactic, mitre_technique
               FROM events
              WHERE tenant_id = :t AND `$col` = :v AND occurred_at >= NOW() - INTERVAL :h HOUR
              ORDER BY occurred_at DESC LIMIT :l",
            ['t' => $tid, 'v' => $value, 'h' => $hours, 'l' => $limit]
        );
        $alerts = DB::all(
            "SELECT id, title, severity, status, `$col` AS mitre, first_seen, last_seen
               FROM alerts WHERE tenant_id = :t AND `$col` = :v ORDER BY last_seen DESC LIMIT 100",
            ['t' => $tid, 'v' => $value]
        );
        return ['mode' => 'attack', 'value' => $value, 'kind' => $isTechnique ? 'technique' : 'tactic',
                'count' => count($events), 'data' => $events, 'alerts' => $alerts];
    }

    /** Aggregate an entity's full activity profile. */
    public static function entityHunt(string $tid, string $type, string $value, int $hours): array
    {
        $col = self::entityColumn($type);
        if ($col === null) return ['mode' => 'entity', 'error' => 'unsupported_entity_type'];

        $summary = DB::first(
            "SELECT COUNT(*) c, MIN(occurred_at) first_seen, MAX(occurred_at) last_seen,
                    SUM(severity IN ('HIGH','CRITICAL')) high_sev
               FROM events WHERE tenant_id = :t AND `$col` = :v AND occurred_at >= NOW() - INTERVAL :h HOUR",
            ['t' => $tid, 'v' => $value, 'h' => $hours]
        );
        $byCategory = DB::all(
            "SELECT category, COUNT(*) c FROM events
              WHERE tenant_id = :t AND `$col` = :v AND occurred_at >= NOW() - INTERVAL :h HOUR
              GROUP BY category ORDER BY c DESC",
            ['t' => $tid, 'v' => $value, 'h' => $hours]
        );
        // Related entities co-occurring on the same events.
        $related = [];
        if ($type === 'ip') {
            $related = DB::all("SELECT DISTINCT user_name v FROM events WHERE tenant_id=:t AND src_ip=:v AND user_name IS NOT NULL LIMIT 25", ['t' => $tid, 'v' => $value]);
        } elseif ($type === 'user') {
            $related = DB::all("SELECT DISTINCT src_ip v FROM events WHERE tenant_id=:t AND user_name=:v AND src_ip IS NOT NULL LIMIT 25", ['t' => $tid, 'v' => $value]);
        } elseif ($type === 'host') {
            $related = DB::all("SELECT DISTINCT user_name v FROM events WHERE tenant_id=:t AND host_name=:v AND user_name IS NOT NULL LIMIT 25", ['t' => $tid, 'v' => $value]);
        }
        $iocMatch = DB::first("SELECT kind, severity, score FROM iocs WHERE value=:v AND (tenant_id IS NULL OR tenant_id=:t) LIMIT 1", ['v' => $value, 't' => $tid]);

        return [
            'mode' => 'entity', 'entity' => "$type:$value",
            'summary' => $summary, 'by_category' => $byCategory,
            'related_entities' => array_column($related, 'v'),
            'ioc' => $iocMatch,
        ];
    }

    private static function recentEvents(string $tid, int $hours, int $cap): array
    {
        return DB::all(
            "SELECT * FROM events WHERE tenant_id = :t AND occurred_at >= NOW() - INTERVAL :h HOUR
              ORDER BY occurred_at DESC LIMIT :l",
            ['t' => $tid, 'h' => $hours, 'l' => $cap]
        );
    }

    public static function entityColumn(string $type): ?string
    {
        return match ($type) {
            'ip'   => 'src_ip',
            'user' => 'user_name',
            'host' => 'host_name',
            default => null,
        };
    }
}
