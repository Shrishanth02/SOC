<?php
declare(strict_types=1);

namespace Spectranox\Modules\Search;

use Spectranox\Core\{DB, OpenSearch, Logger};

/**
 * Unified event search facade. Routes to OpenSearch when configured, otherwise
 * to the MySQL `events` table — same input/output shape either way, so callers
 * (hunt, search API, dashboards) never branch on the backend.
 *
 * The query-DSL builder is pure and unit-tested; the data-lake wiring around
 * it is thin.
 */
final class SearchService
{
    public static function driver(): string
    {
        return OpenSearch::enabled() ? 'opensearch' : 'mysql';
    }

    public static function eventsIndex(): string
    {
        return OpenSearch::indexPrefix() . '-events';
    }

    /** Write-through index of a normalized event row to the data lake. */
    public static function indexEvent(array $eventRow): void
    {
        if (!OpenSearch::enabled()) return;
        try {
            $doc = $eventRow;
            if (isset($doc['raw']) && is_string($doc['raw'])) $doc['raw'] = json_decode($doc['raw'], true) ?: $doc['raw'];
            OpenSearch::index(self::eventsIndex(), $doc, isset($eventRow['id']) ? (string)$eventRow['id'] : null);
        } catch (\Throwable $e) {
            Logger::warn('search_index_failed', ['err' => $e->getMessage()]);
        }
    }

    /**
     * Build an OpenSearch query DSL from a normalized filter set. (pure)
     * @param array $f { tenant_id, q?, severity?, category?, src_ip?, user_name?,
     *                   from?(iso), to?(iso), size?, from_offset? }
     */
    public static function buildQuery(array $f): array
    {
        $must = [];
        $filter = [['term' => ['tenant_id' => $f['tenant_id'] ?? '']]];

        if (!empty($f['q'])) {
            $must[] = ['query_string' => ['query' => (string)$f['q'], 'default_operator' => 'AND']];
        }
        foreach (['severity', 'category', 'src_ip', 'user_name', 'action', 'outcome'] as $term) {
            if (!empty($f[$term])) $filter[] = ['term' => [$term => $f[$term]]];
        }
        if (!empty($f['from']) || !empty($f['to'])) {
            $range = [];
            if (!empty($f['from'])) $range['gte'] = $f['from'];
            if (!empty($f['to']))   $range['lte'] = $f['to'];
            $filter[] = ['range' => ['occurred_at' => $range]];
        }

        return [
            'size' => min(1000, max(1, (int)($f['size'] ?? 100))),
            'from' => max(0, (int)($f['from_offset'] ?? 0)),
            'sort' => [['occurred_at' => ['order' => 'desc']]],
            'query' => ['bool' => ['must' => $must ?: [['match_all' => (object)[]]], 'filter' => $filter]],
        ];
    }

    /**
     * Search events through the active backend.
     * @return array{driver:string, total:int, hits:array}
     */
    public static function searchEvents(array $f): array
    {
        if (OpenSearch::enabled()) {
            $res = OpenSearch::search(self::eventsIndex(), self::buildQuery($f));
            return ['driver' => 'opensearch', 'total' => $res['total'] ?? 0, 'hits' => $res['hits'] ?? []];
        }
        return ['driver' => 'mysql'] + self::mysqlSearch($f);
    }

    /** MySQL fallback search — same output shape as the OpenSearch path. */
    private static function mysqlSearch(array $f): array
    {
        $w = ['tenant_id = :t']; $p = ['t' => $f['tenant_id'] ?? ''];
        foreach (['severity', 'category', 'src_ip', 'user_name', 'action', 'outcome'] as $term) {
            if (!empty($f[$term])) { $w[] = "$term = :$term"; $p[$term] = $f[$term]; }
        }
        if (!empty($f['q'])) { $w[] = '(message LIKE :q OR http_url LIKE :q OR command_line LIKE :q)'; $p['q'] = '%' . $f['q'] . '%'; }
        if (!empty($f['from'])) { $w[] = 'occurred_at >= :from'; $p['from'] = $f['from']; }
        if (!empty($f['to']))   { $w[] = 'occurred_at <= :to';   $p['to']   = $f['to']; }
        $size = min(1000, max(1, (int)($f['size'] ?? 100)));
        $where = implode(' AND ', $w);
        $rows = DB::all("SELECT * FROM events WHERE $where ORDER BY occurred_at DESC LIMIT $size", $p);
        $total = (int)DB::value("SELECT COUNT(*) FROM events WHERE $where", $p);
        return ['total' => $total, 'hits' => $rows];
    }
}
