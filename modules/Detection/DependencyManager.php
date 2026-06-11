<?php
declare(strict_types=1);

namespace Spectranox\Modules\Detection;

use Spectranox\Core\DB;

/**
 * Rule dependency management.
 *
 * A detection may declare `depends_on`: a list of other rules' `sigma_id`s
 * that must have recently fired (for an overlapping entity) before this rule
 * is allowed to alert. This enables meta-rules / staged detections without an
 * external correlation language — e.g. "alert on persistence ONLY if we also
 * saw initial access on the same host in the last 24h".
 *
 * Responsibilities:
 *  - validate a dependency set (existence + no cycles),
 *  - gate a dependent rule at evaluation time (prerequisitesSatisfied).
 */
final class DependencyManager
{
    private const WINDOW_HOURS = 24;

    /**
     * Validate a proposed dependency list for a rule.
     * @param array<int,string> $dependsOn list of sigma_ids
     * @return array{ok:bool, errors:array<int,string>}
     */
    public static function validate(string $detectionId, array $dependsOn, ?string $tenantId): array
    {
        $errors = [];
        $self = DB::first("SELECT sigma_id FROM detections WHERE id = :i", ['i' => $detectionId]);
        $selfSigma = $self['sigma_id'] ?? null;

        foreach ($dependsOn as $dep) {
            if ($dep === $selfSigma) { $errors[] = "Rule cannot depend on itself ($dep)"; continue; }
            $exists = DB::value(
                "SELECT COUNT(*) FROM detections WHERE sigma_id = :s AND (tenant_id IS NULL OR tenant_id = :t)",
                ['s' => $dep, 't' => $tenantId]
            );
            if ((int)$exists === 0) $errors[] = "Unknown dependency sigma_id: $dep";
        }

        if (!$errors && self::hasCycle($detectionId, $dependsOn, $tenantId)) {
            $errors[] = 'Dependency cycle detected';
        }
        return ['ok' => empty($errors), 'errors' => $errors];
    }

    /**
     * Would adding $dependsOn to $detectionId create a cycle? Walks the
     * dependency graph built from all rules' current depends_on, with the
     * proposed edge applied.
     */
    public static function hasCycle(string $detectionId, array $proposedDependsOn, ?string $tenantId): bool
    {
        // Build sigma_id -> [sigma_id deps] graph from existing rules.
        $rows = DB::all(
            "SELECT sigma_id, depends_on FROM detections
              WHERE sigma_id IS NOT NULL AND (tenant_id IS NULL OR tenant_id = :t)",
            ['t' => $tenantId]
        );
        $graph = [];
        foreach ($rows as $r) {
            $graph[$r['sigma_id']] = json_decode((string)($r['depends_on'] ?? '[]'), true) ?: [];
        }
        $selfSigma = DB::value("SELECT sigma_id FROM detections WHERE id = :i", ['i' => $detectionId]);
        if ($selfSigma) $graph[$selfSigma] = array_values($proposedDependsOn);

        return self::graphHasCycle($graph);
    }

    /**
     * Pure DFS cycle detection over an adjacency map (node => [deps]).
     * Extracted for testability and reuse.
     */
    public static function graphHasCycle(array $graph): bool
    {
        $state = []; // 0=white, 1=grey, 2=black
        $dfs = function (string $node) use (&$dfs, &$state, $graph): bool {
            $state[$node] = 1;
            foreach ($graph[$node] ?? [] as $next) {
                $s = $state[$next] ?? 0;
                if ($s === 1) return true;            // back-edge → cycle
                if ($s === 0 && isset($graph[$next]) && $dfs((string)$next)) return true;
            }
            $state[$node] = 2;
            return false;
        };
        foreach (array_keys($graph) as $node) {
            if (($state[$node] ?? 0) === 0 && $dfs((string)$node)) return true;
        }
        return false;
    }

    /**
     * Topologically order a set of rules so prerequisites evaluate first.
     * Falls back to input order on cycles (defensive).
     * @param array<int,array> $rules each with 'sigma_id' and 'depends_on'
     * @return array<int,array> reordered
     */
    public static function order(array $rules): array
    {
        $bySigma = [];
        foreach ($rules as $r) { if (!empty($r['sigma_id'])) $bySigma[$r['sigma_id']] = $r; }

        $ordered = [];
        $visited = [];
        $visit = function (string $sigma) use (&$visit, &$ordered, &$visited, $bySigma): void {
            if (isset($visited[$sigma])) return;
            $visited[$sigma] = true;
            $deps = json_decode((string)($bySigma[$sigma]['depends_on'] ?? '[]'), true) ?: [];
            foreach ($deps as $d) if (isset($bySigma[$d])) $visit($d);
            $ordered[] = $bySigma[$sigma];
        };
        foreach ($bySigma as $sigma => $_) $visit($sigma);

        // Append any rules without sigma_id (cannot participate in deps).
        foreach ($rules as $r) if (empty($r['sigma_id'])) $ordered[] = $r;
        return $ordered;
    }

    /**
     * Are a dependent rule's prerequisites satisfied for this event?
     * True if every prerequisite sigma_id has produced an alert for the same
     * tenant within the window, sharing at least one entity with the event.
     */
    public static function prerequisitesSatisfied(array $detectionMeta, array $event): bool
    {
        $deps = json_decode((string)($detectionMeta['depends_on'] ?? '[]'), true) ?: [];
        if (!$deps) return true;

        $tenantId = $event['tenant_id'] ?? null;
        $entities = \Spectranox\Modules\Detection\Engine::entitiesFromEvent($event);
        $flat = [];
        foreach ($entities as $list) foreach ($list as $v) $flat[] = (string)$v;
        $flat = array_values(array_unique(array_filter($flat)));

        foreach ($deps as $depSigma) {
            $rows = DB::all(
                "SELECT a.entities FROM alerts a
                   JOIN detections d ON d.id = a.detection_id
                  WHERE d.sigma_id = :s AND a.tenant_id = :t
                    AND a.last_seen >= (NOW() - INTERVAL :h HOUR)
                  ORDER BY a.last_seen DESC LIMIT 50",
                ['s' => $depSigma, 't' => $tenantId, 'h' => self::WINDOW_HOURS]
            );
            $satisfied = false;
            foreach ($rows as $row) {
                $ents = json_decode((string)($row['entities'] ?? '{}'), true) ?: [];
                $depFlat = [];
                foreach ($ents as $list) foreach ((array)$list as $v) $depFlat[] = (string)$v;
                if (array_intersect($flat, $depFlat)) { $satisfied = true; break; }
            }
            if (!$satisfied) return false; // a prerequisite is unmet
        }
        return true;
    }
}
