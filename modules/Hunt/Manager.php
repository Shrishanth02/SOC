<?php
declare(strict_types=1);

namespace Spectranox\Modules\Hunt;

use Spectranox\Core\{DB, Ulid, Audit};

/**
 * Saved-hunt library (Task 11): curated builtin hunt packs + analyst-saved
 * hunts. Persistence only — execution still goes through the existing HuntEngine
 * / hunt API dispatch (no parallel query engine). Builtin packs are global
 * (tenant_id NULL); saved hunts are tenant-scoped.
 */
final class Manager
{
    public const TYPES = ['kql', 'sigma', 'ioc', 'timeline', 'attack', 'entity'];

    /** List builtin packs + this tenant's saved hunts (builtins first). */
    public static function packs(string $tenantId): array
    {
        return DB::all(
            "SELECT id, tenant_id, name, description, hunt_type, query_json, category, is_builtin, tags, hit_count, last_run_at
               FROM saved_hunts
              WHERE tenant_id IS NULL OR tenant_id = :t
              ORDER BY is_builtin DESC, name ASC",
            ['t' => $tenantId]
        );
    }

    /** Fetch one hunt visible to the tenant (builtin or own). */
    public static function get(string $tenantId, string $id): ?array
    {
        return DB::first(
            "SELECT * FROM saved_hunts WHERE id = :i AND (tenant_id IS NULL OR tenant_id = :t)",
            ['i' => $id, 't' => $tenantId]
        ) ?: null;
    }

    /** Save a new analyst hunt (tenant-scoped). Returns the new id. */
    public static function save(string $tenantId, array $data, ?string $userId): string
    {
        $type = in_array(($data['hunt_type'] ?? ''), self::TYPES, true) ? $data['hunt_type'] : 'kql';
        $query = $data['query_json'] ?? $data['query'] ?? [];
        if (!is_array($query)) $query = [];
        $id = Ulid::generate();
        DB::insert('saved_hunts', [
            'id'          => $id,
            'tenant_id'   => $tenantId,
            'name'        => substr((string)($data['name'] ?? 'Untitled hunt'), 0, 160),
            'description' => $data['description'] ?? null,
            'hunt_type'   => $type,
            'query_json'  => json_encode($query),
            'category'    => isset($data['category']) ? substr((string)$data['category'], 0, 48) : null,
            'is_builtin'  => 0,
            'tags'        => json_encode((array)($data['tags'] ?? [])),
            'created_by'  => $userId,
        ]);
        Audit::log('hunt.saved', 'saved_hunt', $id, 'success', ['name' => $data['name'] ?? '']);
        return $id;
    }

    /** Delete a tenant-owned saved hunt (builtins are protected). */
    public static function delete(string $tenantId, string $id): int
    {
        $n = DB::run("DELETE FROM saved_hunts WHERE id = :i AND tenant_id = :t AND is_builtin = 0", ['i' => $id, 't' => $tenantId])->rowCount();
        if ($n > 0) Audit::log('hunt.deleted', 'saved_hunt', $id, 'success');
        return $n;
    }

    /** Record a run (bump hit_count + last_run_at). */
    public static function recordRun(string $id): void
    {
        DB::run("UPDATE saved_hunts SET hit_count = hit_count + 1, last_run_at = NOW() WHERE id = :i", ['i' => $id]);
    }

    /** Seed builtin hunt packs from data_hunts/builtin/*.json (idempotent). */
    public static function seedBuiltins(string $dir): int
    {
        $n = 0;
        foreach (glob(rtrim($dir, '/') . '/*.json') ?: [] as $file) {
            $d = json_decode((string)file_get_contents($file), true);
            if (!is_array($d) || empty($d['name'])) continue;
            $exists = DB::value("SELECT id FROM saved_hunts WHERE tenant_id IS NULL AND name = :n", ['n' => $d['name']]);
            if ($exists) continue;
            $type = in_array(($d['hunt_type'] ?? ''), self::TYPES, true) ? $d['hunt_type'] : 'kql';
            DB::insert('saved_hunts', [
                'id'          => Ulid::generate(),
                'tenant_id'   => null,
                'name'        => substr((string)$d['name'], 0, 160),
                'description' => $d['description'] ?? null,
                'hunt_type'   => $type,
                'query_json'  => json_encode($d['query_json'] ?? []),
                'category'    => isset($d['category']) ? substr((string)$d['category'], 0, 48) : null,
                'is_builtin'  => 1,
                'tags'        => json_encode((array)($d['tags'] ?? [])),
            ]);
            $n++;
        }
        return $n;
    }
}
