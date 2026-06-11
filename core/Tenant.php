<?php
declare(strict_types=1);

namespace Spectranox\Core;

/**
 * Tenant scope holder. Always derived server-side from authenticated
 * principal, never from query string.
 */
final class Tenant
{
    private static ?string $id = null;

    public static function set(?string $tenantId): void { self::$id = $tenantId; }

    public static function current(): ?string { return self::$id; }

    public static function require(): string
    {
        if (!self::$id) {
            http_response_code(403);
            exit(json_encode(['error' => 'tenant_required']));
        }
        return self::$id;
    }

    public static function find(string $id): ?array
    {
        return DB::first("SELECT * FROM tenants WHERE id = :i AND status = 'active'", ['i' => $id]);
    }

    public static function findBySlug(string $slug): ?array
    {
        return DB::first("SELECT * FROM tenants WHERE slug = :s AND status = 'active'", ['s' => $slug]);
    }

    public static function settings(string $tenantId): array
    {
        $row = DB::first("SELECT settings_json FROM tenants WHERE id = :i", ['i' => $tenantId]);
        if (!$row || !$row['settings_json']) return [];
        return json_decode($row['settings_json'], true) ?: [];
    }
}
