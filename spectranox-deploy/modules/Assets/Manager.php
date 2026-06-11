<?php
declare(strict_types=1);

namespace Spectranox\Modules\Assets;

use Spectranox\Core\{DB, Ulid, Audit};

final class Manager
{
    public static function upsertFromHeartbeat(string $tenantId, array $hb): string
    {
        $hostname = $hb['hostname'] ?? null;
        $ip       = $hb['ip']       ?? null;

        $existing = null;
        if ($hostname) $existing = DB::first("SELECT * FROM assets WHERE tenant_id=:t AND hostname=:h", ['t' => $tenantId, 'h' => $hostname]);
        if (!$existing && $ip) $existing = DB::first("SELECT * FROM assets WHERE tenant_id=:t AND ip_primary=:ip", ['t' => $tenantId, 'ip' => $ip]);

        $now = date('Y-m-d H:i:s');
        if ($existing) {
            DB::update('assets', [
                'last_seen'     => $now,
                'agent_status'  => 'online',
                'agent_version' => $hb['agent_version'] ?? $existing['agent_version'],
                'os_name'       => $hb['os_name'] ?? $existing['os_name'],
                'os_version'    => $hb['os_version'] ?? $existing['os_version'],
                'ip_primary'    => $ip ?? $existing['ip_primary'],
            ], ['id' => $existing['id']]);
            return $existing['id'];
        }

        $id = Ulid::generate();
        DB::insert('assets', [
            'id'            => $id,
            'tenant_id'     => $tenantId,
            'hostname'      => $hostname,
            'ip_primary'    => $ip,
            'os_name'       => $hb['os_name'] ?? null,
            'os_version'    => $hb['os_version'] ?? null,
            'asset_type'    => $hb['asset_type'] ?? 'endpoint',
            'agent_status'  => 'online',
            'agent_version' => $hb['agent_version'] ?? null,
            'first_seen'    => $now,
            'last_seen'     => $now,
        ]);
        Audit::log('asset.registered', 'asset', $id, 'success', ['hostname' => $hostname, 'ip' => $ip]);
        return $id;
    }

    public static function markStaleAgents(int $staleAfterMinutes = 15): int
    {
        return DB::run(
            "UPDATE assets SET agent_status='stale'
              WHERE agent_status IN ('online','isolated')
                AND last_seen < NOW() - INTERVAL :m MINUTE",
            ['m' => $staleAfterMinutes]
        )->rowCount();
    }

    public static function list(string $tenantId): array
    {
        return DB::all("SELECT * FROM assets WHERE tenant_id=:t ORDER BY last_seen DESC", ['t' => $tenantId]);
    }

    public static function find(string $tenantId, string $id): ?array
    {
        return DB::first("SELECT * FROM assets WHERE id=:i AND tenant_id=:t", ['i' => $id, 't' => $tenantId]);
    }
}
