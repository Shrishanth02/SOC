<?php
declare(strict_types=1);

namespace Spectranox\Modules\ASM;

use Spectranox\Core\{DB, Ulid, Audit};

/**
 * Vulnerability inventory. Stores findings (from scanners or manual entry),
 * deduplicated by (asset, CVE, port), and rolls them up per asset/tenant.
 */
final class VulnManager
{
    /** Upsert a vulnerability finding. Returns the id (existing or new). */
    public static function add(string $tenantId, array $v): string
    {
        $cve = $v['cve'] ?? null;
        $port = isset($v['port']) ? (int)$v['port'] : null;
        $assetId = $v['asset_id'] ?? null;

        $existing = DB::first(
            "SELECT id FROM vulnerabilities WHERE tenant_id=:t
               AND (asset_id <=> :a) AND (cve <=> :c) AND (port <=> :p) LIMIT 1",
            ['t' => $tenantId, 'a' => $assetId, 'c' => $cve, 'p' => $port]
        );
        if ($existing) {
            DB::run("UPDATE vulnerabilities SET last_seen=NOW(3), severity=:s, cvss=:v WHERE id=:i",
                    ['s' => strtoupper((string)($v['severity'] ?? 'MEDIUM')), 'v' => $v['cvss'] ?? null, 'i' => $existing['id']]);
            return $existing['id'];
        }
        $id = Ulid::generate();
        DB::insert('vulnerabilities', [
            'id'          => $id,
            'tenant_id'   => $tenantId,
            'asset_id'    => $assetId,
            'cve'         => $cve,
            'title'       => substr((string)($v['title'] ?? ($cve ?? 'finding')), 0, 255),
            'description' => $v['description'] ?? null,
            'severity'    => strtoupper((string)($v['severity'] ?? 'MEDIUM')),
            'cvss'        => $v['cvss'] ?? null,
            'port'        => $port,
            'service'     => $v['service'] ?? null,
            'source'      => $v['source'] ?? 'manual',
        ]);
        Audit::log('asm.vuln_added', 'vulnerability', $id, 'success', ['cve' => $cve, 'asset' => $assetId]);
        return $id;
    }

    public static function bulkImport(string $tenantId, array $vulns): int
    {
        $n = 0;
        foreach ($vulns as $v) { try { self::add($tenantId, $v); $n++; } catch (\Throwable) {} }
        return $n;
    }

    public static function forAsset(string $tenantId, string $assetId): array
    {
        return DB::all("SELECT id, cve, title, severity, cvss, port, service, source, status, last_seen
                          FROM vulnerabilities WHERE tenant_id=:t AND asset_id=:a ORDER BY FIELD(severity,'CRITICAL','HIGH','MEDIUM','LOW','INFO')",
                       ['t' => $tenantId, 'a' => $assetId]);
    }

    public static function setStatus(string $tenantId, string $vulnId, string $status): bool
    {
        $n = DB::run("UPDATE vulnerabilities SET status=:s WHERE id=:i AND tenant_id=:t",
                     ['s' => $status, 'i' => $vulnId, 't' => $tenantId])->rowCount();
        return $n > 0;
    }

    /** Tenant-wide severity rollup. */
    public static function summary(string $tenantId): array
    {
        $rows = DB::all("SELECT severity, COUNT(*) c FROM vulnerabilities WHERE tenant_id=:t AND status='open' GROUP BY severity", ['t' => $tenantId]);
        $out = ['CRITICAL' => 0, 'HIGH' => 0, 'MEDIUM' => 0, 'LOW' => 0, 'INFO' => 0];
        foreach ($rows as $r) $out[$r['severity']] = (int)$r['c'];
        return $out;
    }
}
