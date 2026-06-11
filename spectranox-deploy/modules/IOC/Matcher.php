<?php
declare(strict_types=1);

namespace Spectranox\Modules\IOC;

use Spectranox\Core\DB;

final class Matcher
{
    /** Returns array of matched IOC rows for the event. */
    public static function match(array $event): array
    {
        $candidates = [];

        if (!empty($event['src_ip']))           $candidates[] = ['ip',     $event['src_ip']];
        if (!empty($event['dst_ip']))           $candidates[] = ['ip',     $event['dst_ip']];
        if (!empty($event['file_hash_sha256'])) $candidates[] = ['sha256', strtolower($event['file_hash_sha256'])];
        if (!empty($event['user_name']) && str_contains((string)$event['user_name'], '@')) {
            $candidates[] = ['email', strtolower($event['user_name'])];
        }
        if (!empty($event['http_url'])) {
            $candidates[] = ['url', $event['http_url']];
            $h = parse_url($event['http_url'], PHP_URL_HOST);
            if ($h) $candidates[] = ['domain', strtolower($h)];
        }
        if (!empty($event['file_path'])) {
            $candidates[] = ['filename', basename($event['file_path'])];
        }

        if (!$candidates) return [];

        $hits = [];
        foreach ($candidates as [$kind, $value]) {
            $row = DB::first(
                "SELECT * FROM iocs
                  WHERE kind = :k AND value = :v AND enabled = 1
                    AND (tenant_id IS NULL OR tenant_id = :tid)
                    AND (expires_at IS NULL OR expires_at > NOW())
                  LIMIT 1",
                ['k' => $kind, 'v' => $value, 'tid' => $event['tenant_id']]
            );
            if ($row) {
                DB::run("UPDATE iocs SET hit_count = hit_count + 1, last_hit_at = NOW() WHERE id = :i", ['i' => $row['id']]);
                $hits[] = $row;
            }
        }
        return $hits;
    }

    public static function add(string $tenantId, array $ioc): string
    {
        $row = [
            'id'         => \Spectranox\Core\Ulid::generate(),
            'tenant_id'  => $ioc['scope'] === 'global' ? null : $tenantId,
            'kind'       => $ioc['kind'],
            'value'      => $ioc['kind'] === 'sha256' ? strtolower($ioc['value']) : $ioc['value'],
            'source'     => $ioc['source'] ?? 'manual',
            'confidence' => (int)($ioc['confidence'] ?? 50),
            'severity'   => $ioc['severity'] ?? 'MEDIUM',
            'tags'       => json_encode($ioc['tags'] ?? []),
            'context'    => $ioc['context'] ?? null,
            'expires_at' => $ioc['expires_at'] ?? null,
            'enabled'    => 1,
        ];
        try { DB::insert('iocs', $row); } catch (\PDOException $e) {
            // duplicate; bump hit_count instead
            DB::run("UPDATE iocs SET enabled = 1, confidence = GREATEST(confidence, :c) WHERE kind = :k AND value = :v AND (tenant_id IS NULL OR tenant_id = :t)",
                ['c' => $row['confidence'], 'k' => $row['kind'], 'v' => $row['value'], 't' => $row['tenant_id']]);
        }
        return $row['id'];
    }

    public static function bulkImport(string $tenantId, array $iocs, string $source = 'import'): int
    {
        $n = 0;
        foreach ($iocs as $i) {
            try { self::add($tenantId, $i + ['source' => $source]); $n++; }
            catch (\Throwable) {}
        }
        return $n;
    }
}
