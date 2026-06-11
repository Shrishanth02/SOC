<?php
declare(strict_types=1);

namespace Spectranox\Core;

/**
 * Append-only audit log with HMAC signature chain.
 * Each record's signature = HMAC(prev_signature || record_json).
 * Tampering with any prior row breaks the chain.
 */
final class Audit
{
    public static function log(
        string $action,
        string $resourceType = null,
        ?string $resourceId = null,
        string $result = 'success',
        array $meta = []
    ): void {
        $tenantId   = Tenant::current() ?: null;
        $actorType  = 'system';
        $actorId    = null;
        $actorLabel = 'system';

        if (Auth::user()) {
            $actorType  = 'user';
            $actorId    = Auth::user()['id'];
            $actorLabel = Auth::user()['email'] ?? 'user';
        } elseif (Auth::apiKey()) {
            $actorType  = 'api_key';
            $actorId    = Auth::apiKey()['id'];
            $actorLabel = Auth::apiKey()['name'] ?? 'api';
        }

        $prev = DB::value("SELECT signature FROM audit_log ORDER BY id DESC LIMIT 1") ?? '';

        $record = [
            'tenant_id'     => $tenantId,
            'actor_type'    => $actorType,
            'actor_id'      => $actorId,
            'actor_label'   => $actorLabel,
            'action'        => $action,
            'resource_type' => $resourceType,
            'resource_id'   => $resourceId,
            'ip_address'    => $_SERVER['REMOTE_ADDR'] ?? null,
            'user_agent'    => substr($_SERVER['HTTP_USER_AGENT'] ?? '', 0, 510),
            'result'        => $result,
            'meta'          => json_encode($meta, JSON_UNESCAPED_SLASHES),
        ];

        $payload   = json_encode($record, JSON_UNESCAPED_SLASHES);
        $signature = Crypto::hmac($prev . $payload);
        $record['signature'] = $signature;

        try {
            DB::insert('audit_log', $record);
        } catch (\Throwable $e) {
            Logger::error('audit_write_failed', ['err' => $e->getMessage()]);
        }
    }

    /** Verify the entire chain is intact (for compliance audits). */
    public static function verifyChain(int $sinceId = 0): array
    {
        $rows = DB::all("SELECT * FROM audit_log WHERE id > :i ORDER BY id ASC", ['i' => $sinceId]);
        $prev = $sinceId > 0
            ? (DB::value("SELECT signature FROM audit_log WHERE id = :i", ['i' => $sinceId]) ?? '')
            : '';
        $broken = [];
        foreach ($rows as $r) {
            $rec = $r;
            unset($rec['id'], $rec['signature'], $rec['occurred_at']);
            $payload = json_encode($rec, JSON_UNESCAPED_SLASHES);
            $expected = Crypto::hmac($prev . $payload);
            if (!hash_equals($expected, (string)$r['signature'])) {
                $broken[] = $r['id'];
            }
            $prev = $r['signature'];
        }
        return ['verified' => count($rows) - count($broken), 'broken' => $broken];
    }
}
