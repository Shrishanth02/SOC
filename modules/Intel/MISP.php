<?php
declare(strict_types=1);

namespace Spectranox\Modules\Intel;

use Spectranox\Core\Logger;

/**
 * MISP REST client. Pulls attributes via /attributes/restSearch and maps them
 * to IOCs. Config (per feed): url (MISP base), apikey, plus optional filters
 * (tags, type, published, last). Used by FeedRunner format=misp_api.
 */
final class MISP
{
    /** @return array<int,array> IOCs */
    public static function pull(array $config): array
    {
        $base = rtrim((string)($config['url'] ?? ''), '/');
        $key  = (string)($config['apikey'] ?? '');
        if ($base === '' || $key === '') return [];

        $filters = [
            'returnFormat' => 'json',
            'type'         => $config['types'] ?? ['ip-src', 'ip-dst', 'domain', 'hostname', 'url', 'md5', 'sha1', 'sha256'],
            'to_ids'       => true,
            'enforceWarninglist' => true,
            'last'         => $config['last'] ?? '7d',
        ];
        if (!empty($config['tags'])) $filters['tags'] = $config['tags'];

        $ch = curl_init("$base/attributes/restSearch");
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 30, CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => json_encode($filters),
            CURLOPT_SSL_VERIFYPEER => ($config['verify_tls'] ?? true),
            CURLOPT_HTTPHEADER => [
                'Authorization: ' . $key, 'Accept: application/json', 'Content-Type: application/json',
            ],
        ]);
        $body = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($body === false || $code !== 200) { Logger::warn('misp_failed', ['code' => $code]); return []; }

        $j = json_decode((string)$body, true);
        $attrs = $j['response']['Attribute'] ?? [];
        $iocs = [];
        foreach ($attrs as $a) {
            $kind = self::mapType((string)($a['type'] ?? ''));
            if ($kind === null || empty($a['value'])) continue;
            $iocs[] = [
                'kind' => $kind, 'value' => (string)$a['value'],
                'confidence' => 75, 'severity' => 'HIGH',
                'context' => $a['comment'] ?? null,
                'tags' => array_column($a['Tag'] ?? [], 'name'),
            ];
        }
        return $iocs;
    }

    private static function mapType(string $t): ?string
    {
        return match ($t) {
            'ip-src', 'ip-dst' => 'ip',
            'domain', 'hostname' => 'domain',
            'url' => 'url', 'md5' => 'md5', 'sha1' => 'sha1', 'sha256' => 'sha256',
            'email-src', 'email-dst' => 'email', 'filename' => 'filename',
            default => null,
        };
    }
}
