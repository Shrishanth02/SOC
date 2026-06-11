<?php
declare(strict_types=1);

namespace Spectranox\Modules\ASM;

use Spectranox\Core\Logger;

/**
 * Censys host lookup (Platform/Search API v2) for external attack-surface
 * monitoring. Returns observed open services for an IP. Requires
 * CENSYS_API_ID + CENSYS_API_SECRET.
 */
final class Censys
{
    /** @return array|null { ip, services:[{port,protocol,service}] } */
    public static function host(string $ip): ?array
    {
        $id = (string)env('CENSYS_API_ID', '');
        $secret = (string)env('CENSYS_API_SECRET', '');
        if ($id === '' || $secret === '' || !filter_var($ip, FILTER_VALIDATE_IP)) return null;

        $ch = curl_init("https://search.censys.io/api/v2/hosts/" . urlencode($ip));
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 12, CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_USERPWD => "$id:$secret",
            CURLOPT_HTTPHEADER => ['Accept: application/json'],
        ]);
        $body = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($body === false || $code !== 200) { Logger::warn('censys_failed', ['code' => $code]); return null; }

        $j = json_decode((string)$body, true);
        return self::normalize($ip, $j['result'] ?? []);
    }

    /** Normalize a Censys host result. (pure) */
    public static function normalize(string $ip, array $result): array
    {
        $services = [];
        foreach (($result['services'] ?? []) as $svc) {
            $services[] = [
                'port'     => (int)($svc['port'] ?? 0),
                'protocol' => $svc['transport_protocol'] ?? 'TCP',
                'service'  => $svc['service_name'] ?? null,
            ];
        }
        return [
            'ip'       => $ip,
            'ports'    => array_values(array_unique(array_map(fn($s) => $s['port'], $services))),
            'services' => $services,
        ];
    }
}
