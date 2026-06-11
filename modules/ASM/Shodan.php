<?php
declare(strict_types=1);

namespace Spectranox\Modules\ASM;

use Spectranox\Core\Logger;

/**
 * Shodan host lookup for external attack-surface monitoring. Returns the open
 * ports, detected services, and known CVEs Shodan sees for an IP — i.e. what
 * an attacker can enumerate from the internet. Requires SHODAN_API_KEY.
 */
final class Shodan
{
    /** @return array|null { ip, ports:[], services:[], vulns:[], org, os } */
    public static function host(string $ip): ?array
    {
        $key = (string)env('SHODAN_API_KEY', '');
        if ($key === '' || !filter_var($ip, FILTER_VALIDATE_IP)) return null;

        $ch = curl_init("https://api.shodan.io/shodan/host/" . urlencode($ip) . "?key=" . urlencode($key));
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 12, CURLOPT_SSL_VERIFYPEER => true]);
        $body = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($body === false || $code !== 200) { Logger::warn('shodan_failed', ['code' => $code]); return null; }

        $j = json_decode((string)$body, true);
        if (!is_array($j)) return null;
        return self::normalize($ip, $j);
    }

    /** Normalize a Shodan host record. (pure) */
    public static function normalize(string $ip, array $j): array
    {
        $services = [];
        foreach (($j['data'] ?? []) as $svc) {
            $services[] = [
                'port'    => (int)($svc['port'] ?? 0),
                'product' => $svc['product'] ?? null,
                'transport' => $svc['transport'] ?? 'tcp',
            ];
        }
        return [
            'ip'       => $ip,
            'org'      => $j['org'] ?? null,
            'os'       => $j['os'] ?? null,
            'ports'    => array_values(array_unique(array_map('intval', $j['ports'] ?? []))),
            'services' => $services,
            'vulns'    => array_values($j['vulns'] ?? []),
        ];
    }
}
