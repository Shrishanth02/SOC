<?php
declare(strict_types=1);

namespace Spectranox\Modules\Intel;

use Spectranox\Core\Logger;

final class AbuseIPDB
{
    public static function lookup(string $ip, int $maxAgeDays = 90): ?array
    {
        $key = env('ABUSEIPDB_API_KEY', '');
        if (!$key) return null;

        $url = "https://api.abuseipdb.com/api/v2/check?ipAddress=" . urlencode($ip) . "&maxAgeInDays=$maxAgeDays&verbose";
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 8,
            CURLOPT_HTTPHEADER     => ['Key: ' . $key, 'Accept: application/json'],
            CURLOPT_SSL_VERIFYPEER => true,
        ]);
        $body = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($body === false || $code !== 200) {
            Logger::warn('abuseipdb_lookup_failed', ['ip' => $ip, 'code' => $code]);
            return null;
        }
        $resp = json_decode($body, true);
        return $resp['data'] ?? null;
    }
}
