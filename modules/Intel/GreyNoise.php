<?php
declare(strict_types=1);

namespace Spectranox\Modules\Intel;

use Spectranox\Core\Logger;

/**
 * GreyNoise IP context — distinguishes targeted activity from internet-wide
 * background noise. Uses the community endpoint (no key) and the enterprise
 * context endpoint when GREYNOISE_API_KEY is set.
 */
final class GreyNoise
{
    /** @return array|null normalized {malicious, classification, name, noise, riot} */
    public static function lookup(string $ip): ?array
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) return null;
        $key = (string)env('GREYNOISE_API_KEY', '');
        $url = $key !== ''
            ? "https://api.greynoise.io/v2/noise/context/$ip"
            : "https://api.greynoise.io/v3/community/$ip";

        $ch = curl_init($url);
        $headers = ['Accept: application/json'];
        if ($key !== '') $headers[] = 'key: ' . $key;
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 8,
            CURLOPT_SSL_VERIFYPEER => true, CURLOPT_HTTPHEADER => $headers,
        ]);
        $body = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($body === false || ($code !== 200 && $code !== 404)) { Logger::warn('greynoise_failed', ['code' => $code]); return null; }

        $j = json_decode((string)$body, true);
        if (!is_array($j)) return null;
        $classification = $j['classification'] ?? ($j['noise'] ?? false ? 'unknown' : 'benign');
        return [
            'malicious'      => ($classification === 'malicious'),
            'classification' => $classification,
            'name'           => $j['name'] ?? ($j['metadata']['organization'] ?? null),
            'noise'          => (bool)($j['noise'] ?? !empty($j['seen'])),
            'riot'           => (bool)($j['riot'] ?? false),
        ];
    }
}
