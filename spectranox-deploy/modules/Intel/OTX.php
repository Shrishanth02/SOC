<?php
declare(strict_types=1);

namespace Spectranox\Modules\Intel;

use Spectranox\Core\Logger;

final class OTX
{
    public static function indicator(string $type, string $value): ?array
    {
        $key = env('OTX_API_KEY', '');
        if (!$key) return null;
        $url = "https://otx.alienvault.com/api/v1/indicators/$type/" . urlencode($value) . "/general";
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 8,
            CURLOPT_HTTPHEADER     => ['X-OTX-API-KEY: ' . $key],
            CURLOPT_SSL_VERIFYPEER => true,
        ]);
        $body = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($body === false || $code !== 200) { Logger::warn('otx_failed', ['code' => $code]); return null; }
        return json_decode((string)$body, true);
    }
}
