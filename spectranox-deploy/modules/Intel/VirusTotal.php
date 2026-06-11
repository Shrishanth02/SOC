<?php
declare(strict_types=1);

namespace Spectranox\Modules\Intel;

use Spectranox\Core\Logger;

final class VirusTotal
{
    public static function fileReport(string $sha256): ?array
    {
        $key = env('VIRUSTOTAL_API_KEY', '');
        if (!$key) return null;
        return self::call("https://www.virustotal.com/api/v3/files/" . urlencode($sha256));
    }

    public static function urlReport(string $url): ?array
    {
        $key = env('VIRUSTOTAL_API_KEY', '');
        if (!$key) return null;
        $id = rtrim(strtr(base64_encode($url), '+/', '-_'), '=');
        return self::call("https://www.virustotal.com/api/v3/urls/$id");
    }

    public static function ipReport(string $ip): ?array
    {
        $key = env('VIRUSTOTAL_API_KEY', '');
        if (!$key) return null;
        return self::call("https://www.virustotal.com/api/v3/ip_addresses/" . urlencode($ip));
    }

    private static function call(string $url): ?array
    {
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 8,
            CURLOPT_HTTPHEADER     => ['x-apikey: ' . env('VIRUSTOTAL_API_KEY', '')],
            CURLOPT_SSL_VERIFYPEER => true,
        ]);
        $body = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($body === false || $code >= 400) { Logger::warn('vt_failed', ['code' => $code]); return null; }
        return json_decode((string)$body, true);
    }
}
