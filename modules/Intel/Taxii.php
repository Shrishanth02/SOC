<?php
declare(strict_types=1);

namespace Spectranox\Modules\Intel;

use Spectranox\Core\Logger;

/**
 * TAXII 2.1 client. Polls a collection's objects (a STIX bundle) and extracts
 * IOCs via the shared STIX parser. Config (per feed):
 *   url        — TAXII API root, e.g. https://server/taxii2/api1
 *   collection — collection id (UUID)
 *   auth       — optional "Bearer <token>" or "Basic <base64>"
 *   added_after— optional ISO timestamp for incremental polling
 */
final class Taxii
{
    private const MEDIA = 'application/taxii+json;version=2.1';

    /** @return array<int,array> IOCs extracted from the collection */
    public static function poll(array $config): array
    {
        $root = rtrim((string)($config['url'] ?? ''), '/');
        $collection = (string)($config['collection'] ?? '');
        if ($root === '' || $collection === '') return [];

        $path = "$root/collections/$collection/objects/";
        $query = [];
        if (!empty($config['added_after'])) $query['added_after'] = $config['added_after'];
        if ($query) $path .= '?' . http_build_query($query);

        $body = self::get($path, $config['auth'] ?? null);
        if ($body === null) return [];
        $json = json_decode($body, true);
        if (!is_array($json)) return [];

        return Stix::extractIocs($json);
    }

    /** List collections at an API root (discovery helper). */
    public static function collections(string $apiRoot, ?string $auth = null): array
    {
        $body = self::get(rtrim($apiRoot, '/') . '/collections/', $auth);
        if ($body === null) return [];
        $j = json_decode($body, true);
        return $j['collections'] ?? [];
    }

    private static function get(string $url, ?string $auth): ?string
    {
        if (!function_exists('curl_init')) return null;
        $ch = curl_init($url);
        $headers = ['Accept: ' . self::MEDIA];
        if ($auth) $headers[] = 'Authorization: ' . $auth;
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 30,
            CURLOPT_FOLLOWLOCATION => true,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_HTTPHEADER     => $headers,
            CURLOPT_USERAGENT      => 'Spectranox-TAXII/2.1',
        ]);
        $b = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($b === false || $code >= 400) { Logger::warn('taxii_failed', ['code' => $code, 'url' => $url]); return null; }
        return (string)$b;
    }
}
