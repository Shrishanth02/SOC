<?php
declare(strict_types=1);

namespace Spectranox\Core;

/**
 * IP geolocation with on-disk caching, shared by the Threat Map and the
 * Network Graph. Uses ipwho.is (HTTPS, IPv6-capable, no key) with an
 * ip-api.com HTTP fallback. Results are cached in storage/cache/geo.json so
 * repeat lookups are instant and we stay well under provider rate limits.
 */
final class Geo
{
    private static ?array $cache = null;

    private static function cacheFile(): string
    {
        return BASE_PATH . '/storage/cache/geo.json';
    }

    private static function load(): void
    {
        if (self::$cache !== null) return;
        $f = self::cacheFile();
        self::$cache = is_file($f) ? (json_decode((string) @file_get_contents($f), true) ?: []) : [];
    }

    /** Persist the in-memory cache to disk. Call once after a batch of lookups. */
    public static function save(): void
    {
        if (self::$cache === null) return;
        $f = self::cacheFile();
        @is_dir(dirname($f)) || @mkdir(dirname($f), 0750, true);
        @file_put_contents($f, json_encode(self::$cache), LOCK_EX);
    }

    /**
     * Resolve a single IP to ['country','cc','lat','lon'].
     * Private/invalid addresses and lookup failures resolve to lat/lon 0.
     * Pass $allowNetwork=false to only return cached/static results (fast path).
     */
    public static function lookup(string $ip, bool $allowNetwork = true): array
    {
        self::load();
        if (isset(self::$cache[$ip])) return self::$cache[$ip];

        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            return self::$cache[$ip] = ['country' => 'Private/Internal', 'cc' => '', 'lat' => 0.0, 'lon' => 0.0];
        }
        if (!$allowNetwork || !function_exists('curl_init')) {
            return ['country' => 'Unknown', 'cc' => '', 'lat' => 0.0, 'lon' => 0.0]; // not cached: may resolve later
        }

        // Primary: ipwho.is (HTTPS, supports IPv6, no key)
        $ch = curl_init('https://ipwho.is/' . urlencode($ip));
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 4, CURLOPT_CONNECTTIMEOUT => 4, CURLOPT_SSL_VERIFYPEER => true]);
        $resp = curl_exec($ch); $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
        if ($resp !== false && $code === 200) {
            $j = json_decode((string) $resp, true);
            if (is_array($j) && !empty($j['success'])) {
                return self::$cache[$ip] = [
                    'country' => $j['country'] ?? 'Unknown', 'cc' => $j['country_code'] ?? '',
                    'lat' => (float) ($j['latitude'] ?? 0), 'lon' => (float) ($j['longitude'] ?? 0),
                ];
            }
        }

        // Fallback: ip-api.com (HTTP)
        $ch = curl_init('http://ip-api.com/json/' . urlencode($ip) . '?fields=status,country,countryCode,lat,lon');
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 4, CURLOPT_CONNECTTIMEOUT => 4]);
        $resp = curl_exec($ch); $code = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
        if ($resp !== false && $code === 200) {
            $j = json_decode((string) $resp, true);
            if (is_array($j) && ($j['status'] ?? '') === 'success') {
                return self::$cache[$ip] = [
                    'country' => $j['country'] ?? 'Unknown', 'cc' => $j['countryCode'] ?? '',
                    'lat' => (float) ($j['lat'] ?? 0), 'lon' => (float) ($j['lon'] ?? 0),
                ];
            }
        }
        return self::$cache[$ip] = ['country' => 'Unknown', 'cc' => '', 'lat' => 0.0, 'lon' => 0.0];
    }

    /**
     * Resolve many IPs at once, persisting the cache a single time.
     * Caps live (uncached) network lookups at $maxLive to bound request time;
     * any IPs beyond that are returned from cache only and resolve next time.
     * Returns [ip => ['country','cc','lat','lon']].
     */
    public static function lookupMany(array $ips, int $maxLive = 25): array
    {
        self::load();
        $out = []; $live = 0;
        foreach (array_unique($ips) as $ip) {
            $ip = (string) $ip;
            if ($ip === '') continue;
            if (isset(self::$cache[$ip])) { $out[$ip] = self::$cache[$ip]; continue; }
            $allow = $live < $maxLive;
            $out[$ip] = self::lookup($ip, $allow);
            if ($allow) $live++;
        }
        self::save();
        return $out;
    }
}
