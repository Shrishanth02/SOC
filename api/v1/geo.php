<?php
declare(strict_types=1);

if (!defined('BASE_PATH')) {
    define('BASE_PATH', dirname(__DIR__, 2));
    require BASE_PATH . '/config/bootstrap.php';
}

use Spectranox\Core\{Auth, DB, Tenant, Http\Request};

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

if (!Auth::check() && !Auth::tryApiAuth()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
if (function_exists('session_write_close')) @session_write_close();
$tid = Tenant::require();

$cacheFile = BASE_PATH . '/storage/cache/geo.json';
$cache = is_file($cacheFile) ? (json_decode((string)@file_get_contents($cacheFile), true) ?: []) : [];

function geo_lookup(string $ip, array &$cache): ?array
{
    if (isset($cache[$ip])) return $cache[$ip];
    if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
        return $cache[$ip] = ['country' => 'Private/Internal', 'cc' => '', 'lat' => 0, 'lon' => 0];
    }
    if (!function_exists('curl_init')) return null;

    // Primary: ipwho.is (HTTPS, supports IPv6, no key)
    $ch = curl_init('https://ipwho.is/' . urlencode($ip));
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 4, CURLOPT_CONNECTTIMEOUT => 4, CURLOPT_SSL_VERIFYPEER => true]);
    $resp = curl_exec($ch); $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
    if ($resp !== false && $code === 200) {
        $j = json_decode((string)$resp, true);
        if (is_array($j) && !empty($j['success'])) {
            return $cache[$ip] = [
                'country' => $j['country'] ?? 'Unknown', 'cc' => $j['country_code'] ?? '',
                'lat' => (float)($j['latitude'] ?? 0), 'lon' => (float)($j['longitude'] ?? 0),
            ];
        }
    }

    // Fallback: ip-api.com (HTTP)
    $ch = curl_init('http://ip-api.com/json/' . urlencode($ip) . '?fields=status,country,countryCode,lat,lon');
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 4, CURLOPT_CONNECTTIMEOUT => 4]);
    $resp = curl_exec($ch); $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
    if ($resp !== false && $code === 200) {
        $j = json_decode((string)$resp, true);
        if (is_array($j) && ($j['status'] ?? '') === 'success') {
            return $cache[$ip] = [
                'country' => $j['country'] ?? 'Unknown', 'cc' => $j['countryCode'] ?? '',
                'lat' => (float)($j['lat'] ?? 0), 'lon' => (float)($j['lon'] ?? 0),
            ];
        }
    }
    return $cache[$ip] = ['country' => 'Unknown', 'cc' => '', 'lat' => 0, 'lon' => 0];
}

try {
    $ipRows = DB::all(
        "SELECT src_ip, COUNT(*) AS c FROM events
         WHERE tenant_id = :t AND severity IN ('HIGH','CRITICAL')
           AND occurred_at >= NOW() - INTERVAL 30 DAY AND src_ip IS NOT NULL
         GROUP BY src_ip ORDER BY c DESC LIMIT 40", ['t' => $tid]
    );
    $points = []; $countries = [];
    foreach ($ipRows as $r) {
        $g = geo_lookup((string)$r['src_ip'], $cache);
        if (!$g) continue;
        $points[] = ['ip' => $r['src_ip'], 'count' => (int)$r['c'], 'country' => $g['country'], 'cc' => $g['cc'], 'lat' => $g['lat'], 'lon' => $g['lon']];
        $key = $g['country'] ?: 'Unknown';
        $countries[$key] = ($countries[$key] ?? 0) + (int)$r['c'];
    }
    arsort($countries);
    $countryList = [];
    foreach ($countries as $name => $cnt) $countryList[] = ['country' => $name, 'count' => $cnt];

    @is_dir(dirname($cacheFile)) || @mkdir(dirname($cacheFile), 0750, true);
    @file_put_contents($cacheFile, json_encode($cache), LOCK_EX);

    echo json_encode(['time' => date('c'), 'window' => 30, 'total_ips' => count($points), 'countries' => $countryList, 'points' => $points]);
} catch (\Throwable $e) {
    http_response_code(500); echo json_encode(['error' => 'geo_failed', 'message' => $e->getMessage()]);
}
