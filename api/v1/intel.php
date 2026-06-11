<?php
declare(strict_types=1);

if (!defined("BASE_PATH")) {
    define("BASE_PATH", dirname(__DIR__, 2));
    require BASE_PATH . "/config/bootstrap.php";
}

use Spectranox\Core\{Auth, DB, Tenant, Csrf, Http\Request};
use Spectranox\Modules\Intel\{AbuseIPDB, VirusTotal, OTX, GreyNoise, CIRCL, FeedRunner, Enrichment};

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

if (!Auth::check() && !Auth::tryApiAuth()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
if (function_exists("session_write_close")) @session_write_close(); // _RELEASE_SESSION_LOCK
$tid = Tenant::require();
$action = $_GET['action'] ?? 'lookup';

if ($action === 'lookup') {
    $value = trim((string)($_GET['value'] ?? ''));
    if ($value === '') { http_response_code(400); echo json_encode(['error' => 'missing_value']); return; }

    // Auto-detect indicator type if not supplied.
    $type = (string)($_GET['type'] ?? '');
    if ($type === '') {
        if (preg_match('/^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$/i', $value)) $type = 'sha256';
        elseif (filter_var($value, FILTER_VALIDATE_IP)) $type = 'ip';
        elseif (preg_match('~^https?://~i', $value)) $type = 'url';
        else $type = 'domain';
    }

    $sources = [];

    // ── 1) Local telemetry (always available — your own SOC data) ──
    if ($type === 'ip') {
        $ev = DB::first("SELECT COUNT(*) c, MAX(severity) sev, MIN(occurred_at) first, MAX(occurred_at) last FROM events WHERE tenant_id=:t AND src_ip=:v", ['t' => $tid, 'v' => $value]);
        $topAction = (string)(DB::value("SELECT action FROM events WHERE tenant_id=:t AND src_ip=:v GROUP BY action ORDER BY COUNT(*) DESC LIMIT 1", ['t' => $tid, 'v' => $value]) ?? '');
    } else {
        $ev = DB::first("SELECT COUNT(*) c, MAX(severity) sev, MIN(occurred_at) first, MAX(occurred_at) last FROM events WHERE tenant_id=:t AND http_url LIKE :v", ['t' => $tid, 'v' => '%' . $value . '%']);
        $topAction = '';
    }
    $localCount = (int)($ev['c'] ?? 0);
    $localMal = $localCount > 0 && in_array($ev['sev'] ?? '', ['HIGH', 'CRITICAL'], true);
    $sources[] = ['name' => 'Local Telemetry', 'malicious' => $localMal, 'details' => array_filter([
        'events seen'  => (string)$localCount,
        'max severity' => $ev['sev'] ?? 'none',
        'first seen'   => $ev['first'] ? substr((string)$ev['first'], 0, 16) : '—',
        'last seen'    => $ev['last']  ? substr((string)$ev['last'], 0, 16)  : '—',
        'top action'   => $topAction ?: '—',
    ])];

    // ── 2) Your IOC database ──
    $ioc = DB::first("SELECT action, source FROM iocs WHERE (tenant_id IS NULL OR tenant_id=:t) AND value=:v LIMIT 1", ['t' => $tid, 'v' => $value]);
    if ($ioc) {
        $sources[] = ['name' => 'IOC Database', 'malicious' => ($ioc['action'] === 'block'), 'details' => ['list' => $ioc['action'], 'source' => $ioc['source'] ?: 'manual']];
    }

    // ── 3) External feeds (best-effort; only if API keys configured) ──
    $scalarize = function ($r) { $o = []; if (is_array($r)) foreach ($r as $k => $v) { if (is_scalar($v)) $o[(string)$k] = (string)$v; } return $o; };
    try {
        if ($type === 'ip') {
            $ab = AbuseIPDB::lookup($value);
            if (is_array($ab) && empty($ab['error'])) $sources[] = ['name' => 'AbuseIPDB', 'malicious' => (($ab['abuseConfidenceScore'] ?? 0) >= 25), 'details' => $scalarize($ab)];
        }
    } catch (\Throwable $e) {}
    try {
        $vt = $type === 'ip' ? VirusTotal::ipReport($value) : ($type === 'sha256' ? VirusTotal::fileReport($value) : ($type === 'url' ? VirusTotal::urlReport($value) : null));
        if (is_array($vt) && empty($vt['error'])) $sources[] = ['name' => 'VirusTotal', 'malicious' => (($vt['malicious'] ?? 0) > 0), 'details' => $scalarize($vt)];
    } catch (\Throwable $e) {}
    try {
        if ($type === 'ip') {
            $gn = GreyNoise::lookup($value);
            if (is_array($gn)) $sources[] = ['name' => 'GreyNoise', 'malicious' => !empty($gn['malicious']), 'details' => $scalarize($gn)];
        }
    } catch (\Throwable $e) {}
    try {
        if (in_array($type, ['sha256', 'sha1', 'md5'], true)) {
            $cl = CIRCL::hashLookup($value);
            if (is_array($cl)) $sources[] = ['name' => 'CIRCL hashlookup', 'malicious' => false, 'details' => $scalarize($cl)];
        }
    } catch (\Throwable $e) {}

    $malCount = count(array_filter($sources, fn($s) => !empty($s['malicious'])));
    $verdict = $malCount > 0 ? 'malicious' : ($localCount > 0 ? 'suspicious' : 'clean');
    $confidence = $malCount > 0 ? min(95, 50 + $malCount * 20) : ($localCount > 0 ? 45 : 60);

    echo json_encode(['value' => $value, 'type' => $type, 'sources' => $sources, 'verdict' => $verdict, 'confidence' => $confidence]);
    return;
}

if ($action === 'enrich') {
    // Aggregate provider reputation + composite score for an indicator (Task 7).
    $body = $request->json() ?: [];
    $value = trim((string)($body['value'] ?? $_GET['value'] ?? ''));
    if ($value === '') { http_response_code(422); echo json_encode(['error' => 'missing_value']); return; }
    $kind = (string)($body['kind'] ?? $_GET['kind'] ?? '');
    if ($kind === '') {
        if (preg_match('/^[0-9a-f]{64}$/i', $value)) $kind = 'sha256';
        elseif (preg_match('/^[0-9a-f]{40}$/i', $value)) $kind = 'sha1';
        elseif (preg_match('/^[0-9a-f]{32}$/i', $value)) $kind = 'md5';
        elseif (filter_var($value, FILTER_VALIDATE_IP)) $kind = 'ip';
        elseif (preg_match('~^https?://~i', $value)) $kind = 'url';
        else $kind = 'domain';
    }
    echo json_encode(Enrichment::enrich($kind, $value, $tid));
    return;
}

if ($action === 'run_feed') {
    $id = $request->params['id'] ?? '';
    $feed = DB::first("SELECT * FROM intel_feeds WHERE id=:i AND (tenant_id IS NULL OR tenant_id=:t)", ['i' => $id, 't' => $tid]);
    if (!$feed) { http_response_code(404); echo json_encode(['error' => 'not_found']); return; }
    echo json_encode(['imported' => FeedRunner::runFeed($feed)]);
    return;
}

http_response_code(404);
echo json_encode(['error' => 'unknown_action']);
