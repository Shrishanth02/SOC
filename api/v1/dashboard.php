<?php
declare(strict_types=1);

use Spectranox\Core\{Auth, DB, Tenant, Http\Request};
use Spectranox\Modules\Alerts\Manager as Alerts;
use Spectranox\Modules\Cases\Manager as Cases;
use Spectranox\Modules\Dashboard\DashboardService;

// _DISABLED_SSE
if (isset($_GET['action']) && $_GET['action'] === 'stream') { http_response_code(204); exit; }

if (!defined("BASE_PATH")) {
    define("BASE_PATH", dirname(__DIR__, 2));
    require BASE_PATH . "/config/bootstrap.php";
}

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

if (!Auth::check() && !Auth::tryApiAuth()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
if (function_exists("session_write_close")) @session_write_close(); // _RELEASE_SESSION_LOCK
$tid = Tenant::require();

// Enterprise dashboard variants (Task 13): ?action=variant&type=exec|soc|threat|compliance|mssp
if (($_GET['action'] ?? '') === 'variant') {
    $type = (string)($_GET['type'] ?? 'exec');
    $isSuper = (Auth::user()['role'] ?? '') === 'super_admin';
    echo json_encode(DashboardService::build($type, $tid, $isSuper));
    return;
}

echo json_encode(buildStats($tid));

function buildStats(string $tid): array
{
    $alerts = Alerts::counts($tid);
    $cases  = Cases::metrics($tid);
    $events24h = (int)DB::value("SELECT COUNT(*) FROM events WHERE tenant_id=:t AND occurred_at >= NOW() - INTERVAL 24 HOUR", ['t' => $tid]);
    $endpoints = (int)DB::value("SELECT COUNT(*) FROM assets WHERE tenant_id=:t", ['t' => $tid]);
    $online    = (int)DB::value("SELECT COUNT(*) FROM assets WHERE tenant_id=:t AND agent_status='online'", ['t' => $tid]);
    $iocs      = (int)DB::value("SELECT COUNT(*) FROM iocs WHERE (tenant_id IS NULL OR tenant_id=:t) AND enabled=1", ['t' => $tid]);
    $detsProd  = (int)DB::value("SELECT COUNT(*) FROM detections WHERE (tenant_id IS NULL OR tenant_id=:t) AND status='production'", ['t' => $tid]);
    $risk      = (int)min(100, ($alerts['critical'] * 15) + ($alerts['high'] * 6) + ($alerts['active'] * 2));

    $recent = DB::all("SELECT id, title, severity, status, risk_score, mitre_technique, last_seen, hit_count FROM alerts WHERE tenant_id=:t ORDER BY created_at DESC LIMIT 15", ['t' => $tid]);
    $topIp  = DB::all("SELECT src_ip, COUNT(*) AS c FROM events WHERE tenant_id=:t AND severity IN ('HIGH','CRITICAL') AND occurred_at >= NOW() - INTERVAL 24 HOUR AND src_ip IS NOT NULL GROUP BY src_ip ORDER BY c DESC LIMIT 10", ['t' => $tid]);
    $byHour = DB::all("SELECT DATE_FORMAT(occurred_at,'%Y-%m-%d %H:00') AS h, COUNT(*) AS c FROM events WHERE tenant_id=:t AND occurred_at >= NOW() - INTERVAL 24 HOUR GROUP BY h ORDER BY h ASC", ['t' => $tid]);
    // Live event feed (polled by the dashboard — SSE stream is disabled on this host)
    $recentEvents = DB::all("SELECT id, received_at, UNIX_TIMESTAMP(received_at) AS recv_ts, occurred_at, severity, category, action, src_ip, source FROM events WHERE tenant_id=:t ORDER BY received_at DESC, id DESC LIMIT 40", ['t' => $tid]);

    return [
        'time'  => date('c'),
        'risk'  => $risk,
        'alerts'=> $alerts,
        'cases' => $cases,
        'events_24h' => $events24h,
        'endpoints'  => ['total' => $endpoints, 'online' => $online],
        'iocs'       => $iocs,
        'detections_production' => $detsProd,
        'recent_alerts'   => $recent,
        'top_attacker_ips'=> $topIp,
        'events_by_hour'  => $byHour,
        'recent_events'   => $recentEvents,
    ];
}
