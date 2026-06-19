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

// Operator (fleet) view: a super_admin who has NOT explicitly switched to a
// specific client sees the whole fleet — every client's events/alerts with the
// client name — matching the Alerts page. (A fresh super_admin session defaults
// to the first client for other tenant-scoped views, so we key off the explicit
// session selection rather than $tid.) Picking a client in the Viewing selector
// scopes the dashboard to that client.
$isSuperDash = (Auth::user()['role'] ?? '') === 'super_admin';
$homeT       = (string)(Auth::user()['tenant_id'] ?? '');
$selT        = $_SESSION['active_tenant'] ?? '';
$allAdmin    = $isSuperDash && ($selT === '' || $selT === 'self' || $selT === $homeT);
$stats = buildStats($tid, $allAdmin);
$stats['scope'] = $allAdmin ? 'All clients' : (string)(DB::value("SELECT name FROM tenants WHERE id=:i", ['i' => $tid]) ?? '');
$stats['worker'] = \Spectranox\Core\Heartbeat::status('worker'); // pipeline liveness
echo json_encode($stats);

function buildStats(string $tid, bool $all = false): array
{
    $tcl = $all ? '' : ' AND tenant_id = :t';   // tenant filter appended to "WHERE 1=1 ..."
    $p   = $all ? [] : ['t' => $tid];

    if ($all) {
        $a = DB::first("SELECT
            COALESCE(SUM(status='open'),0) `open`,
            COALESCE(SUM(status IN('triaged','in_progress')),0) active,
            COALESCE(SUM(severity='CRITICAL' AND status NOT IN('closed','false_positive')),0) critical,
            COALESCE(SUM(severity='HIGH' AND status NOT IN('closed','false_positive')),0) high,
            COALESCE(SUM(created_at >= NOW()-INTERVAL 24 HOUR),0) last_24h
            FROM alerts") ?: [];
        $alerts = array_map(fn($v) => (int)$v, $a);
        $cases  = [
            'open'    => (int)DB::value("SELECT COUNT(*) FROM cases WHERE status NOT IN ('closed')"),
            'overdue' => (int)DB::value("SELECT COUNT(*) FROM cases WHERE status NOT IN ('closed') AND sla_due_at < NOW()"),
        ];
    } else {
        $alerts = Alerts::counts($tid);
        $cases  = Cases::metrics($tid);
    }

    $events24h = (int)DB::value("SELECT COUNT(*) FROM events WHERE occurred_at >= NOW() - INTERVAL 24 HOUR" . $tcl, $p);
    $endpoints = (int)DB::value("SELECT COUNT(*) FROM assets WHERE 1=1" . $tcl, $p);
    $online    = (int)DB::value("SELECT COUNT(*) FROM assets WHERE agent_status='online'" . $tcl, $p);
    $iocs      = (int)DB::value($all ? "SELECT COUNT(*) FROM iocs WHERE enabled=1" : "SELECT COUNT(*) FROM iocs WHERE (tenant_id IS NULL OR tenant_id=:t) AND enabled=1", $p);
    $detsProd  = (int)DB::value($all ? "SELECT COUNT(*) FROM detections WHERE status='production'" : "SELECT COUNT(*) FROM detections WHERE (tenant_id IS NULL OR tenant_id=:t) AND status='production'", $p);
    $risk      = (int)min(100, ($alerts['critical'] * 15) + ($alerts['high'] * 6) + ($alerts['active'] * 2));

    $recent = DB::all("SELECT id, title, severity, status, risk_score, mitre_technique, last_seen, hit_count FROM alerts WHERE 1=1" . $tcl . " ORDER BY created_at DESC LIMIT 15", $p);
    $topIp  = DB::all("SELECT src_ip, COUNT(*) AS c FROM events WHERE severity IN ('HIGH','CRITICAL') AND occurred_at >= NOW() - INTERVAL 24 HOUR AND src_ip IS NOT NULL" . $tcl . " GROUP BY src_ip ORDER BY c DESC LIMIT 10", $p);
    $byHour = DB::all("SELECT DATE_FORMAT(occurred_at,'%Y-%m-%d %H:00') AS h, COUNT(*) AS c FROM events WHERE occurred_at >= NOW() - INTERVAL 24 HOUR" . $tcl . " GROUP BY h ORDER BY h ASC", $p);
    // Live event feed (polled by the dashboard — SSE stream is disabled on this host).
    // In all-admin mode show every client's events with the client name attached.
    if ($all) {
        $recentEvents = DB::all("SELECT e.id, e.received_at, UNIX_TIMESTAMP(e.received_at) AS recv_ts, e.occurred_at, e.severity, e.category, e.action, e.src_ip, e.source, t.name AS client FROM events e JOIN tenants t ON t.id = e.tenant_id ORDER BY e.received_at DESC, e.id DESC LIMIT 40");
    } else {
        $recentEvents = DB::all("SELECT id, received_at, UNIX_TIMESTAMP(received_at) AS recv_ts, occurred_at, severity, category, action, src_ip, source FROM events WHERE tenant_id=:t ORDER BY received_at DESC, id DESC LIMIT 40", ['t' => $tid]);
    }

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
