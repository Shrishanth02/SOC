<?php
declare(strict_types=1);

if (!defined("BASE_PATH")) {
    define("BASE_PATH", dirname(__DIR__, 2));
    require BASE_PATH . "/config/bootstrap.php";
}

use Spectranox\Core\{Auth, DB, Tenant, Http\Request, Csrf};
use Spectranox\Modules\Alerts\Manager as AlertManager;

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

if (!Auth::check() && !Auth::tryApiAuth()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
if (function_exists("session_write_close")) @session_write_close(); // _RELEASE_SESSION_LOCK
Auth::require('alert.read');
$tid = Tenant::require();
$isSuper = (Auth::user()['role'] ?? '') === 'super_admin';

$action = $_GET['action'] ?? 'list';
$id = $request->params['id'] ?? ($_GET['id'] ?? null);

switch ($action) {
    case 'list':
        // super_admin sees every client; everyone else is scoped to their tenant.
        // Optional ?tenant= filters a single client (super_admin only).
        $filterTenant = $isSuper ? (string)($_GET['tenant'] ?? '') : $tid;
        $sev    = (string)($_GET['severity'] ?? '');
        $status = (string)($_GET['status']   ?? 'open');
        $q      = (string)($_GET['q']         ?? '');

        $w = []; $p = [];
        if ($filterTenant !== '') { $w[] = 'a.tenant_id = :ften'; $p['ften'] = $filterTenant; }
        if ($sev !== '')          { $w[] = 'a.severity = :sv';    $p['sv']   = $sev; }
        if ($status === 'open')   { $w[] = "a.status = 'open'"; }
        elseif ($status !== '')   { $w[] = 'a.status = :st';      $p['st']   = $status; }
        if ($q !== '')            { $w[] = '(a.title LIKE :q OR a.mitre_technique LIKE :q)'; $p['q'] = '%' . $q . '%'; }
        $where = $w ? ('WHERE ' . implode(' AND ', $w)) : '';

        $rows = DB::all(
            "SELECT a.id, a.title, a.severity, a.status, a.risk_score, a.mitre_technique,
                    a.entities, a.hit_count, a.first_seen, a.last_seen, a.created_at,
                    a.tenant_id, t.name AS client
             FROM alerts a JOIN tenants t ON t.id = a.tenant_id
             $where ORDER BY a.created_at DESC LIMIT 200",
            $p
        );
        // Surface the primary source IP from the entities JSON (alerts has no src_ip column).
        foreach ($rows as &$r) {
            $ent = json_decode((string)($r['entities'] ?? '{}'), true) ?: [];
            $r['src_ip'] = $ent['ips'][0] ?? null;
            unset($r['entities']);
        }
        unset($r);

        // Open-alert severity counts within the same scope.
        $cw = []; $cp = [];
        if ($filterTenant !== '') { $cw[] = 'tenant_id = :ften'; $cp['ften'] = $filterTenant; }
        $cwhere = $cw ? (implode(' AND ', $cw) . ' AND ') : '';
        $counts = DB::first(
            "SELECT
               SUM(severity='CRITICAL') AS critical,
               SUM(severity='HIGH')     AS high,
               SUM(severity='MEDIUM')   AS medium,
               SUM(severity='LOW')      AS low
             FROM alerts WHERE $cwhere status='open'",
            $cp
        ) ?: [];
        $counts = array_map(fn($v) => (int)($v ?? 0), $counts);

        $out = ['data' => $rows, 'counts' => $counts, 'scope' => $isSuper ? 'all_clients' : 'tenant'];
        // Client list for the filter dropdown (super_admin only; hide operator tenant).
        if ($isSuper) {
            $out['tenants'] = DB::all("SELECT id, name FROM tenants WHERE status='active' AND id <> :h ORDER BY name", ['h' => (string)Auth::homeTenantId()]);
        }
        echo json_encode($out);
        return;

    case 'show':
        // super_admin can view any client's alert; others are tenant-scoped.
        if ($isSuper) {
            $alert = DB::first("SELECT a.*, t.name AS client FROM alerts a JOIN tenants t ON t.id=a.tenant_id WHERE a.id = :i", ['i' => (string)$id]);
            if ($alert) {
                $eventIds = json_decode((string)($alert['event_ids'] ?? '[]'), true) ?: [];
                $events = [];
                if (!empty($eventIds)) {
                    $placeholders = implode(',', array_map(fn($idx) => ':e' . $idx, array_keys($eventIds)));
                    $params = ['t' => $alert['tenant_id']];
                    foreach ($eventIds as $idx => $eid) {
                        $params['e' . $idx] = $eid;
                    }
                    $events = DB::all("SELECT * FROM events WHERE tenant_id = :t AND id IN ($placeholders) ORDER BY occurred_at DESC", $params);
                }
                $alert['events'] = $events;
                $alert['history'] = AlertManager::history($alert['tenant_id'], (string)$id);
            }
        } else {
            $alert = AlertManager::find($tid, (string)$id);
            if ($alert) {
                $alert['history'] = AlertManager::history($tid, (string)$id);
            }
        }
        if (!$alert) { http_response_code(404); echo json_encode(['error' => 'not_found']); return; }
        // Attach the triggering event's timing (occurred vs received + epochs) for
        // the investigation timeline. Server stores datetimes in UTC.
        $evIds = json_decode((string)($alert['event_ids'] ?? '[]'), true) ?: [];
        if ($evIds) {
            $ev = DB::first("SELECT occurred_at, received_at FROM events WHERE id = :e", ['e' => $evIds[0]]);
            if ($ev) {
                $alert['trigger_occurred_at'] = $ev['occurred_at'];
                $alert['trigger_received_at'] = $ev['received_at'];
                $alert['trigger_occurred_ts'] = !empty($ev['occurred_at']) ? strtotime($ev['occurred_at'] . ' UTC') : null;
                $alert['trigger_received_ts'] = !empty($ev['received_at']) ? strtotime($ev['received_at'] . ' UTC') : null;
            }
        }
        echo json_encode($alert);
        return;

    case 'update':
        Auth::require('alert.update');
        if (Auth::user() && !Csrf::check($request->header('x-csrf-token'))) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $owner = $isSuper ? (string)(DB::value("SELECT tenant_id FROM alerts WHERE id=:i", ['i' => (string)$id]) ?? $tid) : $tid;
        $ok = AlertManager::update($owner, (string)$id, $request->json());
        echo json_encode(['ok' => $ok]);
        return;

    case 'ack':
        Auth::require('alert.update');
        if (Auth::user() && !Csrf::check($request->header('x-csrf-token'))) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $owner = $isSuper ? (string)(DB::value("SELECT tenant_id FROM alerts WHERE id=:i", ['i' => (string)$id]) ?? $tid) : $tid;
        $ok = AlertManager::acknowledge($owner, (string)$id, Auth::user()['id'] ?? null);
        echo json_encode(['ok' => $ok]);
        return;

    case 'close':
        Auth::require('alert.close');
        if (Auth::user() && !Csrf::check($request->header('x-csrf-token'))) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $owner = $isSuper ? (string)(DB::value("SELECT tenant_id FROM alerts WHERE id=:i", ['i' => (string)$id]) ?? $tid) : $tid;
        $ok = AlertManager::close($owner, (string)$id, $request->json()['reason'] ?? 'resolved', Auth::user()['id'] ?? null);
        echo json_encode(['ok' => $ok]);
        return;
}

http_response_code(404);
echo json_encode(['error' => 'unknown_action']);
