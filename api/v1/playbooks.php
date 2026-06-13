<?php
declare(strict_types=1);

if (!defined("BASE_PATH")) {
    define("BASE_PATH", dirname(__DIR__, 2));
    require BASE_PATH . "/config/bootstrap.php";
}

use Spectranox\Core\{Auth, DB, Tenant, Ulid, Csrf, Audit, Http\Request};
use Spectranox\Modules\Playbooks\{Engine, Actions};

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

if (!Auth::check() && !Auth::tryApiAuth()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
if (function_exists("session_write_close")) @session_write_close(); // _RELEASE_SESSION_LOCK
$tid = Tenant::require();
$action = $_GET['action'] ?? 'list';
$id = $request->params['id'] ?? null;
$csrfOk = !Auth::user() || Csrf::check($request->header('x-csrf-token'));

switch ($action) {
    case 'list':
        $pbs  = DB::all("SELECT * FROM playbooks WHERE tenant_id IS NULL OR tenant_id=:t ORDER BY updated_at DESC", ['t' => $tid]);
        $runs = DB::all("SELECT pr.*, pb.name AS playbook_name FROM playbook_runs pr JOIN playbooks pb ON pb.id=pr.playbook_id WHERE pr.tenant_id=:t ORDER BY pr.created_at DESC LIMIT 100", ['t' => $tid]);
        echo json_encode(['playbooks' => $pbs, 'recent_runs' => $runs]);
        return;

    case 'catalog':
        // Action palette for the visual builder.
        echo json_encode(['actions' => Actions::catalog()]);
        return;

    case 'show':
        $pb = DB::first("SELECT * FROM playbooks WHERE id=:i AND (tenant_id IS NULL OR tenant_id=:t)", ['i' => $id, 't' => $tid]);
        if (!$pb) { http_response_code(404); echo json_encode(['error' => 'not_found']); return; }
        echo json_encode($pb);
        return;

    case 'update':
        Auth::require('playbook.write');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $pb = DB::first("SELECT id FROM playbooks WHERE id=:i AND tenant_id=:t", ['i' => $id, 't' => $tid]);
        if (!$pb) { http_response_code(404); echo json_encode(['error' => 'not_found']); return; }
        $d = $request->json();
        $changes = ['updated_at' => date('Y-m-d H:i:s')];
        if (isset($d['name']))        $changes['name'] = substr((string)$d['name'], 0, 160);
        if (isset($d['description'])) $changes['description'] = $d['description'];
        if (isset($d['trigger']))     $changes['trigger_json'] = json_encode($d['trigger']);
        if (isset($d['graph']))       $changes['graph_json'] = json_encode($d['graph']);
        if (isset($d['enabled']))     $changes['enabled'] = empty($d['enabled']) ? 0 : 1;
        DB::update('playbooks', $changes, ['id' => $id, 'tenant_id' => $tid]);
        Audit::log('playbook.updated', 'playbook', (string)$id, 'success');
        echo json_encode(['ok' => true]);
        return;

    case 'toggle':
        Auth::require('playbook.write');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $pb = DB::first("SELECT id, enabled FROM playbooks WHERE id=:i AND tenant_id=:t", ['i' => $id, 't' => $tid]);
        if (!$pb) { http_response_code(404); echo json_encode(['error' => 'not_found']); return; }
        $new = (int)$pb['enabled'] === 1 ? 0 : 1;
        DB::update('playbooks', ['enabled' => $new], ['id' => $id, 'tenant_id' => $tid]);
        Audit::log('playbook.' . ($new ? 'enabled' : 'disabled'), 'playbook', (string)$id, 'success');
        echo json_encode(['ok' => true, 'enabled' => $new]);
        return;

    case 'delete':
        Auth::require('playbook.write');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $n = DB::run("DELETE FROM playbooks WHERE id=:i AND tenant_id=:t", ['i' => $id, 't' => $tid])->rowCount();
        if ($n > 0) Audit::log('playbook.deleted', 'playbook', (string)$id, 'success');
        echo json_encode(['deleted' => $n]);
        return;

    case 'create':
        Auth::require('playbook.write');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $d = $request->json();
        $row = [
            'id'           => Ulid::generate(),
            'tenant_id'    => $tid,
            'name'         => substr((string)($d['name'] ?? 'Untitled'), 0, 160),
            'description'  => $d['description'] ?? null,
            'trigger_json' => json_encode($d['trigger'] ?? ['type' => 'manual']),
            'graph_json'   => json_encode($d['graph'] ?? []),
            'enabled'      => empty($d['enabled']) ? 0 : 1,
            'created_by'   => Auth::user()['id'] ?? null,
        ];
        DB::insert('playbooks', $row);
        Audit::log('playbook.created', 'playbook', $row['id'], 'success', ['name' => $row['name']]);
        echo json_encode($row);
        return;

    case 'run':
        Auth::require('playbook.run');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $pb = DB::first("SELECT * FROM playbooks WHERE id=:i AND (tenant_id IS NULL OR tenant_id=:t)", ['i' => $id, 't' => $tid]);
        if (!$pb) { http_response_code(404); echo json_encode(['error' => 'not_found']); return; }
        $ctx = $request->json();
        $rid = Engine::enqueueRun($pb, $ctx ?: [], 'manual', $tid);
        // Synchronously execute the queued run for instant UX
        Engine::runQueued(1);
        $run = DB::first("SELECT * FROM playbook_runs WHERE id=:i", ['i' => $rid]);
        echo json_encode(['run' => $run]);
        return;

    case 'approvals':
        // Runs paused awaiting human approval of a destructive step.
        $rows = DB::all(
            "SELECT pr.id, pr.playbook_id, pb.name AS playbook_name, pr.alert_id, pr.awaiting_step,
                    pr.triggered_by, pr.created_at, pr.started_at
               FROM playbook_runs pr JOIN playbooks pb ON pb.id = pr.playbook_id
              WHERE pr.tenant_id = :t AND pr.status = 'awaiting_approval'
              ORDER BY pr.started_at ASC", ['t' => $tid]
        );
        echo json_encode(['data' => $rows]);
        return;

    case 'approve':
    case 'deny':
        Auth::require('playbook.run');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $run = DB::first("SELECT id FROM playbook_runs WHERE id=:i AND tenant_id=:t AND status='awaiting_approval'", ['i' => $id, 't' => $tid]);
        if (!$run) { http_response_code(404); echo json_encode(['error' => 'not_found_or_not_pending']); return; }
        $uid = Auth::user()['id'] ?? null;
        $ok = $action === 'approve'
            ? Engine::approve((string)$id, $uid)
            : Engine::deny((string)$id, $uid, (string)($request->json()['reason'] ?? ''));
        $fresh = DB::first("SELECT id, status, approval_state, awaiting_step FROM playbook_runs WHERE id=:i", ['i' => $id]);
        echo json_encode(['ok' => $ok, 'run' => $fresh]);
        return;
}

http_response_code(404);
echo json_encode(['error' => 'unknown_action']);
