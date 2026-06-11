<?php
declare(strict_types=1);

if (!defined("BASE_PATH")) {
    define("BASE_PATH", dirname(__DIR__, 2));
    require BASE_PATH . "/config/bootstrap.php";
}

use Spectranox\Core\{Auth, DB, Tenant, Ulid, Csrf, Audit, Http\Request};
use Spectranox\Modules\Playbooks\Engine;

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
        $rid = Engine::enqueueRun($pb, $ctx ?: [], 'manual');
        // Synchronously execute the queued run for instant UX
        Engine::runQueued(1);
        $run = DB::first("SELECT * FROM playbook_runs WHERE id=:i", ['i' => $rid]);
        echo json_encode(['run' => $run]);
        return;
}

http_response_code(404);
echo json_encode(['error' => 'unknown_action']);
