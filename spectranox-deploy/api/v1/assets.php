<?php
declare(strict_types=1);

use Spectranox\Core\{Auth, Tenant, Csrf, Http\Request};
use Spectranox\Modules\Assets\Manager as Assets;
use Spectranox\Modules\EDR\CommandQueue;

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

if (!Auth::check() && !Auth::tryApiAuth()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
$tid = Tenant::require();
$action = $_GET['action'] ?? 'list';
$id = $request->params['id'] ?? null;
$csrfOk = !Auth::user() || Csrf::check($request->header('x-csrf-token'));

switch ($action) {
    case 'list':
        echo json_encode(['data' => Assets::list($tid)]);
        return;

    case 'show':
        $a = Assets::find($tid, (string)$id);
        if (!$a) { http_response_code(404); echo json_encode(['error' => 'not_found']); return; }
        echo json_encode($a);
        return;

    case 'command':
        Auth::require('agent.command');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $d = $request->json();
        $cmd = (string)($d['command'] ?? '');
        if ($cmd === 'isolate') Auth::require('agent.isolate');
        $cmdId = CommandQueue::queue($tid, (string)$id, $cmd, $d['args'] ?? []);
        echo json_encode(['command_id' => $cmdId]);
        return;
}

http_response_code(404);
echo json_encode(['error' => 'unknown_action']);
