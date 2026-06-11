<?php
declare(strict_types=1);

use Spectranox\Core\{Auth, Tenant, Http\Response, Http\Request, Audit, Csrf};
use Spectranox\Modules\Alerts\Manager as AlertManager;

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

if (!Auth::check() && !Auth::tryApiAuth()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
Auth::require('alert.read');
$tid = Tenant::require();

$action = $_GET['action'] ?? 'list';
$id = $request->params['id'] ?? ($_GET['id'] ?? null);

switch ($action) {
    case 'list':
        echo json_encode([
            'data'   => AlertManager::list($tid, [
                'status'   => $_GET['status']   ?? null,
                'severity' => $_GET['severity'] ?? null,
                'assignee' => $_GET['assignee'] ?? null,
                'q'        => $_GET['q']        ?? null,
                'limit'    => $_GET['limit']    ?? 50,
                'offset'   => $_GET['offset']   ?? 0,
            ]),
            'counts' => AlertManager::counts($tid),
        ]);
        return;

    case 'show':
        $alert = AlertManager::find($tid, (string)$id);
        if (!$alert) { http_response_code(404); echo json_encode(['error' => 'not_found']); return; }
        echo json_encode($alert);
        return;

    case 'update':
        Auth::require('alert.update');
        if (Auth::user() && !Csrf::check($request->header('x-csrf-token'))) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $changes = $request->json();
        $ok = AlertManager::update($tid, (string)$id, $changes);
        echo json_encode(['ok' => $ok]);
        return;

    case 'close':
        Auth::require('alert.close');
        if (Auth::user() && !Csrf::check($request->header('x-csrf-token'))) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $reason = $request->json()['reason'] ?? 'resolved';
        $userId = Auth::user()['id'] ?? null;
        $ok = AlertManager::close($tid, (string)$id, $reason, $userId);
        echo json_encode(['ok' => $ok]);
        return;
}

http_response_code(404);
echo json_encode(['error' => 'unknown_action']);
