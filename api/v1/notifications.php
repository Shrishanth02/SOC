<?php
declare(strict_types=1);

if (!defined("BASE_PATH")) {
    define("BASE_PATH", dirname(__DIR__, 2));
    require BASE_PATH . "/config/bootstrap.php";
}

use Spectranox\Core\{Auth, Tenant, Audit, Csrf, Http\Request};
use Spectranox\Modules\Notifications\Inbox;

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

if (!Auth::check() && !Auth::tryApiAuth()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
Auth::require('alert.read');                 // RBAC: same gate as viewing alerts
$tid  = Tenant::require();
$user = Auth::user() ?? [];
$uid  = $user['id'] ?? null;

// Fleet scope: a super_admin operator (no explicit client selected) manages
// notifications across all clients; otherwise strictly the current tenant.
$isSuper  = ($user['role'] ?? '') === 'super_admin';
$home     = (string)($user['tenant_id'] ?? '');
$selT     = $_SESSION['active_tenant'] ?? '';
$allAdmin = $isSuper && ($selT === '' || $selT === 'self' || $selT === $home);
$scope    = $allAdmin ? null : $tid;            // null = fleet
if (function_exists("session_write_close")) @session_write_close();

$action = $_GET['action'] ?? 'list';
$id     = $request->params['id'] ?? ($_GET['id'] ?? null);
$csrfOk = !Auth::user() || Csrf::check($request->header('x-csrf-token')); // API-key callers skip CSRF

switch ($action) {
    case 'list':
        echo json_encode([
            'unread'        => Inbox::unreadCount($scope),
            'notifications' => Inbox::feed($scope, (int)($_GET['limit'] ?? 50)),
            'prefs'         => $uid ? Inbox::prefs($uid) : [],
            'fleet'         => $allAdmin,
        ]);
        return;

    case 'ack':
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        if (!$id)     { http_response_code(400); echo json_encode(['error' => 'missing_id']); return; }
        echo json_encode(['ok' => Inbox::acknowledge($scope, (string)$id, $uid)]);
        return;

    case 'ack_all':
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        echo json_encode(['ok' => true, 'acknowledged' => Inbox::acknowledgeAll($scope, $uid)]);
        return;

    case 'clear':
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $removed = Inbox::clear($scope);
        Audit::log('notify.cleared', 'tenant', $scope ?? 'fleet', 'success', ['removed' => $removed]);
        echo json_encode(['ok' => true, 'removed' => $removed]);
        return;

    case 'prefs':
        echo json_encode(['prefs' => $uid ? Inbox::prefs($uid) : []]);
        return;

    case 'save_prefs':
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        if (!$uid)    { http_response_code(403); echo json_encode(['error' => 'no_user']); return; }
        $saved = Inbox::savePrefs($uid, $tid, $request->json() ?: []);
        Audit::log('notify.prefs_updated', 'user', $uid, 'success', $saved);
        echo json_encode(['ok' => true, 'prefs' => $saved]);
        return;
}

http_response_code(400);
echo json_encode(['error' => 'unknown_action']);
