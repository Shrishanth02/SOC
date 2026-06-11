<?php
declare(strict_types=1);

if (!defined("BASE_PATH")) {
    define("BASE_PATH", dirname(__DIR__, 2));
    require BASE_PATH . "/config/bootstrap.php";
}

use Spectranox\Core\{Auth, Csrf, DB, SessionManager, RefreshToken, Audit, Http\Request};

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

// Session-auth only: managing your own sessions is a first-party action.
if (!Auth::check()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }

$user   = Auth::user();
$action = $_GET['action'] ?? 'list';
$id     = $request->params['id'] ?? ($_GET['id'] ?? null);
$current = SessionManager::current();

$requireCsrf = function () use ($request): bool {
    return Csrf::check($request->post['_csrf'] ?? $request->header('x-csrf-token'));
};

switch ($action) {
    case 'list':
        $rows = SessionManager::listForUser($user['id']);
        foreach ($rows as &$r) { $r['current'] = ($r['id'] === $current); }
        unset($r);
        echo json_encode(['sessions' => $rows]);
        return;

    case 'revoke':
        if (!$requireCsrf()) { http_response_code(403); echo json_encode(['error' => 'csrf_failed']); return; }
        if (!$id) { http_response_code(422); echo json_encode(['error' => 'id_required']); return; }
        // Only allow revoking sessions you own.
        $owned = in_array($id, array_column(SessionManager::listForUser($user['id']), 'id'), true);
        if (!$owned) { http_response_code(404); echo json_encode(['error' => 'not_found']); return; }
        $ok = SessionManager::revoke((string)$id, 'user_revoked');
        Audit::log('auth.session.revoked', 'auth_session', (string)$id, $ok ? 'success' : 'failure');
        echo json_encode(['ok' => $ok]);
        return;

    case 'history':
        // The signed-in user's own recent login / security events.
        $rows = DB::all(
            "SELECT ip_address, user_agent, geo_cc, geo_country, risk_score, risk_factors, outcome, occurred_at
               FROM login_history WHERE user_id = :u ORDER BY occurred_at DESC LIMIT 50",
            ['u' => $user['id']]
        );
        echo json_encode(['history' => $rows]);
        return;

    case 'revoke_others':
        if (!$requireCsrf()) { http_response_code(403); echo json_encode(['error' => 'csrf_failed']); return; }
        $n = SessionManager::revokeAllForUser($user['id'], $current, 'user_revoked_others');
        RefreshToken::revokeForUser($user['id']);
        Audit::log('auth.session.revoked_others', 'user', $user['id'], 'success', ['count' => $n]);
        echo json_encode(['ok' => true, 'revoked' => $n]);
        return;
}

http_response_code(404);
echo json_encode(['error' => 'not_found']);
