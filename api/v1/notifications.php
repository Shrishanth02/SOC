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

    case 'test_email':
        // Send a real test email to the signed-in user's address and report PASS/FAIL
        // with the exact SMTP failure reason. Proves SMTP connectivity + auth + delivery.
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        if (!$uid)    { http_response_code(403); echo json_encode(['error' => 'no_user']); return; }
        $to = trim((string)($user['email'] ?? ''));
        if (!filter_var($to, FILTER_VALIDATE_EMAIL)) { http_response_code(422); echo json_encode(['ok' => false, 'error' => 'no_valid_user_email']); return; }
        $host = (string)env('MAIL_HOST', ''); $port = (int)env('MAIL_PORT', '587');
        $enc  = (string)env('MAIL_ENCRYPTION', 'tls'); $from = (string)env('MAIL_FROM', '');
        $cfg  = ['host' => $host, 'port' => $port, 'encryption' => $enc, 'from' => $from,
                 'user_set' => env('MAIL_USER', '') !== '', 'password_set' => (string)env('MAIL_PASSWORD', '') !== ''];
        $subject = 'Spectranox SMTP test — ' . date('Y-m-d H:i:s T');
        $html = '<h3 style="font-family:Arial">Spectranox SMTP test</h3>'
              . '<p style="font-family:Arial">If you can read this, outbound email delivery is working.</p>'
              . '<p style="font-family:Arial;color:#555">Host: ' . htmlspecialchars($host) . ':' . $port
              . ' (' . htmlspecialchars($enc) . ') · From: ' . htmlspecialchars($from)
              . ' · To: ' . htmlspecialchars($to) . '</p>';
        $text = "Spectranox SMTP test\nIf you can read this, outbound email delivery is working.\n"
              . "Host: $host:$port ($enc) · From: $from · To: $to";
        $ok = \Spectranox\Core\Mail::send($to, $subject, $html, $text);
        Audit::log('notify.test_email', 'user', $uid, $ok ? 'success' : 'failure',
            ['to' => $to, 'result' => $ok ? 'PASS' : 'FAIL', 'error' => \Spectranox\Core\Mail::$lastError, 'cfg' => $cfg]);
        echo json_encode([
            'ok' => $ok, 'result' => $ok ? 'PASS' : 'FAIL', 'to' => $to,
            'error' => $ok ? null : (\Spectranox\Core\Mail::$lastError ?? 'unknown'),
            'config' => $cfg,
        ]);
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
