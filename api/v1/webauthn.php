<?php
declare(strict_types=1);

if (!defined("BASE_PATH")) {
    define("BASE_PATH", dirname(__DIR__, 2));
    require BASE_PATH . "/config/bootstrap.php";
}

use Spectranox\Core\{Auth, Csrf, WebAuthn, RateLimit, Audit, DB, Http\Request};

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

$action = $_GET['action'] ?? '';
$body = json_decode((string)file_get_contents('php://input'), true) ?: $request->post ?? [];

$csrfOk = fn() => Csrf::check($request->post['_csrf'] ?? $request->header('x-csrf-token') ?? ($body['_csrf'] ?? null));

switch ($action) {
    // ---- Registration (must be logged in) ----
    case 'register_options':
        if (!Auth::check()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
        echo json_encode(WebAuthn::registerOptions(Auth::user()));
        return;

    case 'register_verify':
        if (!Auth::check()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
        if (!$csrfOk()) { http_response_code(403); echo json_encode(['error' => 'csrf_failed']); return; }
        $label = isset($body['label']) ? (string)$body['label'] : null;
        $res = WebAuthn::verifyRegistration(Auth::user(), $body['credential'] ?? $body, $label);
        http_response_code($res['ok'] ? 200 : 422);
        echo json_encode($res);
        return;

    // ---- Passkey management (logged in) ----
    case 'list':
        if (!Auth::check()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
        $rows = DB::all(
            "SELECT id, credential_id, label, aaguid, sign_count, transports, last_used_at, created_at
               FROM webauthn_credentials WHERE user_id = :u ORDER BY created_at DESC",
            ['u' => Auth::user()['id']]
        );
        echo json_encode(['credentials' => $rows]);
        return;

    case 'delete':
        if (!Auth::check()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
        if (!$csrfOk()) { http_response_code(403); echo json_encode(['error' => 'csrf_failed']); return; }
        $id = $request->params['id'] ?? ($_GET['id'] ?? ($body['id'] ?? ''));
        if (!$id) { http_response_code(422); echo json_encode(['error' => 'id_required']); return; }
        $n = DB::run("DELETE FROM webauthn_credentials WHERE id = :i AND user_id = :u",
                     ['i' => (string)$id, 'u' => Auth::user()['id']])->rowCount();
        if ($n > 0) Audit::log('auth.webauthn.deleted', 'webauthn_credential', (string)$id, 'success');
        echo json_encode(['deleted' => $n]);
        return;

    // ---- Authentication (pre-auth, rate limited) ----
    case 'auth_options':
        $rl = RateLimit::hit('webauthn:' . ($_SERVER['REMOTE_ADDR'] ?? ''), 30, 300);
        if (!$rl['allowed']) { http_response_code(429); echo json_encode(['error' => 'rate_limited']); return; }
        // Optional username to scope allowCredentials; resident keys work without it.
        $u = null;
        if (!empty($body['username'])) {
            $u = DB::first("SELECT * FROM users WHERE (email = :u OR username = :u) AND status='active' LIMIT 1",
                           ['u' => (string)$body['username']]);
        }
        echo json_encode(WebAuthn::authOptions($u));
        return;

    case 'auth_verify':
        $rl = RateLimit::hit('webauthn:' . ($_SERVER['REMOTE_ADDR'] ?? ''), 30, 300);
        if (!$rl['allowed']) { http_response_code(429); echo json_encode(['error' => 'rate_limited']); return; }
        $res = WebAuthn::verifyAuthentication($body['credential'] ?? $body);
        if (!$res['ok']) {
            Audit::log('auth.webauthn.failed', 'user', null, 'failure', ['error' => $res['error'] ?? 'unknown']);
            http_response_code(401);
            echo json_encode(['ok' => false, 'error' => $res['error'] ?? 'failed']);
            return;
        }
        // Passkey is a strong factor — establish a fully authenticated session.
        Auth::startAuthenticatedSession($res['user'], true);
        echo json_encode(['ok' => true, 'redirect' => '/dashboard']);
        return;
}

http_response_code(404);
echo json_encode(['error' => 'not_found']);
