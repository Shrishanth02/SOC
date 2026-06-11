<?php
declare(strict_types=1);

use Spectranox\Core\{Auth, Csrf, Http\Response, Http\Request, Audit};

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
$action = $_GET['action'] ?? 'login';

// Tiny helpers to keep response handling consistent w/ the router-status fix.
$json = function (int $status, array $data): void {
    http_response_code($status);
    header('Content-Type: application/json');
    echo json_encode($data);
};
$redirect = function (string $to, int $status = 302): void {
    http_response_code($status);
    header('Location: ' . $to);
};
$loginErrorRedirect = function (string $error) use ($redirect): void {
    $redirect('/login?error=' . urlencode($error));
};

switch ($action) {
    case 'login':
        if (!Csrf::check($request->post['_csrf'] ?? $request->header('x-csrf-token'))) {
            $loginErrorRedirect('csrf_failed'); return;
        }
        $u = trim((string)($request->post['username'] ?? ''));
        $p = (string)($request->post['password'] ?? '');
        $r = Auth::attempt($u, $p);
        if (!$r['ok']) {
            $loginErrorRedirect($r['error'] ?? 'invalid_credentials'); return;
        }
        if (!empty($r['mfa_required'])) { $redirect('/mfa'); return; }
        $redirect('/dashboard'); return;

    case 'verify_mfa':
        if (!Csrf::check($request->post['_csrf'] ?? $request->header('x-csrf-token'))) {
            $redirect('/mfa?error=csrf_failed'); return;
        }
        $code = preg_replace('/\s+/', '', (string)($request->post['code'] ?? ''));
        if (!Auth::verifyMfa($code)) { $redirect('/mfa?error=invalid'); return; }
        $redirect('/dashboard'); return;

    case 'logout':
        Auth::logout();
        $redirect('/login'); return;

    case 'jwt':
        if (!Auth::check()) { $json(401, ['error' => 'unauth']); return; }
        $token = Auth::issueJwt(Auth::user());
        $json(200, ['token' => $token, 'expires_in' => (int)env('JWT_TTL', '900')]); return;
}

$json(404, ['error' => 'not_found']);
