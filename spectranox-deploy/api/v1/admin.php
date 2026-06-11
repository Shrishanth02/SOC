<?php
declare(strict_types=1);

use Spectranox\Core\{Auth, DB, Tenant, Crypto, Csrf, Ulid, Audit, Http\Request};

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

if (!Auth::check() && !Auth::tryApiAuth()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
$tid = Tenant::require();
$action = $_GET['action'] ?? '';
$csrfOk = !Auth::user() || Csrf::check($request->header('x-csrf-token'));

switch ($action) {
    case 'audit':
        Auth::require('admin.audit.read');
        $rows = DB::all("SELECT id, occurred_at, actor_type, actor_label, action, resource_type, resource_id, ip_address, result FROM audit_log WHERE tenant_id=:t OR tenant_id IS NULL ORDER BY id DESC LIMIT 500", ['t' => $tid]);
        echo json_encode(['data' => $rows]);
        return;

    case 'users':
        Auth::require('admin.users');
        $rows = DB::all("SELECT id, email, username, role, status, mfa_enabled, last_login_at FROM users WHERE tenant_id=:t ORDER BY created_at DESC", ['t' => $tid]);
        echo json_encode(['data' => $rows]);
        return;

    case 'create_user':
        Auth::require('admin.users');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $d = $request->json();
        $pw = bin2hex(random_bytes(8));
        $row = [
            'id'           => Ulid::generate(),
            'tenant_id'    => $tid,
            'email'        => $d['email'],
            'username'     => $d['username'] ?? explode('@', $d['email'])[0],
            'password_hash'=> Crypto::hashPassword($pw),
            'display_name' => $d['display_name'] ?? null,
            'role'         => $d['role'] ?? 'analyst_l1',
            'status'       => 'active',
            'password_set_at' => date('Y-m-d H:i:s'),
        ];
        DB::insert('users', $row);
        Audit::log('admin.user_created', 'user', $row['id'], 'success', ['email' => $row['email']]);
        echo json_encode(['id' => $row['id'], 'temporary_password' => $pw]);
        return;

    case 'api_keys':
        Auth::require('admin.api_keys');
        $rows = DB::all("SELECT id, name, prefix, scopes, last_used_at, expires_at, revoked_at, created_at FROM api_keys WHERE tenant_id=:t ORDER BY created_at DESC", ['t' => $tid]);
        echo json_encode(['data' => $rows]);
        return;

    case 'create_api_key':
        Auth::require('admin.api_keys');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $d = $request->json();
        $prefix = substr(bin2hex(random_bytes(8)), 0, 8);
        $secret = bin2hex(random_bytes(28));
        $row = [
            'id'         => Ulid::generate(),
            'tenant_id'  => $tid,
            'name'       => $d['name'] ?? 'Untitled key',
            'prefix'     => $prefix,
            'key_hash'   => Crypto::hashPassword($secret),
            'scopes'     => json_encode($d['scopes'] ?? ['events:write','agent:report']),
            'expires_at' => $d['expires_at'] ?? null,
            'created_by' => Auth::user()['id'] ?? null,
        ];
        DB::insert('api_keys', $row);
        Audit::log('admin.api_key_created', 'api_key', $row['id'], 'success', ['name' => $row['name']]);
        echo json_encode([
            'id'          => $row['id'],
            'name'        => $row['name'],
            'api_key'     => "$prefix.$secret",
            'note'        => 'Save this now. It will not be shown again.',
        ]);
        return;
}

http_response_code(404);
echo json_encode(['error' => 'unknown_action']);
