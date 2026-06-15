<?php
declare(strict_types=1);

if (!defined('BASE_PATH')) {
    define('BASE_PATH', dirname(__DIR__, 2));
    require BASE_PATH . '/config/bootstrap.php';
}

use Spectranox\Core\{Auth, DB, Tenant, Crypto, Csrf, Ulid, Audit, Http\Request};

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

if (!Auth::check() && !Auth::tryApiAuth()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
if (function_exists('session_write_close')) @session_write_close();
$tid = Tenant::require();
$isSuper = (Auth::user()['role'] ?? '') === 'super_admin';
$action = $_GET['action'] ?? '';
if (empty($_GET['id']) && !empty($request->params['id'])) $_GET['id'] = $request->params['id'];
$csrfOk = !Auth::user() || Csrf::check($request->header('x-csrf-token'));

switch ($action) {

    case 'switch_tenant': {
        // MSSP client viewer: super_admin selects which client's data to view.
        // '' / 'self' clears back to the operator's own tenant.
        if (!$isSuper) { http_response_code(403); echo json_encode(['error' => 'forbidden']); return; }
        if (!$csrfOk)  { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $body = $request->json() ?: [];
        $target = (string)($body['tenant'] ?? $_GET['tenant'] ?? '');
        if (session_status() !== PHP_SESSION_ACTIVE) @session_start();
        if ($target === '' || $target === 'self') {
            // Explicit operator view — store the home tenant so it's sticky and
            // distinct from "no selection" (which defaults to the first client).
            $_SESSION['active_tenant'] = (string)Auth::homeTenantId();
            $resolved = 'self';
        } else {
            $ok = DB::first("SELECT id, name FROM tenants WHERE id = :i", ['i' => $target]);
            if (!$ok) { http_response_code(404); echo json_encode(['error' => 'tenant_not_found']); return; }
            $_SESSION['active_tenant'] = $ok['id'];
            $resolved = $ok['id'];
        }
        @session_write_close();
        Audit::log('admin.tenant_switched', 'tenant', $resolved ?: 'self', 'success', []);
        echo json_encode(['ok' => true, 'active_tenant' => $resolved]);
        return;
    }

    case 'audit': {
        Auth::require('admin.audit.read');
        // Task 3 — time-range support: window=hours (0/empty = all), or explicit from/to.
        $win  = (int)($_GET['window'] ?? 0);
        $from = trim((string)($_GET['from'] ?? ''));
        $to   = trim((string)($_GET['to'] ?? ''));
        $lim  = max(1, min(2000, (int)($_GET['limit'] ?? 500)));
        $w = '(tenant_id = :t OR tenant_id IS NULL)';
        $p = ['t' => $tid];
        if ($from !== '' && $to !== '') {
            $w .= ' AND occurred_at BETWEEN :from AND :to';
            $p['from'] = $from; $p['to'] = $to;
        } elseif ($win > 0) {
            $w .= ' AND occurred_at >= NOW() - INTERVAL :win HOUR';
            $p['win'] = $win;
        }
        // Alias columns to the names the audit UI template expects (actor/target/
        // outcome/ip/metadata/hmac) so every column renders. Decode meta → object
        // so the detail panel pretty-prints instead of showing an escaped string.
        $rows = DB::all(
            "SELECT id, occurred_at, actor_type,
                    actor_label AS actor, actor_label AS actor_email,
                    action,
                    resource_type AS target_type, resource_id AS target_id,
                    ip_address AS ip,
                    result AS outcome,
                    meta AS metadata,
                    signature AS hmac
               FROM audit_log WHERE $w ORDER BY id DESC LIMIT $lim",
            $p
        );
        foreach ($rows as &$row) {
            if (isset($row['metadata']) && is_string($row['metadata']) && $row['metadata'] !== '') {
                $decoded = json_decode($row['metadata'], true);
                if (json_last_error() === JSON_ERROR_NONE) $row['metadata'] = $decoded;
            }
        }
        unset($row);
        echo json_encode(['data' => $rows]);
        return;
    }

    case 'login_history':
        // Security event auditing UI (Task 1): authentication outcomes + risk.
        Auth::require('admin.audit.read');
        $uid = trim((string)($_GET['user'] ?? ''));
        $w = $isSuper ? '1=1' : '(lh.tenant_id = :t OR lh.tenant_id IS NULL)';
        $p = $isSuper ? [] : ['t' => $tid];
        if ($uid !== '') { $w .= ' AND lh.user_id = :u'; $p['u'] = $uid; }
        $rows = DB::all(
            "SELECT lh.id, lh.occurred_at, lh.username, lh.user_id, lh.ip_address, lh.user_agent,
                    lh.geo_cc, lh.geo_country, lh.risk_score, lh.risk_factors, lh.outcome,
                    u.email AS user_email
               FROM login_history lh
               LEFT JOIN users u ON u.id = lh.user_id
              WHERE $w ORDER BY lh.id DESC LIMIT 500", $p
        );
        echo json_encode(['data' => $rows]);
        return;

    case 'users':
        Auth::require('admin.users');
        // super_admin manages users across every client (with the client name);
        // everyone else is scoped to their own tenant.
        if ((Auth::user()['role'] ?? '') === 'super_admin') {
            echo json_encode(['data' => DB::all("SELECT u.id, u.email, u.username, u.display_name, u.role, u.status, u.mfa_enabled, u.risk_bypass, u.last_login_at, u.tenant_id, t.name AS client FROM users u LEFT JOIN tenants t ON t.id = u.tenant_id ORDER BY t.name, u.created_at DESC")]);
        } else {
            echo json_encode(['data' => DB::all("SELECT id, email, username, display_name, role, status, mfa_enabled, risk_bypass, last_login_at FROM users WHERE tenant_id=:t ORDER BY created_at DESC", ['t' => $tid])]);
        }
        return;

    case 'create_user':
        Auth::require('admin.users');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $d = $request->json();
        if (empty($d['email'])) { http_response_code(400); echo json_encode(['error' => 'missing_email']); return; }
        // super_admin may assign the new user to any client; others create in their own tenant.
        $targetTid = $tid;
        if ((Auth::user()['role'] ?? '') === 'super_admin' && !empty($d['tenant_id'])) {
            if (!DB::value("SELECT id FROM tenants WHERE id=:i", ['i' => (string)$d['tenant_id']])) {
                http_response_code(400); echo json_encode(['error' => 'invalid_tenant']); return;
            }
            $targetTid = (string)$d['tenant_id'];
        }
        if (DB::value("SELECT id FROM users WHERE email=:e AND tenant_id=:t", ['e' => $d['email'], 't' => $targetTid])) {
            http_response_code(409); echo json_encode(['error' => 'email_exists']); return;
        }
        // Admin may set their own password; if omitted, a strong one is generated.
        $given = (string)($d['password'] ?? '');
        if ($given !== '' && strlen($given) < 8) { http_response_code(422); echo json_encode(['error' => 'weak_password', 'reason' => 'Password must be at least 8 characters.']); return; }
        $pw = $given !== '' ? $given : bin2hex(random_bytes(6));
        $row = [
            'id' => Ulid::generate(), 'tenant_id' => $targetTid, 'email' => $d['email'],
            'username' => $d['username'] ?? explode('@', $d['email'])[0],
            'password_hash' => Crypto::hashPassword($pw), 'display_name' => $d['display_name'] ?? null,
            'role' => $d['role'] ?? 'analyst_l1', 'status' => 'active', 'password_set_at' => date('Y-m-d H:i:s'),
        ];
        DB::insert('users', $row);
        Audit::log('admin.user_created', 'user', $row['id'], 'success', ['email' => $row['email'], 'role' => $row['role'], 'pw_set_by_admin' => $given !== '']);
        echo json_encode(['id' => $row['id'], 'email' => $row['email'], 'password' => $pw, 'temporary_password' => $pw, 'generated' => $given === '']);
        return;

    case 'reset_user':
    try {
        Auth::require('admin.users');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $id = $_GET['id'] ?? '';
        if (!$id) { http_response_code(400); echo json_encode(['error' => 'missing_id']); return; }
        $superR = (Auth::user()['role'] ?? '') === 'super_admin';
        $u = $superR ? DB::first("SELECT id, email FROM users WHERE id = :i", ['i' => $id])
                     : DB::first("SELECT id, email FROM users WHERE id = :i AND tenant_id = :t", ['i' => $id, 't' => $tid]);
        if (!$u) { http_response_code(404); echo json_encode(['error' => 'not_found']); return; }
        // Admin may set their own password; if omitted, a strong one is generated.
        $given = (string)(($request->json() ?: [])['password'] ?? '');
        if ($given !== '' && strlen($given) < 8) { http_response_code(422); echo json_encode(['error' => 'weak_password', 'reason' => 'Password must be at least 8 characters.']); return; }
        $pw = $given !== '' ? $given : bin2hex(random_bytes(6));
        DB::update('users', ['password_hash' => Crypto::hashPassword($pw), 'failed_logins' => 0, 'status' => 'active', 'password_set_at' => date('Y-m-d H:i:s')], $superR ? ['id' => $id] : ['id' => $id, 'tenant_id' => $tid]);
        Audit::log('admin.user_password_reset', 'user', $id, 'success', ['email' => $u['email'], 'pw_set_by_admin' => $given !== '']);
        echo json_encode(['id' => $id, 'email' => $u['email'], 'password' => $pw, 'temporary_password' => $pw, 'generated' => $given === '']);
    } catch (\Throwable $e) { http_response_code(500); echo json_encode(['error' => 'reset_exception', 'message' => $e->getMessage()]); }
    return;

    // ─────────── ENABLE / DISABLE USER (new) ───────────
    case 'set_user_status':
        Auth::require('admin.users');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $id = $_GET['id'] ?? '';
        $status = (string)($request->json()['status'] ?? $_GET['status'] ?? '');
        if (!$id || !in_array($status, ['active', 'locked', 'disabled', 'suspended'], true)) { http_response_code(400); echo json_encode(['error' => 'bad_request']); return; }
        if ($id === (Auth::user()['id'] ?? '')) { http_response_code(409); echo json_encode(['error' => 'cannot_modify_self', 'reason' => 'You cannot disable your own account.']); return; }
        $superR = (Auth::user()['role'] ?? '') === 'super_admin';
        $u = $superR ? DB::first("SELECT id, email FROM users WHERE id = :i", ['i' => $id])
                     : DB::first("SELECT id, email FROM users WHERE id = :i AND tenant_id = :t", ['i' => $id, 't' => $tid]);
        if (!$u) { http_response_code(404); echo json_encode(['error' => 'not_found']); return; }
        DB::update('users', ['status' => $status], $superR ? ['id' => $id] : ['id' => $id, 'tenant_id' => $tid]);
        Audit::log('admin.user_status_changed', 'user', $id, 'success', ['status' => $status, 'email' => $u['email']]);
        echo json_encode(['ok' => true, 'status' => $status]);
        return;

    // ─────────── TRUSTED-LOCATION BYPASS (allow remote analyst login) ───────────
    case 'toggle_risk_bypass':
        Auth::require('admin.users');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $id  = $_GET['id'] ?? '';
        $on  = (int)(($request->json()['on'] ?? $_GET['on'] ?? 0)) ? 1 : 0;
        if (!$id) { http_response_code(400); echo json_encode(['error' => 'missing_id']); return; }
        $superR = (Auth::user()['role'] ?? '') === 'super_admin';
        $u = $superR ? DB::first("SELECT id, email FROM users WHERE id = :i", ['i' => $id])
                     : DB::first("SELECT id, email FROM users WHERE id = :i AND tenant_id = :t", ['i' => $id, 't' => $tid]);
        if (!$u) { http_response_code(404); echo json_encode(['error' => 'not_found']); return; }
        DB::update('users', ['risk_bypass' => $on], $superR ? ['id' => $id] : ['id' => $id, 'tenant_id' => $tid]);
        Audit::log('admin.user_risk_bypass', 'user', $id, 'success', ['risk_bypass' => $on, 'email' => $u['email']]);
        echo json_encode(['ok' => true, 'risk_bypass' => $on]);
        return;

    // ─────────── MOVE USER TO A CLIENT (super_admin) ───────────
    case 'move_user':
        Auth::require('admin.users');
        if ((Auth::user()['role'] ?? '') !== 'super_admin') { http_response_code(403); echo json_encode(['error' => 'forbidden']); return; }
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $id = $_GET['id'] ?? '';
        $target = (string)($request->json()['tenant_id'] ?? '');
        if (!$id || !$target) { http_response_code(400); echo json_encode(['error' => 'bad_request']); return; }
        if ($id === (Auth::user()['id'] ?? '')) { http_response_code(409); echo json_encode(['error' => 'cannot_move_self']); return; }
        $u = DB::first("SELECT id, email, role FROM users WHERE id = :i", ['i' => $id]);
        if (!$u) { http_response_code(404); echo json_encode(['error' => 'not_found']); return; }
        if ($u['role'] === 'super_admin') { http_response_code(409); echo json_encode(['error' => 'cannot_move_super_admin']); return; }
        $t = DB::first("SELECT id, name FROM tenants WHERE id = :i", ['i' => $target]);
        if (!$t) { http_response_code(400); echo json_encode(['error' => 'invalid_tenant']); return; }
        if (DB::value("SELECT id FROM users WHERE email = :e AND tenant_id = :t AND id <> :id", ['e' => $u['email'], 't' => $target, 'id' => $id])) {
            http_response_code(409); echo json_encode(['error' => 'email_exists_in_target']); return;
        }
        DB::update('users', ['tenant_id' => $target], ['id' => $id]);
        Audit::log('admin.user_moved', 'user', $id, 'success', ['email' => $u['email'], 'to' => $t['name']]);
        echo json_encode(['ok' => true, 'client' => $t['name']]);
        return;

    case 'get_settings':
        Auth::require('admin.settings');
        $row = DB::first("SELECT name, settings_json FROM tenants WHERE id = :t", ['t' => $tid]);
        $settings = $row && $row['settings_json'] ? (json_decode($row['settings_json'], true) ?: []) : [];
        echo json_encode(['tenant' => $row['name'] ?? '', 'settings' => (object)$settings]);
        return;

    case 'save_settings':
    try {
        Auth::require('admin.settings');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $d = $request->json();
        $settings = $d['settings'] ?? $d;
        if (!is_array($settings)) { http_response_code(400); echo json_encode(['error' => 'invalid_payload']); return; }
        DB::run("UPDATE tenants SET settings_json = :s WHERE id = :t", ['s' => json_encode($settings), 't' => $tid]);
        Audit::log('admin.settings_saved', 'tenant', $tid, 'success', ['keys' => array_keys($settings)]);
        echo json_encode(['saved' => true, 'settings' => (object)$settings]);
    } catch (\Throwable $e) { http_response_code(500); echo json_encode(['error' => 'save_settings_exception', 'message' => $e->getMessage()]); }
    return;

    case 'api_keys':
        Auth::require('admin.api_keys');
        $ft = $isSuper ? trim((string)($_GET['tenant'] ?? '')) : $tid;
        $w = $ft !== '' ? 'WHERE k.tenant_id = :t' : '';
        $p = $ft !== '' ? ['t' => $ft] : [];
        $rows = DB::all(
            "SELECT k.id, k.name, k.prefix, k.scopes, k.last_used_at, k.expires_at, k.revoked_at, k.created_at,
                    k.tenant_id, t.name AS client,
                    CASE WHEN k.key_encrypted IS NOT NULL THEN 1 ELSE 0 END AS revealable
               FROM api_keys k JOIN tenants t ON t.id = k.tenant_id
               $w ORDER BY k.created_at DESC", $p
        );
        $out = ['data' => $rows, 'scope' => $isSuper ? 'all' : 'tenant'];
        if ($isSuper) $out['tenants'] = DB::all("SELECT id, name FROM tenants WHERE status='active' AND id <> :h ORDER BY name", ['h' => (string)Auth::homeTenantId()]);
        echo json_encode($out);
        return;

    case 'create_api_key':
        Auth::require('admin.api_keys');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $d = $request->json();
        $target = ($isSuper && !empty($d['tenant_id'])) ? (string)$d['tenant_id'] : $tid;
        if ($isSuper && !empty($d['tenant_id']) && !DB::value("SELECT id FROM tenants WHERE id=:i", ['i' => $target])) {
            http_response_code(404); echo json_encode(['error' => 'tenant_not_found']); return;
        }
        $prefix = substr(bin2hex(random_bytes(8)), 0, 8);
        $secret = bin2hex(random_bytes(28));
        $fullKey = "$prefix.$secret";
        $row = [
            'id' => Ulid::generate(), 'tenant_id' => $target, 'name' => $d['name'] ?? 'Untitled key',
            'prefix' => $prefix, 'key_hash' => Crypto::hashPassword($secret), 'key_encrypted' => Crypto::encrypt($fullKey),
            'scopes' => json_encode($d['scopes'] ?? ['events:write','agent:report']), 'expires_at' => $d['expires_at'] ?? null,
            'created_by' => Auth::user()['id'] ?? null,
        ];
        $cols = array_column(DB::all("SHOW COLUMNS FROM api_keys"), 'Field');
        $row = array_intersect_key($row, array_flip($cols));
        DB::insert('api_keys', $row);
        Audit::log('admin.api_key_created', 'api_key', $row['id'], 'success', ['name' => $row['name']]);
        echo json_encode(['id' => $row['id'], 'name' => $row['name'], 'key' => $fullKey, 'api_key' => $fullKey]);
        return;

   case 'reveal_api_key':
    try {
        $id = $_GET['id'] ?? '';
        if (!$id) { http_response_code(400); echo json_encode(['error' => 'missing_id']); return; }
        $where = $isSuper ? 'id = :i' : 'id = :i AND tenant_id = :t';
        $params = $isSuper ? ['i' => $id] : ['i' => $id, 't' => $tid];
        $r = DB::first("SELECT id, name, prefix, key_encrypted FROM api_keys WHERE $where", $params);
        if (!$r) { http_response_code(404); echo json_encode(['error' => 'not_found']); return; }
        if (empty($r['key_encrypted'])) { http_response_code(410); echo json_encode(['error' => 'not_revealable', 'reason' => 'Key created before encryption support — delete it and create a new one.']); return; }
        Audit::log('admin.api_key_revealed', 'api_key', $r['id'], 'success', ['name' => $r['name']]);
        echo json_encode(['id' => $r['id'], 'key' => Crypto::decrypt($r['key_encrypted'])]);
    } catch (\Throwable $e) { http_response_code(500); echo json_encode(['error' => 'reveal_exception', 'message' => $e->getMessage()]); }
    return;

    case 'toggle_api_key':
    try {
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $id = $_GET['id'] ?? '';
        if (!$id) { http_response_code(400); echo json_encode(['error' => 'missing_id']); return; }
        $where = $isSuper ? 'id = :i' : 'id = :i AND tenant_id = :t';
        $params = $isSuper ? ['i' => $id] : ['i' => $id, 't' => $tid];
        $r = DB::first("SELECT id, name, revoked_at FROM api_keys WHERE $where", $params);
        if (!$r) { http_response_code(404); echo json_encode(['error' => 'not_found']); return; }
        $newRevokedAt = $r['revoked_at'] ? null : date('Y-m-d H:i:s');
        DB::run("UPDATE api_keys SET revoked_at = :r WHERE id = :i", ['r' => $newRevokedAt, 'i' => $id]);
        Audit::log('admin.api_key_' . ($newRevokedAt ? 'disabled' : 'enabled'), 'api_key', $r['id'], 'success', ['name' => $r['name']]);
        echo json_encode(['id' => $r['id'], 'enabled' => !$newRevokedAt, 'revoked_at' => $newRevokedAt]);
    } catch (\Throwable $e) { http_response_code(500); echo json_encode(['error' => 'toggle_exception', 'message' => $e->getMessage()]); }
    return;

    case 'delete_api_key':
    try {
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $id = $_GET['id'] ?? '';
        if (!$id) { http_response_code(400); echo json_encode(['error' => 'missing_id']); return; }
        $where = $isSuper ? 'id = :i' : 'id = :i AND tenant_id = :t';
        $params = $isSuper ? ['i' => $id] : ['i' => $id, 't' => $tid];
        $n = DB::run("DELETE FROM api_keys WHERE $where", $params)->rowCount();
        if ($n > 0) Audit::log('admin.api_key_deleted', 'api_key', $id, 'success');
        echo json_encode(['deleted' => $n]);
    } catch (\Throwable $e) { http_response_code(500); echo json_encode(['error' => 'delete_exception', 'message' => $e->getMessage()]); }
    return;
}

http_response_code(404);
echo json_encode(['error' => 'unknown_action']);
