<?php
declare(strict_types=1);

// Client (tenant) onboarding + lifecycle — self-contained, super_admin only.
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

if ((Auth::user()['role'] ?? '') !== 'super_admin') {
    http_response_code(403); echo json_encode(['error' => 'forbidden', 'reason' => 'Only super_admin can manage clients']); return;
}
$csrfOk = !Auth::user() || Csrf::check($request->header('x-csrf-token'));
$action = $_GET['action'] ?? 'create';

if ($action === 'create') {
    if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
    $d = $request->json();
    $name = trim((string)($d['name'] ?? ''));
    if ($name === '') { http_response_code(400); echo json_encode(['error' => 'missing_name']); return; }
    $tier = in_array(($d['tier'] ?? 'enterprise'), ['free','pro','enterprise'], true) ? $d['tier'] : 'enterprise';

    $base = trim(preg_replace('/[^a-z0-9]+/', '-', strtolower($name)), '-') ?: 'client';
    $slug = $base; $n = 1;
    while (DB::value("SELECT id FROM tenants WHERE slug = :s", ['s' => $slug])) { $slug = $base . '-' . (++$n); }

    try {
        $tenantId = Ulid::generate();
        DB::insert('tenants', ['id' => $tenantId, 'slug' => $slug, 'name' => $name, 'tier' => $tier, 'status' => 'active']);

        $prefix = substr(bin2hex(random_bytes(8)), 0, 8);
        $secret = bin2hex(random_bytes(28));
        $fullKey = "$prefix.$secret";
        $keyRow = [
            'id' => Ulid::generate(), 'tenant_id' => $tenantId, 'name' => $name . ' — Sensor Key',
            'prefix' => $prefix, 'key_hash' => Crypto::hashPassword($secret), 'key_encrypted' => Crypto::encrypt($fullKey),
            'scopes' => json_encode(['events:write', 'agent:report']), 'created_by' => Auth::user()['id'] ?? null,
        ];
        $cols = array_column(DB::all("SHOW COLUMNS FROM api_keys"), 'Field');
        $keyRow = array_intersect_key($keyRow, array_flip($cols));
        DB::insert('api_keys', $keyRow);

        Audit::log('admin.client_created', 'tenant', $tenantId, 'success', ['name' => $name, 'slug' => $slug]);
        echo json_encode([
            'id' => $tenantId, 'name' => $name, 'slug' => $slug, 'tier' => $tier,
            'api_key' => $fullKey, 'snippet' => "'api_key' => '$fullKey',",
            'note' => 'Store this key now — the secret is shown only once. Put it in the client spectranox_sensor.php.',
        ]);
    } catch (\Throwable $e) {
        http_response_code(500); echo json_encode(['error' => 'create_failed', 'message' => $e->getMessage()]);
    }
    return;
}

if ($action === 'delete') {
    if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
    $id = (string)($_GET['id'] ?? ($request->json()['id'] ?? ''));
    if ($id === '') { http_response_code(400); echo json_encode(['error' => 'missing_id']); return; }
    if ($id === Tenant::current()) { http_response_code(409); echo json_encode(['error' => 'cannot_delete_self', 'reason' => 'You cannot delete the client you are currently signed in under.']); return; }
    $t = DB::first("SELECT id, name FROM tenants WHERE id = :i", ['i' => $id]);
    if (!$t) { http_response_code(404); echo json_encode(['error' => 'not_found']); return; }

    try {
        DB::transaction(function ($pdo) use ($id) {
            // case children (reference case_id, not tenant_id)
            foreach (['case_notes' => 'cn', 'case_evidence' => 'ce', 'case_alerts' => 'ca'] as $tbl => $al) {
                try { $st = $pdo->prepare("DELETE $al FROM `$tbl` $al JOIN cases c ON c.id = $al.case_id WHERE c.tenant_id = ?"); $st->execute([$id]); } catch (\Throwable $e) {}
            }
            // tenant-scoped tables
            foreach (['events','alerts','cases','api_keys','assets','iocs','detections','audit_log','users','notification_channels','playbooks'] as $tbl) {
                try { $pdo->prepare("DELETE FROM `$tbl` WHERE tenant_id = ?")->execute([$id]); } catch (\Throwable $e) {}
            }
            $pdo->prepare("DELETE FROM tenants WHERE id = ?")->execute([$id]);
        });
        Audit::log('admin.client_deleted', 'tenant', $id, 'success', ['name' => $t['name']]);
        echo json_encode(['deleted' => 1, 'name' => $t['name']]);
    } catch (\Throwable $e) {
        http_response_code(500); echo json_encode(['error' => 'delete_failed', 'message' => $e->getMessage()]);
    }
    return;
}

http_response_code(404);
echo json_encode(['error' => 'unknown_action']);
