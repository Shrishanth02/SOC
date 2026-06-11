<?php
declare(strict_types=1);

if (!defined("BASE_PATH")) {
    define("BASE_PATH", dirname(__DIR__, 2));
    require BASE_PATH . "/config/bootstrap.php";
}

use Spectranox\Core\{Auth, DB, Tenant, Csrf, Audit, Http\Request};
use Spectranox\Modules\IOC\Matcher;

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

if (!Auth::check() && !Auth::tryApiAuth()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
if (function_exists("session_write_close")) @session_write_close(); // _RELEASE_SESSION_LOCK
$tid = Tenant::require();
$action = $_GET['action'] ?? 'list';
$id = $request->params['id'] ?? null;
$csrfOk = !Auth::user() || Csrf::check($request->header('x-csrf-token'));

switch ($action) {
    case 'list':
        $q = $_GET['q'] ?? '';
        $kind = $_GET['kind'] ?? '';
        $w = ['(tenant_id IS NULL OR tenant_id = :t)']; $p = ['t' => $tid];
        if ($kind) { $w[] = 'kind = :k'; $p['k'] = $kind; }
        if ($q)    { $w[] = 'value LIKE :q'; $p['q'] = '%' . $q . '%'; }
        $rows = DB::all("SELECT id, kind, value, source, severity, confidence, hit_count, last_hit_at, enabled, expires_at FROM iocs WHERE " . implode(' AND ', $w) . " ORDER BY last_hit_at DESC, created_at DESC LIMIT 500", $p);
        echo json_encode(['data' => $rows]);
        return;

    case 'create':
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $d = $request->json();
        $iid = Matcher::add($tid, $d);
        Audit::log('ioc.created', 'ioc', $iid, 'success', ['kind' => $d['kind'] ?? null]);
        echo json_encode(['id' => $iid]);
        return;

    case 'bulk':
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $d = $request->json();
        $n = Matcher::bulkImport($tid, $d['iocs'] ?? [], $d['source'] ?? 'bulk_import');
        Audit::log('ioc.bulk_imported', 'ioc', null, 'success', ['count' => $n]);
        echo json_encode(['imported' => $n]);
        return;

    case 'delete':
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $n = DB::delete('iocs', ['id' => $id, 'tenant_id' => $tid]);
        Audit::log('ioc.deleted', 'ioc', (string)$id, 'success');
        echo json_encode(['deleted' => $n]);
        return;
}

http_response_code(404);
echo json_encode(['error' => 'unknown_action']);
