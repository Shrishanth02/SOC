<?php
declare(strict_types=1);

// _DISABLED_SSE
if (isset($_GET['action']) && $_GET['action'] === 'stream') { http_response_code(204); exit; }
if (!defined("BASE_PATH")) {
    define("BASE_PATH", dirname(__DIR__, 2));
    require BASE_PATH . "/config/bootstrap.php";
}

use Spectranox\Core\{Auth, DB, Tenant, Http\Request};
use Spectranox\Modules\Hunt\HuntEngine;
use Spectranox\Modules\Hunt\Manager as HuntManager;

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

if (!Auth::check() && !Auth::tryApiAuth()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
if (function_exists("session_write_close")) @session_write_close(); // _RELEASE_SESSION_LOCK
$tid = Tenant::require();

$body  = $request->json();
$apiAction = (string)($_GET['action'] ?? $body['action'] ?? '');
$packId    = (string)($request->params['id'] ?? $_GET['id'] ?? $body['id'] ?? '');

// ── Saved-hunt library (Task 11) ──
if ($apiAction === 'packs') {
    echo json_encode(['data' => HuntManager::packs($tid)]);
    return;
}
if ($apiAction === 'save') {
    Auth::require('alert.read');
    $id = HuntManager::save($tid, $body, Auth::user()['id'] ?? null);
    echo json_encode(['ok' => true, 'id' => $id]);
    return;
}
if ($apiAction === 'delete') {
    Auth::require('alert.read');
    echo json_encode(['deleted' => HuntManager::delete($tid, $packId)]);
    return;
}
if ($apiAction === 'run' && $packId !== '') {
    // Load the saved hunt and execute it through the normal dispatch below.
    $hunt = HuntManager::get($tid, $packId);
    if (!$hunt) { http_response_code(404); echo json_encode(['error' => 'hunt_not_found']); return; }
    $qj = json_decode((string)$hunt['query_json'], true) ?: [];
    $body = array_merge($body, $qj);
    HuntManager::recordRun($packId);
}

// KQL-lite hunt: field:value, field:value* (wildcard), and free text. Reads 'q' or 'query'.
$query = (string)($body['q'] ?? $body['query'] ?? $_GET['q'] ?? '');
$limit = max(1, min(1000, (int)($body['limit'] ?? $_GET['limit'] ?? 300)));
$win   = (int)($body['window'] ?? $_GET['window'] ?? 0);

// Advanced hunt modes (Task 8). Default/absent mode keeps the KQL-lite path.
$mode  = (string)($body['mode'] ?? $_GET['mode'] ?? 'kql');
$hours = max(1, min(8760, (int)($body['hours'] ?? $_GET['hours'] ?? ($win > 0 ? $win : 168))));
if ($mode !== 'kql' && $mode !== '') {
    try {
        $result = match ($mode) {
            'sigma'    => HuntEngine::sigmaSearch($tid, (string)($body['rule'] ?? $body['yaml'] ?? $query), $hours, $limit),
            'ioc'      => HuntEngine::iocHunt($tid, (array)($body['values'] ?? array_filter([$query])), $hours, $limit),
            'timeline' => HuntEngine::timeline($tid, (string)($body['type'] ?? 'ip'), (string)($body['value'] ?? $query), $hours, $limit),
            'attack'   => HuntEngine::attackHunt($tid, (string)($body['value'] ?? $query), $hours, $limit),
            'entity'   => HuntEngine::entityHunt($tid, (string)($body['type'] ?? 'ip'), (string)($body['value'] ?? $query), $hours),
            default    => null,
        };
        if ($result === null) { http_response_code(422); echo json_encode(['error' => 'unknown_mode']); return; }
        echo json_encode($result);
    } catch (\Throwable $e) {
        http_response_code(422);
        echo json_encode(['error' => 'hunt_failed', 'message' => $e->getMessage(), 'data' => []]);
    }
    return;
}

// Real column list so we never reference a column that doesn't exist.
$cols = array_column(DB::all("SHOW COLUMNS FROM events"), 'Field');

[$where, $params] = parseHunt($query, $tid, $cols);
if ($win > 0 && in_array('occurred_at', $cols, true)) $where .= " AND occurred_at >= NOW() - INTERVAL $win HOUR";

try {
    $order = in_array('occurred_at', $cols, true) ? 'occurred_at' : 'id';
    $rows = DB::all("SELECT * FROM events WHERE $where ORDER BY $order DESC LIMIT $limit", $params);
    echo json_encode(['query' => $query, 'count' => count($rows), 'data' => $rows]);
} catch (\Throwable $e) {
    http_response_code(500);
    echo json_encode(['error' => 'query_failed', 'message' => $e->getMessage(), 'data' => []]);
}

function parseHunt(string $q, string $tid, array $cols): array
{
    $where = ['tenant_id = :tid']; $params = ['tid' => $tid];
    $q = trim($q);
    if ($q === '') return [implode(' AND ', $where), $params];

    $allowed = array_values(array_intersect(
        ['severity','category','action','src_ip','dst_ip','user_name','host_name','process_name','http_url','outcome','mitre_technique','source','message'],
        $cols
    ));

    if (preg_match_all('/(\w+):("([^"]+)"|(\S+))/', $q, $m, PREG_SET_ORDER)) {
        $pi = 0;
        foreach ($m as $match) {
            $field = strtolower($match[1]);
            $val   = $match[3] !== '' ? $match[3] : $match[4];
            if (!in_array($field, $allowed, true)) continue;
            $key = "p$pi"; $pi++;
            if (str_contains($val, '*')) { $where[] = "`$field` LIKE :$key"; $params[$key] = str_replace('*', '%', $val); }
            else { $where[] = "`$field` = :$key"; $params[$key] = $val; }
        }
        $q = trim(preg_replace('/\w+:("[^"]+"|\S+)/', '', $q));
    }

    if ($q !== '') {
        $ftCols = array_values(array_intersect(['message','http_url','action','src_ip','raw'], $cols));
        if ($ftCols) {
            $clauses = array_map(fn($c) => "`$c` LIKE :ft", $ftCols);
            $where[] = '(' . implode(' OR ', $clauses) . ')';
            $params['ft'] = '%' . $q . '%';
        }
    }
    return [implode(' AND ', $where), $params];
}
