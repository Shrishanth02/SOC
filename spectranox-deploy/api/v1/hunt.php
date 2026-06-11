<?php
declare(strict_types=1);

use Spectranox\Core\{Auth, DB, Tenant, Http\Request};

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

if (!Auth::check() && !Auth::tryApiAuth()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
$tid = Tenant::require();
$action = $_GET['action'] ?? 'query';

if ($action === 'stream') {
    // Server-Sent Events stream of new events
    header('Content-Type: text/event-stream');
    header('Cache-Control: no-cache');
    header('X-Accel-Buffering: no');
    @set_time_limit(0);
    $lastId = (int)($_GET['last_id'] ?? 0);
    $deadline = time() + 50;
    while (time() < $deadline) {
        $rows = DB::all("SELECT id, occurred_at, severity, category, action, src_ip, host_name, user_name, message FROM events WHERE tenant_id=:t AND id > :i ORDER BY id ASC LIMIT 50", ['t' => $tid, 'i' => $lastId]);
        foreach ($rows as $r) {
            $lastId = (int)$r['id'];
            echo "id: {$r['id']}\n";
            echo "data: " . json_encode($r) . "\n\n";
            @ob_flush(); @flush();
        }
        usleep(1_000_000);
    }
    return;
}

// KQL-lite hunt query parser
// Supported: field:value, field:"quoted", "free text", AND/OR/NOT, ()
$query = (string)($request->json()['query'] ?? $_GET['q'] ?? '');
$limit = max(1, min(1000, (int)($_GET['limit'] ?? 200)));

[$where, $params] = parseHunt($query, $tid);
$sql = "SELECT id, occurred_at, severity, category, action, src_ip, dst_ip, user_name, host_name, process_name, http_url, message
        FROM events WHERE $where ORDER BY occurred_at DESC LIMIT $limit";
$rows = DB::all($sql, $params);
echo json_encode(['query' => $query, 'count' => count($rows), 'data' => $rows]);

function parseHunt(string $q, string $tid): array
{
    $where = ['tenant_id = :tid']; $params = ['tid' => $tid];
    $q = trim($q);
    if ($q === '') return [implode(' AND ', $where), $params];

    if (preg_match_all('/(\w+):("([^"]+)"|(\S+))/', $q, $m, PREG_SET_ORDER)) {
        $pi = 0;
        foreach ($m as $match) {
            $field = $match[1];
            $val   = $match[3] !== '' ? $match[3] : $match[4];
            if (!in_array($field, ['severity','category','action','src_ip','dst_ip','user_name','host_name','process_name','http_url','file_hash_sha256','outcome'], true)) continue;
            $key = "p$pi"; $pi++;
            if (str_contains($val, '*')) {
                $where[] = "$field LIKE :$key";
                $params[$key] = str_replace('*', '%', $val);
            } else {
                $where[] = "$field = :$key";
                $params[$key] = $val;
            }
        }
        $q = trim(preg_replace('/\w+:("[^"]+"|\S+)/', '', $q));
    }
    if ($q !== '') {
        $where[] = "(message LIKE :ft OR http_url LIKE :ft OR command_line LIKE :ft OR raw LIKE :ft)";
        $params['ft'] = '%' . $q . '%';
    }
    return [implode(' AND ', $where), $params];
}
