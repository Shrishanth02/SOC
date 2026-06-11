<?php
declare(strict_types=1);

if (!defined("BASE_PATH")) {
    define("BASE_PATH", dirname(__DIR__, 2));
    require BASE_PATH . "/config/bootstrap.php";
}

use Spectranox\Core\{Auth, DB, Tenant, Ulid, Csrf, Sigma, Audit, Http\Request};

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
        Auth::require('detection.read');
        $rows = DB::all("SELECT id, sigma_id, title, severity, status, category, mitre_tactics, mitre_techniques, hit_count, last_hit_at, fp_rate, version, updated_at
                         FROM detections WHERE tenant_id IS NULL OR tenant_id=:t
                         ORDER BY status='production' DESC, hit_count DESC LIMIT 500", ['t' => $tid]);
        echo json_encode(['data' => $rows]);
        return;

    case 'show':
        Auth::require('detection.read');
        $row = DB::first("SELECT * FROM detections WHERE id=:i AND (tenant_id IS NULL OR tenant_id=:t)", ['i' => $id, 't' => $tid]);
        if (!$row) { http_response_code(404); echo json_encode(['error' => 'not_found']); return; }
        echo json_encode($row);
        return;

    case 'create':
        Auth::require('detection.write');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $d = $request->json();
        try { $parsed = Sigma::parseYaml((string)($d['rule_yaml'] ?? '')); }
        catch (\Throwable $e) { http_response_code(422); echo json_encode(['error' => 'bad_yaml', 'detail' => $e->getMessage()]); return; }
        $row = [
            'id'              => Ulid::generate(),
            'tenant_id'       => $tid,
            'sigma_id'        => $parsed['id']    ?? null,
            'title'           => substr((string)($parsed['title'] ?? 'Untitled'), 0, 255),
            'description'     => $parsed['description'] ?? null,
            'author'          => $parsed['author']     ?? (Auth::user()['email'] ?? null),
            'severity'        => strtoupper((string)($parsed['level'] ?? $d['severity'] ?? 'MEDIUM')),
            'status'          => (string)($d['status'] ?? 'draft'),
            'category'        => $parsed['logsource']['category'] ?? null,
            'mitre_tactics'   => json_encode(array_values(array_filter(array_map(fn($t) => is_string($t) && str_starts_with($t,'attack.') ? substr($t,7) : null, (array)($parsed['tags'] ?? [])), fn($v) => $v && !preg_match('/^t\d+/i', $v)))),
            'mitre_techniques'=> json_encode(array_values(array_filter(array_map(fn($t) => is_string($t) && preg_match('/^attack\.(t\d+(\.\d+)?)$/i', $t, $m) ? strtoupper($m[1]) : null, (array)($parsed['tags'] ?? []))))),
            'log_source'      => $parsed['logsource']['category'] ?? null,
            'rule_yaml'       => (string)$d['rule_yaml'],
            'rule_compiled'   => json_encode($parsed),
            'created_by'      => Auth::user()['id'] ?? null,
        ];
        DB::insert('detections', $row);
        Audit::log('detection.created', 'detection', $row['id'], 'success', ['title' => $row['title']]);
        echo json_encode($row);
        return;

    case 'update':
        Auth::require('detection.write');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $d = $request->json();
        $changes = ['rule_yaml' => (string)$d['rule_yaml'], 'updated_at' => date('Y-m-d H:i:s')];
        if (isset($d['status'])) $changes['status'] = (string)$d['status'];
        try { $parsed = Sigma::parseYaml($changes['rule_yaml']); $changes['rule_compiled'] = json_encode($parsed); $changes['title'] = (string)($parsed['title'] ?? 'Untitled'); }
        catch (\Throwable $e) { http_response_code(422); echo json_encode(['error' => 'bad_yaml']); return; }
        DB::update('detections', $changes, ['id' => $id, 'tenant_id' => $tid]);
        Audit::log('detection.updated', 'detection', (string)$id, 'success');
        echo json_encode(['ok' => true]);
        return;

    case 'test':
        Auth::require('detection.write');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $row = DB::first("SELECT * FROM detections WHERE id=:i AND (tenant_id IS NULL OR tenant_id=:t)", ['i' => $id, 't' => $tid]);
        if (!$row) { http_response_code(404); echo json_encode(['error' => 'not_found']); return; }
        $parsed = Sigma::parseYaml((string)$row['rule_yaml']);
        $matcher = Sigma::compile($parsed);
        $hours = (int)($_GET['hours'] ?? 24);
        $events = DB::all("SELECT * FROM events WHERE tenant_id=:t AND occurred_at >= NOW() - INTERVAL :h HOUR ORDER BY occurred_at DESC LIMIT 5000", ['t' => $tid, 'h' => $hours]);
        $hits = [];
        foreach ($events as $e) {
            if (Sigma::logsourceMatches($parsed, $e) && $matcher($e)) $hits[] = $e;
            if (count($hits) >= 50) break;
        }
        echo json_encode(['evaluated' => count($events), 'hits' => count($hits), 'sample' => $hits]);
        return;

    case 'promote':
        Auth::require('detection.write');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        DB::update('detections', ['status' => 'production'], ['id' => $id, 'tenant_id' => $tid]);
        Audit::log('detection.promoted', 'detection', (string)$id, 'success');
        echo json_encode(['ok' => true]);
        return;
}

http_response_code(404);
echo json_encode(['error' => 'unknown_action']);
