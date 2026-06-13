<?php
declare(strict_types=1);

if (!defined("BASE_PATH")) {
    define("BASE_PATH", dirname(__DIR__, 2));
    require BASE_PATH . "/config/bootstrap.php";
}

use Spectranox\Core\{Auth, DB, Tenant, Ulid, Csrf, Sigma, Audit, Http\Request};
use Spectranox\Modules\Detection\{RuleTester, PerformanceScorer, Coverage, DependencyManager, Owasp, OwaspApi};

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

if (!Auth::check() && !Auth::tryApiAuth()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
if (function_exists("session_write_close")) @session_write_close(); // _RELEASE_SESSION_LOCK
$tid = Tenant::require();
$action = $_GET['action'] ?? 'list';
$id = $request->params['id'] ?? null;
$csrfOk = !Auth::user() || Csrf::check($request->header('x-csrf-token'));

// Snapshot the current rule body into detection_versions (Task 2 versioning).
$snapshotVersion = function (string $detId, ?string $note) use ($tid): void {
    $cur = DB::first("SELECT id, tenant_id, version, title, severity, status, rule_yaml, author FROM detections WHERE id = :i", ['i' => $detId]);
    if (!$cur) return;
    try {
        DB::insert('detection_versions', [
            'id'           => Ulid::generate(),
            'detection_id' => $cur['id'],
            'tenant_id'    => $cur['tenant_id'],
            'version'      => (int)$cur['version'],
            'title'        => $cur['title'],
            'severity'     => $cur['severity'],
            'status'       => $cur['status'],
            'rule_yaml'    => $cur['rule_yaml'],
            'change_note'  => $note !== null ? substr($note, 0, 512) : null,
            'author'       => Auth::user()['email'] ?? $cur['author'] ?? null,
        ]);
    } catch (\Throwable $e) { /* versions table absent on unmigrated installs */ }
};

switch ($action) {
    case 'list':
        Auth::require('detection.read');
        // Tolerate installs without migration 0002 (perf_score/test_status).
        try {
            $rows = DB::all("SELECT id, sigma_id, title, severity, status, category, mitre_tactics, mitre_techniques, hit_count, last_hit_at, fp_rate, perf_score, test_status,
                                    detection_layer, quality_score, fatigue_score, alerts_30d, version, updated_at
                             FROM detections WHERE tenant_id IS NULL OR tenant_id=:t
                             ORDER BY status='production' DESC, hit_count DESC LIMIT 500", ['t' => $tid]);
        } catch (\Throwable $e) {
            $rows = DB::all("SELECT id, sigma_id, title, severity, status, category, mitre_tactics, mitre_techniques, hit_count, last_hit_at, fp_rate, version, updated_at
                             FROM detections WHERE tenant_id IS NULL OR tenant_id=:t
                             ORDER BY status='production' DESC, hit_count DESC LIMIT 500", ['t' => $tid]);
        }
        echo json_encode(['data' => $rows]);
        return;

    case 'versions':
        Auth::require('detection.read');
        $rows = DB::all("SELECT id, version, title, severity, status, change_note, author, created_at
                           FROM detection_versions WHERE detection_id = :i ORDER BY version DESC", ['i' => $id]);
        echo json_encode(['data' => $rows]);
        return;

    case 'simulations':
        Auth::require('detection.read');
        $rows = DB::all("SELECT id, event_id, severity, entities, matched_at
                           FROM detection_simulations WHERE detection_id = :i AND tenant_id = :t
                          ORDER BY matched_at DESC LIMIT 200", ['i' => $id, 't' => $tid]);
        $count = (int)DB::value("SELECT COUNT(*) FROM detection_simulations WHERE detection_id = :i AND tenant_id = :t", ['i' => $id, 't' => $tid]);
        echo json_encode(['total' => $count, 'data' => $rows]);
        return;

    case 'coverage':
        Auth::require('detection.read');
        $statuses = isset($_GET['include_shadow']) && $_GET['include_shadow'] === '1'
            ? ['production', 'shadow'] : ['production'];
        echo json_encode(Coverage::matrix($tid, $statuses));
        return;

    case 'owasp':            // OWASP Top 10 (2021) coverage matrix (Task 2)
        Auth::require('detection.read');
        echo json_encode(Owasp::coverage($tid));
        return;

    case 'owasp_api':        // OWASP API Security Top 10 (2023) coverage matrix (Task 3)
        Auth::require('detection.read');
        echo json_encode(OwaspApi::coverage($tid));
        return;

    case 'performance':
        Auth::require('detection.read');
        try {
            $rows = DB::all("SELECT id, sigma_id, title, severity, status, hit_count, fp_rate, perf_score, avg_eval_us, eval_samples, test_status, last_tested_at
                               FROM detections WHERE (tenant_id IS NULL OR tenant_id=:t)
                              ORDER BY perf_score IS NULL, perf_score ASC LIMIT 500", ['t' => $tid]);
        } catch (\Throwable $e) {
            http_response_code(409); echo json_encode(['error' => 'migration_required', 'detail' => 'Run migration 0002']); return;
        }
        echo json_encode(['data' => $rows]);
        return;

    case 'recompute_perf':
        Auth::require('detection.write');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $n = PerformanceScorer::recomputeAll($tid);
        Audit::log('detection.perf_recomputed', 'detection', null, 'success', ['rules' => $n]);
        echo json_encode(['ok' => true, 'recomputed' => $n]);
        return;

    case 'delete':
        Auth::require('detection.write');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        if (!$id)     { http_response_code(400); echo json_encode(['error' => 'missing_id']); return; }
        $isSuper = (Auth::user()['role'] ?? '') === 'super_admin';
        // Tenant rules: scoped to the caller's tenant. GLOBAL/built-in rules
        // (tenant_id NULL) may only be deleted by super_admin.
        $target = DB::first("SELECT id, tenant_id, title FROM detections WHERE id = :i", ['i' => $id]);
        if (!$target) { http_response_code(404); echo json_encode(['error' => 'not_found']); return; }
        $ownsIt = ($target['tenant_id'] === $tid) || ($target['tenant_id'] === null && $isSuper);
        if (!$ownsIt) { http_response_code(403); echo json_encode(['error' => 'forbidden']); return; }
        // Snapshot for the audit trail, then remove the rule + its child rows.
        $snapshotVersion((string)$id, 'deleted');
        foreach (['detection_tests', 'detection_simulations', 'detection_versions'] as $child) {
            try { DB::run("DELETE FROM `$child` WHERE detection_id = :i", ['i' => $id]); } catch (\Throwable $e) {}
        }
        // Preserve historical alerts; just unlink the (now-deleted) rule.
        try { DB::run("UPDATE alerts SET detection_id = NULL WHERE detection_id = :i", ['i' => $id]); } catch (\Throwable $e) {}
        $n = DB::run("DELETE FROM detections WHERE id = :i", ['i' => $id])->rowCount();
        Audit::log('detection.deleted', 'detection', (string)$id, 'success', ['title' => $target['title'], 'global' => $target['tenant_id'] === null]);
        echo json_encode(['deleted' => $n > 0]);
        return;

    case 'tests':
        Auth::require('detection.read');
        if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'GET') {
            echo json_encode(['data' => RuleTester::listCases((string)$id)]);
            return;
        }
        // POST = create a stored regression case
        Auth::require('detection.write');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $d = $request->json();
        $sample = $d['sample_event'] ?? [];
        if (!is_array($sample) || !$sample) { http_response_code(422); echo json_encode(['error' => 'sample_event_required']); return; }
        $newId = RuleTester::createCase((string)$id, $tid, (string)($d['name'] ?? 'case'), $sample, (bool)($d['expect_match'] ?? true), Auth::user()['id'] ?? null);
        Audit::log('detection.test_created', 'detection', (string)$id, 'success');
        echo json_encode(['ok' => true, 'id' => $newId]);
        return;

    case 'delete_test':
        Auth::require('detection.write');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $testId = (string)($_GET['test'] ?? $request->json()['test_id'] ?? '');
        if ($testId === '') { http_response_code(422); echo json_encode(['error' => 'test_id_required']); return; }
        echo json_encode(['deleted' => RuleTester::deleteCase($testId, (string)$id)]);
        return;

    case 'run_tests':
        Auth::require('detection.write');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        echo json_encode(RuleTester::runAll((string)$id));
        return;

    case 'set_dependencies':
        Auth::require('detection.write');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $deps = array_values(array_filter((array)($request->json()['depends_on'] ?? []), 'is_string'));
        $v = DependencyManager::validate((string)$id, $deps, $tid);
        if (!$v['ok']) { http_response_code(422); echo json_encode(['error' => 'invalid_dependencies', 'detail' => $v['errors']]); return; }
        DB::update('detections', ['depends_on' => json_encode($deps)], ['id' => $id, 'tenant_id' => $tid]);
        Audit::log('detection.dependencies_set', 'detection', (string)$id, 'success', ['depends_on' => $deps]);
        echo json_encode(['ok' => true, 'depends_on' => $deps]);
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
        if (!empty($d['depends_on']) && is_array($d['depends_on'])) {
            $row['depends_on'] = json_encode(array_values(array_filter($d['depends_on'], 'is_string')));
        }
        // Drop Task 2 columns if the table predates migration 0002.
        try { $cols = array_column(DB::all("SHOW COLUMNS FROM detections"), 'Field'); $row = array_intersect_key($row, array_flip($cols)); } catch (\Throwable $e) {}
        DB::insert('detections', $row);
        $snapshotVersion($row['id'], 'initial version');
        Audit::log('detection.created', 'detection', $row['id'], 'success', ['title' => $row['title']]);
        echo json_encode($row);
        return;

    case 'update':
        Auth::require('detection.write');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $d = $request->json();
        // Snapshot the prior version before mutating (Task 2 versioning).
        $snapshotVersion((string)$id, $d['change_note'] ?? null);
        $changes = ['rule_yaml' => (string)$d['rule_yaml'], 'updated_at' => date('Y-m-d H:i:s')];
        if (isset($d['status'])) $changes['status'] = (string)$d['status'];
        try { $parsed = Sigma::parseYaml($changes['rule_yaml']); $changes['rule_compiled'] = json_encode($parsed); $changes['title'] = (string)($parsed['title'] ?? 'Untitled'); }
        catch (\Throwable $e) { http_response_code(422); echo json_encode(['error' => 'bad_yaml']); return; }
        // Editing a rule resets its test status until re-validated.
        try { $changes['test_status'] = 'untested'; DB::run("UPDATE detections SET version = version + 1 WHERE id = :i AND tenant_id = :t", ['i' => $id, 't' => $tid]); }
        catch (\Throwable $e) { unset($changes['test_status']); }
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
