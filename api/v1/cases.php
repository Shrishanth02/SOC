<?php
declare(strict_types=1);

if (!defined("BASE_PATH")) {
    define("BASE_PATH", dirname(__DIR__, 2));
    require BASE_PATH . "/config/bootstrap.php";
}

use Spectranox\Core\{Auth, Tenant, DB, Http\Request, Csrf};
use Spectranox\Modules\Cases\Manager as CaseManager;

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
        echo json_encode([
            'data'    => CaseManager::list($tid, [
                'status'   => $_GET['status']   ?? null,
                'severity' => $_GET['severity'] ?? null,
                'assignee' => $_GET['assignee'] ?? null,
            ]),
            'metrics' => CaseManager::metrics($tid),
        ]);
        return;

    case 'show':
        $c = CaseManager::find($tid, (string)$id);
        if (!$c) { http_response_code(404); echo json_encode(['error' => 'not_found']); return; }
        echo json_encode($c);
        return;

    case 'create':
        Auth::require('case.create');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $d = $request->json();
        // "Create case from alert" — the Alerts UI posts {from_alert: <id>}; derive
        // the case title/severity from that alert and link it.
        if (!empty($d['from_alert'])) {
            $al = DB::first("SELECT id, title, severity FROM alerts WHERE id = :a AND tenant_id = :t", ['a' => $d['from_alert'], 't' => $tid]);
            if ($al) {
                $d['title']     = $d['title']     ?? ('Case: ' . $al['title']);
                $d['severity']  = $d['severity']  ?? $al['severity'];
                $d['alert_ids'] = $d['alert_ids'] ?? [$al['id']];
            } else {
                http_response_code(404); echo json_encode(['error' => 'alert_not_found']); return;
            }
        }
        if (empty($d['title'])) { http_response_code(400); echo json_encode(['error' => 'title_required']); return; }
        $c = CaseManager::create($tid, $d);
        echo json_encode($c);
        return;

    case 'update':
        Auth::require('case.update');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $ok = CaseManager::update($tid, (string)$id, $request->json());
        echo json_encode(['ok' => $ok]);
        return;

    case 'add_note':
        Auth::require('case.update');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $d = $request->json();
        $nid = CaseManager::addNote($tid, (string)$id, Auth::user()['id'] ?? '', (string)($d['body'] ?? ''), (string)($d['visibility'] ?? 'internal'));
        echo json_encode(['note_id' => $nid]);
        return;

    case 'add_evidence':
        Auth::require('case.update');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        if (empty($_FILES['file'])) { http_response_code(400); echo json_encode(['error' => 'no_file']); return; }
        $eid = CaseManager::addEvidence($tid, (string)$id, Auth::user()['id'] ?? '', $_FILES['file']);
        echo json_encode(['evidence_id' => $eid]);
        return;

    case 'attach_alert':
        Auth::require('case.update');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $aid = $request->json()['alert_id'] ?? '';
        $ok = CaseManager::attachAlert($tid, (string)$id, (string)$aid);
        echo json_encode(['ok' => $ok]);
        return;

    // ---------- Task 10: timeline, ATT&CK mapping, linking ----------
    case 'timeline':
        echo json_encode(['data' => CaseManager::timeline($tid, (string)$id)]);
        return;

    case 'attack':
        echo json_encode(['data' => CaseManager::attackMapping($tid, (string)$id)]);
        return;

    case 'links':
        echo json_encode(['data' => CaseManager::links($tid, (string)$id)]);
        return;

    case 'link':
        Auth::require('case.update');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $d = $request->json();
        $ok = CaseManager::linkCase($tid, (string)$id, (string)($d['linked_case_id'] ?? ''), (string)($d['relation'] ?? 'related'), $d['note'] ?? null);
        echo json_encode(['ok' => $ok]);
        return;

    case 'unlink':
        Auth::require('case.update');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $ok = CaseManager::unlinkCase($tid, (string)$id, (string)($request->json()['linked_case_id'] ?? ''));
        echo json_encode(['ok' => $ok]);
        return;
}

http_response_code(404);
echo json_encode(['error' => 'unknown_action']);
