<?php
declare(strict_types=1);

if (!defined("BASE_PATH")) {
    define("BASE_PATH", dirname(__DIR__, 2));
    require BASE_PATH . "/config/bootstrap.php";
}

use Spectranox\Core\{Auth, Tenant, Http\Request};
use Spectranox\Modules\Compliance\{Frameworks, ReportEngine};

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

if (!Auth::check() && !Auth::tryApiAuth()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
if (function_exists("session_write_close")) @session_write_close();
Auth::require('admin.audit.read');
$tid = Tenant::require();
$action = $_GET['action'] ?? 'frameworks';

switch ($action) {
    case 'frameworks':
        $out = [];
        foreach (Frameworks::list() as $fw) {
            $out[] = ['framework' => $fw, 'controls' => count(Frameworks::controls($fw))];
        }
        echo json_encode(['frameworks' => $out]);
        return;

    case 'report':
        $fw = (string)($_GET['framework'] ?? 'ISO 27001');
        if (!in_array($fw, Frameworks::list(), true)) { http_response_code(422); echo json_encode(['error' => 'unknown_framework', 'available' => Frameworks::list()]); return; }
        echo json_encode(ReportEngine::report($fw, $tid));
        return;

    case 'summary':
        // Coverage across all frameworks (for the compliance dashboard).
        $out = [];
        foreach (Frameworks::list() as $fw) {
            $r = ReportEngine::report($fw, $tid);
            $out[] = ['framework' => $fw, 'coverage' => $r['coverage'], 'controls' => count($r['controls'])];
        }
        echo json_encode(['data' => $out]);
        return;
}

http_response_code(404);
echo json_encode(['error' => 'unknown_action']);
