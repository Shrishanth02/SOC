<?php
declare(strict_types=1);

if (!defined("BASE_PATH")) {
    define("BASE_PATH", dirname(__DIR__, 2));
    require BASE_PATH . "/config/bootstrap.php";
}

use Spectranox\Core\{Auth, Tenant, OpenSearch, Http\Request};
use Spectranox\Modules\Search\SearchService;

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

if (!Auth::check() && !Auth::tryApiAuth()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
if (function_exists("session_write_close")) @session_write_close();
Auth::require('alert.read');
$tid = Tenant::require();
$action = $_GET['action'] ?? 'query';

switch ($action) {
    case 'status':
        echo json_encode([
            'driver'        => SearchService::driver(),
            'opensearch'    => OpenSearch::enabled(),
            'events_index'  => SearchService::eventsIndex(),
            'note'          => OpenSearch::enabled() ? 'OpenSearch active' : 'MySQL fallback (set SEARCH_DRIVER=opensearch — Requires VPS/Container Infrastructure)',
        ]);
        return;

    case 'query':
        $body = $request->json() ?: [];
        $filters = [
            'tenant_id'   => $tid,
            'q'           => $body['q'] ?? ($_GET['q'] ?? ''),
            'severity'    => $body['severity'] ?? ($_GET['severity'] ?? ''),
            'category'    => $body['category'] ?? ($_GET['category'] ?? ''),
            'src_ip'      => $body['src_ip'] ?? '',
            'user_name'   => $body['user_name'] ?? '',
            'from'        => $body['from'] ?? '',
            'to'          => $body['to'] ?? '',
            'size'        => (int)($body['size'] ?? $_GET['size'] ?? 100),
            'from_offset' => (int)($body['from_offset'] ?? 0),
        ];
        echo json_encode(SearchService::searchEvents($filters));
        return;
}

http_response_code(404);
echo json_encode(['error' => 'unknown_action']);
