<?php
declare(strict_types=1);

if (!defined("BASE_PATH")) {
    define("BASE_PATH", dirname(__DIR__, 2));
    require BASE_PATH . "/config/bootstrap.php";
}

use Spectranox\Core\{Auth, DB, Tenant, RateLimit, Http\Request, Logger};
use Spectranox\Modules\Assets\Manager as AssetManager;
use Spectranox\Modules\EDR\CommandQueue;
use Spectranox\Modules\Detection\Engine as DetectionEngine;

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

if (!Auth::tryApiAuth() || !Auth::apiKey()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
if (function_exists("session_write_close")) @session_write_close(); // _RELEASE_SESSION_LOCK
$tid = Tenant::require();
$action = $_GET['action'] ?? '';

$payload = $request->json();
$assetId = $payload['asset_id'] ?? null;

switch ($action) {
    case 'register':
        $aid = AssetManager::upsertFromHeartbeat($tid, $payload);
        echo json_encode(['asset_id' => $aid]);
        return;

    case 'heartbeat':
        if (!$assetId) {
            $assetId = AssetManager::upsertFromHeartbeat($tid, $payload);
        } else {
            DB::run("UPDATE assets SET last_seen=NOW(), agent_status=IF(agent_status='isolated','isolated','online') WHERE id=:i AND tenant_id=:t", ['i' => $assetId, 't' => $tid]);
        }
        $cmds = CommandQueue::poll($tid, $assetId);
        echo json_encode(['asset_id' => $assetId, 'commands' => $cmds, 'server_time' => date('c')]);
        return;

    case 'telemetry':
        $events = $payload['events'] ?? [];
        $engine = new DetectionEngine();
        $accepted = 0; $alerts = 0;
        foreach ($events as $ev) {
            try {
                $ev['source'] = 'endpoint_agent';
                $row = (require __DIR__ . '/_normalize.php')($ev, $tid, $assetId);
                $row['id'] = DB::insert('events', $row);
                // Write-through to the data lake when enabled (Task 5; no-op default).
                \Spectranox\Modules\Search\SearchService::indexEvent($row);
                $alerts += count(array_filter($engine->processEvent($row)));
                $accepted++;
            } catch (\Throwable $e) {
                Logger::warn('telemetry_fail', ['err' => $e->getMessage()]);
            }
        }
        echo json_encode(['accepted' => $accepted, 'alerts' => $alerts]);
        return;

    case 'poll_commands':
        if (!$assetId) { http_response_code(400); echo json_encode(['error' => 'asset_id']); return; }
        echo json_encode(['commands' => CommandQueue::poll($tid, (string)$assetId)]);
        return;

    case 'command_result':
        $cmdId = $request->params['id'] ?? '';
        $ok = CommandQueue::ack($tid, (string)$cmdId, $payload['result'] ?? [], !empty($payload['success']));
        echo json_encode(['ok' => $ok]);
        return;
}

http_response_code(404);
echo json_encode(['error' => 'unknown_action']);
