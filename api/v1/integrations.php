<?php
declare(strict_types=1);

if (!defined("BASE_PATH")) {
    define("BASE_PATH", dirname(__DIR__, 2));
    require BASE_PATH . "/config/bootstrap.php";
}

use Spectranox\Core\{Auth, DB, Tenant, RateLimit, Logger, Http\Request};
use Spectranox\Modules\Integrations\Normalizer;
use Spectranox\Modules\Detection\Engine as DetectionEngine;
use Spectranox\Modules\Search\SearchService;
use Spectranox\Modules\MSSP\TenantManager;

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

$action = $_GET['action'] ?? 'ingest';

// Catalog is readable by any authenticated principal.
if ($action === 'catalog') {
    if (!Auth::check() && !Auth::tryApiAuth()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
    echo json_encode(['vendors' => Normalizer::vendors()]);
    return;
}

// Ingestion is API-key authenticated (same as /events).
if (!Auth::tryApiAuth() || !Auth::apiKey()) { http_response_code(401); echo json_encode(['error' => 'unauthenticated']); return; }
$tid = Tenant::require();

$keyId = Auth::apiKey()['id'];
$rl = RateLimit::hit("integ:$keyId", 6000, 60);
header('X-RateLimit-Remaining: ' . $rl['remaining']);
if (!$rl['allowed']) { http_response_code(429); echo json_encode(['error' => 'rate_limited', 'reset_in' => $rl['reset_in']]); return; }

$payload = $request->json();
$vendor  = (string)($payload['vendor'] ?? $_GET['vendor'] ?? '');
$records = $payload['records'] ?? ($payload['record'] ?? null);
if ($records !== null && isset($records['vendor']) === false && !array_is_list((array)$records)) $records = [$records];
$records = (array)($records ?? []);

if ($vendor === '' || !in_array($vendor, Normalizer::vendors(), true)) {
    http_response_code(422); echo json_encode(['error' => 'unknown_vendor', 'supported' => Normalizer::vendors()]); return;
}
if (!$records) { http_response_code(400); echo json_encode(['error' => 'no_records']); return; }
if (count($records) > 1000) { http_response_code(413); echo json_encode(['error' => 'too_many']); return; }

// Per-tenant daily event quota (Task 14), guarded.
try { $q = TenantManager::enforce($tid, 'events_day'); if (!$q['allowed']) { http_response_code(429); echo json_encode(['error' => 'quota_exceeded']); return; } } catch (\Throwable $e) {}

$engine = new DetectionEngine();
$normalize = require __DIR__ . '/_normalize.php';
$accepted = 0; $alerts = 0; $skipped = 0;

foreach ($records as $rec) {
    if (!is_array($rec)) { $skipped++; continue; }
    $norm = Normalizer::normalize($vendor, $rec);
    if ($norm === null) { $skipped++; continue; }
    try {
        $norm['source'] = 'integration:' . $vendor;
        $row = $normalize($norm, $tid, null);
        $row['id'] = DB::insert('events', $row);
        SearchService::indexEvent($row);
        $alerts += count(array_filter($engine->processEvent($row)));
        $accepted++;
    } catch (\Throwable $e) {
        Logger::warn('integration_ingest_failed', ['vendor' => $vendor, 'err' => $e->getMessage()]);
        $skipped++;
    }
}

try { TenantManager::recordUsage($tid, $accepted, $alerts); } catch (\Throwable $e) {}

echo json_encode(['vendor' => $vendor, 'accepted' => $accepted, 'alerts_generated' => $alerts, 'skipped' => $skipped]);
