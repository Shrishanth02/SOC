<?php
declare(strict_types=1);

use Spectranox\Core\{Auth, DB, Validator, Logger, Tenant, RateLimit, Http\Response, Http\Request};
use Spectranox\Modules\Detection\Engine as DetectionEngine;
use Spectranox\Modules\Assets\Manager as AssetManager;

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();

header('Content-Type: application/json');

// API key auth required
if (!Auth::tryApiAuth() || !Auth::apiKey()) {
    http_response_code(401);
    echo json_encode(['error' => 'unauthenticated']);
    return;
}
$tenantId = Tenant::require();

// rate limit per API key
$keyId = Auth::apiKey()['id'];
$rl = RateLimit::hit("ingest:$keyId", 6000, 60);
header('X-RateLimit-Remaining: ' . $rl['remaining']);
if (!$rl['allowed']) {
    http_response_code(429);
    echo json_encode(['error' => 'rate_limited', 'reset_in' => $rl['reset_in']]);
    return;
}

$action = $_GET['action'] ?? 'single';
$payload = $request->json();
if (!$payload) { http_response_code(400); echo json_encode(['error' => 'invalid_json']); return; }

$events = $action === 'batch' ? ($payload['events'] ?? []) : [$payload];
if (!is_array($events) || empty($events)) { http_response_code(400); echo json_encode(['error' => 'no_events']); return; }
if (count($events) > 1000)               { http_response_code(413); echo json_encode(['error' => 'too_many']); return; }

// Per-tenant daily event quota (Task 14). Guarded; 0/unmigrated = unlimited.
try {
    $q = \Spectranox\Modules\MSSP\TenantManager::enforce($tenantId, 'events_day');
    if (!$q['allowed']) {
        http_response_code(429);
        echo json_encode(['error' => 'quota_exceeded', 'resource' => 'events_day', 'limit' => $q['limit']]);
        return;
    }
} catch (\Throwable $e) { /* unmigrated — no quota */ }

$engine = new DetectionEngine();
$accepted = 0; $generated = 0; $errors = [];

foreach ($events as $idx => $ev) {
    try {
        $row = normalizeEvent($ev, $tenantId);
        // Asset upsert if we have hostname/ip
        if (!empty($row['host_name']) || !empty($row['src_ip'])) {
            $row['asset_id'] = AssetManager::upsertFromHeartbeat($tenantId, [
                'hostname' => $row['host_name'],
                'ip'       => $row['src_ip'],
            ]);
        }
        $eid = DB::insert('events', $row);
        $row['id'] = $eid;
        // Write-through to the OpenSearch data lake when enabled (Task 5).
        // No-op + non-fatal when SEARCH_DRIVER != opensearch.
        \Spectranox\Modules\Search\SearchService::indexEvent($row);
        $alerts = $engine->processEvent($row);
        $generated += count(array_filter($alerts));
        $accepted++;
    } catch (\Throwable $e) {
        $errors[] = ['index' => $idx, 'error' => $e->getMessage()];
        Logger::warn('event_ingest_failed', ['err' => $e->getMessage(), 'idx' => $idx]);
    }
}

// Record tenant usage for MSSP metering (Task 14; guarded).
try { \Spectranox\Modules\MSSP\TenantManager::recordUsage($tenantId, $accepted, $generated); } catch (\Throwable $e) {}

echo json_encode(['accepted' => $accepted, 'alerts_generated' => $generated, 'errors' => $errors]);

// ---------------- helpers ----------------
function normalizeEvent(array $e, string $tenantId): array
{
    $now = date('Y-m-d H:i:s.v');
    $occurred = $e['occurred_at'] ?? $e['timestamp'] ?? $e['time'] ?? $now;
    if (is_int($occurred)) {
        $occurred = date('Y-m-d H:i:s.v', $occurred);
    } elseif (is_string($occurred) && $occurred !== $now) {
        // Convert any string datetime (ISO 8601, RFC 3339, etc.) to MySQL format
        try {
            $dt = new \DateTimeImmutable($occurred);
            $occurred = $dt->setTimezone(new \DateTimeZone('UTC'))->format('Y-m-d H:i:s.v');
        } catch (\Throwable $e) {
            $occurred = $now;
        }
    }

    $allowedSev = ['INFO','LOW','MEDIUM','HIGH','CRITICAL'];
    $sev = strtoupper((string)($e['severity'] ?? 'INFO'));
    if (!in_array($sev, $allowedSev, true)) $sev = 'INFO';

    $allowedOutcome = ['success','failure','unknown'];
    $outcome = strtolower((string)($e['outcome'] ?? 'unknown'));
    if (!in_array($outcome, $allowedOutcome, true)) $outcome = 'unknown';

    return [
        'tenant_id'        => $tenantId,
        'occurred_at'      => $occurred,
        'source'           => substr((string)($e['source'] ?? 'api'), 0, 64),
        'category'         => substr((string)($e['category'] ?? 'other'), 0, 64),
        'action'           => isset($e['action']) ? substr((string)$e['action'], 0, 64) : null,
        'outcome'          => $outcome,
        'severity'         => $sev,
        'src_ip'           => $e['src_ip'] ?? $e['ip_address'] ?? $e['ip'] ?? null,
        'src_port'         => isset($e['src_port']) ? (int)$e['src_port'] : null,
        'dst_ip'           => $e['dst_ip']  ?? null,
        'dst_port'         => isset($e['dst_port']) ? (int)$e['dst_port'] : null,
        'user_name'        => isset($e['user_name']) ? substr((string)$e['user_name'], 0, 160) : null,
        'host_name'        => isset($e['host_name']) ? substr((string)$e['host_name'], 0, 255) : null,
        'process_name'     => isset($e['process_name']) ? substr((string)$e['process_name'], 0, 255) : null,
        'process_pid'      => isset($e['process_pid']) ? (int)$e['process_pid'] : null,
        'parent_process'   => isset($e['parent_process']) ? substr((string)$e['parent_process'], 0, 255) : null,
        'command_line'     => $e['command_line'] ?? null,
        'file_path'        => isset($e['file_path']) ? substr((string)$e['file_path'], 0, 512) : null,
        'file_hash_sha256' => (isset($e['file_hash_sha256']) && preg_match('/^[a-f0-9]{64}$/i', (string)$e['file_hash_sha256'])) ? strtolower((string)$e['file_hash_sha256']) : null,
        'http_method'      => isset($e['http_method']) ? substr((string)$e['http_method'], 0, 8) : ($e['method'] ?? null),
        'http_url'         => isset($e['http_url']) ? substr((string)$e['http_url'], 0, 1024) : ($e['endpoint'] ?? null),
        'http_status'      => isset($e['http_status']) ? (int)$e['http_status'] : null,
        'user_agent'       => isset($e['user_agent']) ? substr((string)$e['user_agent'], 0, 512) : null,
        'message'          => isset($e['message']) ? substr((string)$e['message'], 0, 4000) : null,
        'raw'              => json_encode($e),
        'mitre_tactic'     => $e['mitre_tactic']    ?? null,
        'mitre_technique'  => $e['mitre_technique'] ?? null,
    ];
}
