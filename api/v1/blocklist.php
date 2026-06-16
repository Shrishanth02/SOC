<?php
declare(strict_types=1);

/**
 * GET /api/v1/blocklist — serves a tenant's ACTIVE IP blocklist to its sensors.
 *
 * Extends (does not replace) the existing block path: SOC "Block IP" already
 * writes rows into the `blocklist` table (Playbooks\Actions::a_block_ip /
 * Response\IPBlocker). This read-only endpoint lets a client sensor pull and
 * enforce its own tenant's active blocks. API-key authenticated, tenant-scoped,
 * expired rows excluded. Shape: {"blocked": ["1.2.3.4", "5.6.7.8"]}.
 */
if (!defined("BASE_PATH")) {
    define("BASE_PATH", dirname(__DIR__, 2));
    require BASE_PATH . "/config/bootstrap.php";
}

use Spectranox\Core\{Auth, DB, Tenant, RateLimit};

header('Content-Type: application/json');

// API-key auth (the sensor presents X-API-Key); a signed-in user may also read.
if (!Auth::tryApiAuth() && !Auth::check()) {
    http_response_code(401);
    echo json_encode(['error' => 'unauthenticated', 'blocked' => []]);
    return;
}

// Tenant is bound to the presenting credential (API key's tenant, or the user's
// current tenant) — a sensor therefore only ever receives its own tenant's list.
$tid = Tenant::require();

// Light rate limit per API key (the sensor caches locally, so this is rarely hit).
if (Auth::apiKey()) {
    $rl = RateLimit::hit('blocklist:' . Auth::apiKey()['id'], 600, 60);
    header('X-RateLimit-Remaining: ' . $rl['remaining']);
    if (!$rl['allowed']) {
        http_response_code(429);
        echo json_encode(['error' => 'rate_limited', 'blocked' => []]);
        return;
    }
}

$rows = DB::all(
    "SELECT ip_address FROM blocklist
       WHERE tenant_id = :t
         AND (expires_at IS NULL OR expires_at > NOW())
       ORDER BY blocked_at DESC LIMIT 5000",
    ['t' => $tid]
);

echo json_encode([
    'blocked' => array_values(array_unique(array_map(static fn($r) => (string)$r['ip_address'], $rows))),
]);
