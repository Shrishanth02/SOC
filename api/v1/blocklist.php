<?php
declare(strict_types=1);

/**
 * /api/v1/blocklist
 *
 *   (no action)  — SENSOR FEED (API-key, tenant-scoped): {"blocked":["1.2.3.4",…]}
 *                  active/non-expired only. Used by the deployed web sensors.
 *   ?action=list — MANAGEMENT list (signed-in user): detailed rows for the
 *                  Blocklist UI (ip, reason, blocked_at, expires_at, client).
 *   ?action=unblock (POST) — remove a block (responder+; CSRF; audited).
 *
 * Extends the existing block path; the sensor feed behaviour is unchanged.
 */
if (!defined("BASE_PATH")) {
    define("BASE_PATH", dirname(__DIR__, 2));
    require BASE_PATH . "/config/bootstrap.php";
}

use Spectranox\Core\{Auth, DB, Tenant, RateLimit, Csrf, Audit, Http\Request};

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

$action = $_GET['action'] ?? 'feed';

// ─────────── Management actions (signed-in operators) ───────────
if ($action === 'list' || $action === 'unblock' || $action === 'block') {
    if (!Auth::check()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
    Auth::require('alert.read');
    $tid      = Tenant::require();
    $isSuper  = (Auth::user()['role'] ?? '') === 'super_admin';
    $home     = (string)(Auth::user()['tenant_id'] ?? '');
    $selT     = $_SESSION['active_tenant'] ?? '';
    $allAdmin = $isSuper && ($selT === '' || $selT === 'self' || $selT === $home);

    // Block an IP — used by every "Block IP" button (alerts list + alert detail).
    // The block is saved to the ALERT'S tenant (resolved server-side), so it always
    // lands in the right client's blocklist regardless of the current view.
    if ($action === 'block') {
        Auth::require('playbook.run');
        if (!Csrf::check($request->header('x-csrf-token'))) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $body    = $request->json() ?: [];
        $alertId = trim((string)($body['alert_id'] ?? ''));
        $ip      = trim((string)($body['ip'] ?? ''));
        $btid    = $tid;
        if ($alertId !== '') {
            $al = $allAdmin
                ? DB::first("SELECT tenant_id, entities FROM alerts WHERE id = :i", ['i' => $alertId])
                : DB::first("SELECT tenant_id, entities FROM alerts WHERE id = :i AND tenant_id = :t", ['i' => $alertId, 't' => $tid]);
            if (!$al) { http_response_code(404); echo json_encode(['error' => 'alert_not_found']); return; }
            $btid = (string)$al['tenant_id'];
            if ($ip === '') { $ents = json_decode((string)$al['entities'], true) ?: []; $ip = (string)($ents['ips'][0] ?? ''); }
        }
        if (!filter_var($ip, FILTER_VALIDATE_IP)) { http_response_code(422); echo json_encode(['error' => 'invalid_ip', 'ip' => $ip]); return; }
        // Mobile/residential IPv6 (Jio, Airtel, most carriers) rotates the low 64 bits
        // on every connection, so a single address never recurs — an exact block can
        // never catch the attacker again. Block the whole /64 network (the per-subscriber
        // allocation unit) so the rotating attacker stays blocked. IPv4 is blocked exact.
        $blockIp = $ip;
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
            $bin = @inet_pton($ip);
            if ($bin !== false && strlen($bin) === 16) {
                $net = @inet_ntop(substr($bin, 0, 8) . str_repeat("\0", 8));
                if ($net !== false) { $blockIp = $net . '/64'; }
            }
        }
        $ttl = (int)($body['ttl_minutes'] ?? 1440);   // default 24h for deliberate UI blocks
        $exp = date('Y-m-d H:i:s', time() + max(1, $ttl) * 60);
        $reason = 'Blocked from alert ' . ($alertId ?: '(manual)') . ($blockIp !== $ip ? ' — IPv6 /64 of ' . $ip : '');
        DB::run(
            "REPLACE INTO blocklist (tenant_id, ip_address, reason, blocked_by, expires_at) VALUES (:t, :ip, :r, :by, :e)",
            ['t' => $btid, 'ip' => $blockIp, 'r' => $reason, 'by' => (Auth::user()['id'] ?? null), 'e' => $exp]
        );
        Audit::log('response.ip_blocked', 'ip', $blockIp, 'success', ['tenant_id' => $btid, 'alert_id' => $alertId, 'ttl_minutes' => $ttl, 'source_ip' => $ip]);
        echo json_encode(['ok' => true, 'ip' => $blockIp, 'source_ip' => $ip, 'expires_in_minutes' => $ttl]);
        return;
    }

    if ($action === 'list') {
        if ($allAdmin) {
            $rows = DB::all(
                "SELECT b.tenant_id, t.name AS client, b.ip_address, b.reason, b.blocked_at, b.expires_at
                   FROM blocklist b LEFT JOIN tenants t ON t.id = b.tenant_id
                  WHERE (b.expires_at IS NULL OR b.expires_at > NOW())
                  ORDER BY b.blocked_at DESC LIMIT 1000"
            );
        } else {
            $rows = DB::all(
                "SELECT tenant_id, ip_address, reason, blocked_at, expires_at
                   FROM blocklist WHERE tenant_id = :t AND (expires_at IS NULL OR expires_at > NOW())
                  ORDER BY blocked_at DESC LIMIT 1000",
                ['t' => $tid]
            );
        }
        echo json_encode(['blocks' => $rows, 'fleet' => $allAdmin]);
        return;
    }

    // unblock (POST) — response capability + CSRF; tenant-scoped.
    Auth::require('playbook.run');
    if (!Csrf::check($request->header('x-csrf-token'))) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
    $body   = $request->json() ?: [];
    $ip     = trim((string)($body['ip'] ?? ''));
    $rowTid = $allAdmin ? (string)($body['tenant_id'] ?? $tid) : $tid;  // non-super can only touch own tenant
    if ($ip === '') { http_response_code(400); echo json_encode(['error' => 'missing_ip']); return; }
    $n = DB::delete('blocklist', ['tenant_id' => $rowTid, 'ip_address' => $ip]);
    Audit::log('response.ip_unblocked', 'ip', $ip, 'success', ['tenant_id' => $rowTid, 'removed' => $n]);
    echo json_encode(['ok' => true, 'removed' => $n]);
    return;
}

// ─────────── Sensor feed (default, API-key, tenant-scoped) — unchanged ───────────
if (!Auth::tryApiAuth() && !Auth::check()) {
    http_response_code(401);
    echo json_encode(['error' => 'unauthenticated', 'blocked' => []]);
    return;
}
$tid = Tenant::require();
if (Auth::apiKey()) {
    $rl = RateLimit::hit('blocklist:' . Auth::apiKey()['id'], 600, 60);
    header('X-RateLimit-Remaining: ' . $rl['remaining']);
    if (!$rl['allowed']) { http_response_code(429); echo json_encode(['error' => 'rate_limited', 'blocked' => []]); return; }
}
$rows = DB::all(
    "SELECT ip_address FROM blocklist
       WHERE tenant_id = :t AND (expires_at IS NULL OR expires_at > NOW())
       ORDER BY blocked_at DESC LIMIT 5000",
    ['t' => $tid]
);
echo json_encode([
    'blocked' => array_values(array_unique(array_map(static fn($r) => (string)$r['ip_address'], $rows))),
]);
