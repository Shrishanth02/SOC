<?php
declare(strict_types=1);

// Self-bootstrap when called directly; index.php sets BASE_PATH when routed.
if (!defined('BASE_PATH')) {
    define('BASE_PATH', dirname(__DIR__, 2));
    require BASE_PATH . '/config/bootstrap.php';
}

use Spectranox\Core\{Auth, DB, Http\Request};
use Spectranox\Modules\MSSP\TenantManager;

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

if (!Auth::check() && !Auth::tryApiAuth()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
if (function_exists('session_write_close')) @session_write_close();

// Fleet view is a cross-tenant MSSP console — restricted to super_admin only.
$user = Auth::user();
if (($user['role'] ?? '') !== 'super_admin') {
    http_response_code(403);
    echo json_encode(['error' => 'forbidden', 'reason' => 'Fleet console requires super_admin']);
    return;
}

try {
    // The operator's own (platform) tenant is infrastructure, not a managed
    // client — exclude it from the fleet so it isn't listed as a client.
    $homeTid = (string)($user['tenant_id'] ?? '');
    // One pass over tenants with correlated aggregates. Small tenant counts → fine.
    $rows = DB::all(
        "SELECT
            t.id, t.name, t.slug, t.tier, t.status, t.quotas, t.billing_plan,
            (SELECT COUNT(*) FROM alerts a WHERE a.tenant_id=t.id AND a.status='open') AS open_alerts,
            (SELECT COUNT(*) FROM alerts a WHERE a.tenant_id=t.id AND a.severity='CRITICAL' AND a.status NOT IN ('closed','false_positive')) AS critical,
            (SELECT COUNT(*) FROM alerts a WHERE a.tenant_id=t.id AND a.severity='HIGH' AND a.status NOT IN ('closed','false_positive')) AS high,
            (SELECT COUNT(*) FROM events e WHERE e.tenant_id=t.id AND e.occurred_at >= NOW() - INTERVAL 24 HOUR) AS events_24h,
            (SELECT MAX(e.occurred_at) FROM events e WHERE e.tenant_id=t.id AND e.severity IN ('HIGH','CRITICAL')) AS last_attack,
            (SELECT COUNT(*) FROM assets s WHERE s.tenant_id=t.id) AS assets_total,
            (SELECT COUNT(*) FROM assets s WHERE s.tenant_id=t.id AND s.agent_status='online') AS assets_online,
            (SELECT MAX(u.composite_risk) FROM ueba_entity_scores u WHERE u.tenant_id=t.id) AS top_entity_risk,
            (SELECT MAX(s.exposure_score) FROM assets s WHERE s.tenant_id=t.id) AS max_exposure,
            (SELECT COALESCE(MAX(s.days_to_expiry < 14 AND s.status<>'unreachable'),0) FROM asm_certificates s WHERE s.tenant_id=t.id) AS cert_expiring,
            (SELECT tu.events FROM tenant_usage tu WHERE tu.tenant_id=t.id AND tu.day=CURDATE()) AS events_today
         FROM tenants t
         WHERE t.status = 'active' AND t.id <> :home
         ORDER BY critical DESC, open_alerts DESC, events_24h DESC",
        ['home' => $homeTid]
    );

    $clients = [];
    $totals = ['clients' => 0, 'open_alerts' => 0, 'critical' => 0, 'events_24h' => 0, 'attacked' => 0, 'over_quota' => 0, 'certs_expiring' => 0];

    foreach ($rows as $r) {
        $crit = (int)$r['critical']; $high = (int)$r['high']; $open = (int)$r['open_alerts'];
        $entityRisk = (float)($r['top_entity_risk'] ?? 0);
        $exposure   = (float)($r['max_exposure'] ?? 0);
        $rl = TenantManager::fleetRisk($crit, $high, $open, $entityRisk, $exposure);

        // Quota / usage burn (events/day) for today.
        $quotas      = json_decode((string)($r['quotas'] ?? '{}'), true) ?: [];
        $eventsLimit = (int)($quotas['max_events_day'] ?? 0);
        $eventsToday = (int)($r['events_today'] ?? 0);
        $usagePct    = TenantManager::usagePct($eventsToday, $eventsLimit);
        $overQuota   = $eventsLimit > 0 && $eventsToday >= $eventsLimit;

        // Top attacker IP in last 24h for this tenant
        $topIp = DB::value(
            "SELECT src_ip FROM events WHERE tenant_id=:t AND severity IN ('HIGH','CRITICAL')
             AND occurred_at >= NOW() - INTERVAL 24 HOUR AND src_ip IS NOT NULL
             GROUP BY src_ip ORDER BY COUNT(*) DESC LIMIT 1",
            ['t' => $r['id']]
        );

        $clients[] = [
            'id'            => $r['id'],
            'name'          => $r['name'],
            'slug'          => $r['slug'],
            'tier'          => $r['tier'],
            'billing_plan'  => $r['billing_plan'] ?? $r['tier'],
            'open_alerts'   => $open,
            'critical'      => $crit,
            'high'          => $high,
            'events_24h'    => (int)$r['events_24h'],
            'last_attack'   => $r['last_attack'],
            'assets_total'  => (int)$r['assets_total'],
            'assets_online' => (int)$r['assets_online'],
            'top_attacker'  => $topIp,
            'top_entity_risk' => round($entityRisk, 1),
            'max_exposure'  => round($exposure, 1),
            'cert_expiring' => (int)$r['cert_expiring'] === 1,
            'events_today'  => $eventsToday,
            'quota_events'  => $eventsLimit,
            'usage_pct'     => $usagePct,
            'over_quota'    => $overQuota,
            'risk'          => $rl['risk'],
            'level'         => $rl['level'],
        ];

        $totals['clients']++;
        $totals['open_alerts'] += $open;
        $totals['critical']    += $crit;
        $totals['events_24h']  += (int)$r['events_24h'];
        if ((int)$r['events_24h'] > 0) $totals['attacked']++;
        if ($overQuota) $totals['over_quota']++;
        if ((int)$r['cert_expiring'] === 1) $totals['certs_expiring']++;
    }

    echo json_encode(['time' => date('c'), 'totals' => $totals, 'clients' => $clients]);
} catch (\Throwable $e) {
    http_response_code(500);
    echo json_encode(['error' => 'fleet_failed', 'message' => $e->getMessage()]);
}
