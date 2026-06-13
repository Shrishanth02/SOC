<?php
declare(strict_types=1);

if (!defined("BASE_PATH")) {
    define("BASE_PATH", dirname(__DIR__, 2));
    require BASE_PATH . "/config/bootstrap.php";
}

use Spectranox\Core\{Auth, DB, Tenant, Csrf, Geo, Http\Request};
use Spectranox\Modules\Assets\Manager as Assets;
use Spectranox\Modules\EDR\CommandQueue;
use Spectranox\Modules\ASM\{VulnManager, Exposure, AttackSurface, Nmap, Certificates};

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

if (!Auth::check() && !Auth::tryApiAuth()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
if (function_exists("session_write_close")) @session_write_close(); // _RELEASE_SESSION_LOCK
$tid = Tenant::require();
$action = $_GET['action'] ?? 'list';
$id = $request->params['id'] ?? null;
$csrfOk = !Auth::user() || Csrf::check($request->header('x-csrf-token'));

// ── Network Graph: built from web-sensor events (attacker IPs → your site) ──
if (isset($_GET['graph'])) {
    $win     = max(1, (int)($_GET['window'] ?? 24));
    $minConn = max(1, (int)($_GET['min_conn'] ?? 1));
    // Task 3 — Custom Range: explicit from/to overrides the rolling hour window.
    $from = trim((string)($_GET['from'] ?? ''));
    $to   = trim((string)($_GET['to'] ?? ''));
    $tenantName = (string)(DB::value("SELECT name FROM tenants WHERE id = :t", ['t' => $tid]) ?? 'Your Site');

    if ($from !== '' && $to !== '') {
        $timeClause = 'AND occurred_at BETWEEN :from AND :to';
        $timeParams = ['from' => $from, 'to' => $to];
    } else {
        $timeClause = "AND occurred_at >= NOW() - INTERVAL $win HOUR";
        $timeParams = [];
    }

    // NOTE: severity is a string, so MAX(severity) sorts ALPHABETICALLY
    // (MEDIUM > LOW > HIGH > CRITICAL) — wrong for "is this malicious?".
    // Count HIGH/CRITICAL events explicitly instead.
    $rows = DB::all(
        "SELECT src_ip,
                COUNT(*) AS c,
                SUM(CASE WHEN severity IN ('HIGH','CRITICAL') THEN 1 ELSE 0 END) AS hi,
                MAX(occurred_at) AS last
           FROM events
          WHERE tenant_id = :t AND src_ip IS NOT NULL
            $timeClause
          GROUP BY src_ip HAVING c >= $minConn
          ORDER BY c DESC LIMIT 80",
        ['t' => $tid] + $timeParams
    );

    $nodes = [['id' => 'self', 'label' => $tenantName, 'kind' => 'self', 'conn' => 0, 'bytes' => 0]];
    $edges = [];
    foreach ($rows as $r) {
        $mal = ((int)($r['hi'] ?? 0)) > 0;
        $nid = 'ip_' . substr(md5((string)$r['src_ip']), 0, 10);
        $nodes[] = [
            'id'    => $nid,
            'label' => (string)$r['src_ip'],
            'kind'  => $mal ? 'malicious' : 'external',
            'conn'  => (int)$r['c'],
            'bytes' => (int)$r['c'] * 1500, // synthetic volume from event count
        ];
        $edges[] = ['from' => $nid, 'to' => 'self'];
    }

    // Optional geolocation enrichment (only when the Map view asks for it, to
    // keep the default graph load fast). Adds country/cc/lat/lon per IP node.
    if (!empty($_GET['geo'])) {
        $ips = [];
        foreach ($nodes as $n) {
            if (($n['kind'] ?? '') === 'self') continue;
            $ips[] = (string) $n['label'];
        }
        $geo = Geo::lookupMany($ips);
        foreach ($nodes as &$n) {
            $g = $geo[$n['label']] ?? null;
            if ($g) {
                $n['country'] = $g['country'];
                $n['cc']      = $g['cc'];
                $n['lat']     = $g['lat'];
                $n['lon']     = $g['lon'];
            }
        }
        unset($n);
    }

    echo json_encode(['nodes' => $nodes, 'edges' => $edges]);
    return;
}

switch ($action) {
    case 'list':
        echo json_encode(['data' => Assets::list($tid)]);
        return;

    case 'show':
        $a = Assets::find($tid, (string)$id);
        if (!$a) { http_response_code(404); echo json_encode(['error' => 'not_found']); return; }
        echo json_encode($a);
        return;

    case 'command':
        Auth::require('agent.command');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $d = $request->json();
        $cmd = (string)($d['command'] ?? '');
        if ($cmd === 'isolate') Auth::require('agent.isolate');
        $cmdId = CommandQueue::queue($tid, (string)$id, $cmd, $d['args'] ?? []);
        echo json_encode(['command_id' => $cmdId, 'queued' => true]);
        return;

    // ---------- Task 11: ASM ----------
    case 'vulnerabilities':
        if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
            Auth::require('agent.command');
            if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
            $d = $request->json();
            $vid = VulnManager::add($tid, $d + ['asset_id' => $id]);
            Exposure::recompute($tid, (string)$id);
            echo json_encode(['ok' => true, 'id' => $vid]);
            return;
        }
        echo json_encode(['data' => VulnManager::forAsset($tid, (string)$id), 'summary' => VulnManager::summary($tid)]);
        return;

    case 'exposure':
        Auth::require('agent.command');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        echo json_encode(['ok' => true, 'recomputed' => Exposure::recomputeAll($tid)]);
        return;

    case 'attack_surface':
        echo json_encode(AttackSurface::graph($tid));
        return;

    case 'certificates':
        // TLS certificate inventory (expiry-soonest first).
        try {
            $rows = DB::all(
                "SELECT host, port, subject_cn, issuer, sans, valid_to, days_to_expiry, self_signed, status, last_checked_at
                   FROM asm_certificates WHERE tenant_id = :t
                  ORDER BY (status='expired') DESC, (status='expiring') DESC, days_to_expiry ASC LIMIT 500",
                ['t' => $tid]
            );
        } catch (\Throwable $e) { http_response_code(409); echo json_encode(['error' => 'migration_required', 'detail' => 'Run migration 0017']); return; }
        echo json_encode(['data' => $rows]);
        return;

    case 'scan_certs':
        Auth::require('agent.command');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        echo json_encode(['ok' => true, 'scanned' => Certificates::recomputeAll($tid)]);
        return;

    case 'import_scan':
        Auth::require('agent.command');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $d = $request->json();
        $xml = (string)($d['nmap_xml'] ?? '');
        if ($xml === '') { http_response_code(422); echo json_encode(['error' => 'nmap_xml_required']); return; }
        $n = Nmap::import($tid, $xml, !empty($d['external_facing']));
        echo json_encode(['ok' => true, 'assets' => $n]);
        return;
}

http_response_code(404);
echo json_encode(['error' => 'unknown_action']);
