<?php
declare(strict_types=1);

if (!defined('BASE_PATH')) {
    define('BASE_PATH', dirname(__DIR__, 2));
    require BASE_PATH . '/config/bootstrap.php';
}

use Spectranox\Core\{Auth, DB, Tenant, Http\Request};

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

if (!Auth::check() && !Auth::tryApiAuth()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
if (function_exists('session_write_close')) @session_write_close();
$tid = Tenant::require();

// Canonical ATT&CK Enterprise tactic order.
$TACTICS = [
    'Reconnaissance', 'Resource Development', 'Initial Access', 'Execution',
    'Persistence', 'Privilege Escalation', 'Defense Evasion', 'Credential Access',
    'Discovery', 'Lateral Movement', 'Collection', 'Command and Control',
    'Exfiltration', 'Impact',
];

try {
    // Observed technique counts (last 30 days) from events for this tenant.
    $rows = DB::all(
        "SELECT mitre_tactic, mitre_technique, COUNT(*) AS c, MAX(occurred_at) AS last_seen
         FROM events
         WHERE tenant_id = :t
           AND mitre_technique IS NOT NULL AND mitre_technique <> ''
           AND occurred_at >= NOW() - INTERVAL 30 DAY
         GROUP BY mitre_tactic, mitre_technique
         ORDER BY c DESC",
        ['t' => $tid]
    );

    // Bucket techniques under their tactic.
    $byTactic = [];
    $maxCount = 1;
    foreach ($rows as $r) {
        $tac = $r['mitre_tactic'] ?: 'Uncategorized';
        $byTactic[$tac][] = [
            'technique' => $r['mitre_technique'],
            'count'     => (int)$r['c'],
            'last_seen' => $r['last_seen'],
        ];
        $maxCount = max($maxCount, (int)$r['c']);
    }

    // Emit in canonical order, then any extra tactics seen.
    $columns = [];
    $seen = [];
    foreach ($TACTICS as $tac) {
        $columns[] = ['tactic' => $tac, 'techniques' => $byTactic[$tac] ?? []];
        $seen[$tac] = true;
    }
    foreach ($byTactic as $tac => $techs) {
        if (!isset($seen[$tac])) $columns[] = ['tactic' => $tac, 'techniques' => $techs];
    }

    $totalTechniques = count($rows);
    echo json_encode([
        'time'             => date('c'),
        'window_days'      => 30,
        'max_count'        => $maxCount,
        'techniques_seen'  => $totalTechniques,
        'columns'          => $columns,
    ]);
} catch (\Throwable $e) {
    http_response_code(500);
    echo json_encode(['error' => 'attack_matrix_failed', 'message' => $e->getMessage()]);
}
