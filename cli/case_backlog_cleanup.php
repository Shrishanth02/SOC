<?php
/**
 * Reversible case-backlog cleanup.
 * Merges duplicate "Auto:" cases per (tenant,title) into the earliest survivor,
 * re-links their alerts to the survivor, and closes the duplicates + zero-alert
 * "Auto:" orphans. NEVER touches "Investigate:" cases. Writes a reversal backup.
 *
 * Usage:  php cli/case_backlog_cleanup.php            (DRY-RUN, default)
 *         php cli/case_backlog_cleanup.php --execute   (apply, transactional)
 */
declare(strict_types=1);
define('BASE_PATH', dirname(__DIR__));
require BASE_PATH . '/config/bootstrap.php';
use Spectranox\Core\{DB, Audit};

$execute = in_array('--execute', $argv, true);
$REASON  = 'Auto-dedup: superseded by incident-grouping fix fff0d27';
$backup  = ['ts' => date('c'), 'reason' => $REASON, 'closed' => [], 'relinked' => []];

// 1) Duplicate Auto: clusters → keep earliest as survivor, close the rest.
$clusters = DB::all(
    "SELECT tenant_id, title, COUNT(*) n FROM cases
      WHERE status<>'closed' AND title LIKE 'Auto:%'
      GROUP BY tenant_id, title HAVING n>1"
);
$toClose = []; $survivors = [];
foreach ($clusters as $cl) {
    $cases = DB::all(
        "SELECT id FROM cases WHERE status<>'closed' AND tenant_id=:t AND title=:ti ORDER BY opened_at ASC, id ASC",
        ['t' => $cl['tenant_id'], 'ti' => $cl['title']]
    );
    $survivor = $cases[0]['id'];
    $survivors[] = ['survivor' => $survivor, 'dupes' => count($cases) - 1, 'title' => $cl['title'], 'tenant' => $cl['tenant_id']];
    for ($i = 1; $i < count($cases); $i++) $toClose[$cases[$i]['id']] = $survivor;
}

// 2) Zero-alert Auto: orphans → pure close (no survivor).
foreach (DB::all(
    "SELECT id FROM cases c WHERE c.status<>'closed' AND c.title LIKE 'Auto:%'
       AND NOT EXISTS (SELECT 1 FROM case_alerts ca WHERE ca.case_id=c.id)"
) as $o) { if (!isset($toClose[$o['id']])) $toClose[$o['id']] = null; }

$investigate = (int)DB::value("SELECT COUNT(*) FROM cases WHERE status<>'closed' AND title NOT LIKE 'Auto:%'");
echo ($execute ? "=== EXECUTE ===" : "=== DRY-RUN ===") . "\n";
echo "duplicate clusters: " . count($clusters) . "  survivors kept: " . count($survivors) . "\n";
echo "cases to close: " . count($toClose) . "  (Investigate cases untouched: $investigate)\n";
foreach ($survivors as $s) echo "  keep {$s['survivor']}  close {$s['dupes']}  [{$s['title']}]\n";

if (!$execute) { echo "\nDRY-RUN only — no changes. Re-run with --execute to apply.\n"; return; }

DB::pdo()->beginTransaction();
try {
    foreach ($toClose as $dupId => $survivorId) {
        if ($survivorId) {
            foreach (DB::all("SELECT alert_id FROM case_alerts WHERE case_id=:c", ['c' => $dupId]) as $a) {
                DB::run("INSERT IGNORE INTO case_alerts (case_id, alert_id) VALUES (:c,:a)", ['c' => $survivorId, 'a' => $a['alert_id']]);
                if ((string)DB::value("SELECT case_id FROM alerts WHERE id=:a", ['a' => $a['alert_id']]) === (string)$dupId) {
                    $backup['relinked'][] = ['alert' => $a['alert_id'], 'old_case' => $dupId, 'new_case' => $survivorId];
                    DB::run("UPDATE alerts SET case_id=:s WHERE id=:a", ['s' => $survivorId, 'a' => $a['alert_id']]);
                }
            }
        }
        $backup['closed'][] = $dupId;
        DB::run("UPDATE cases SET status='closed', closed_at=NOW(), closed_reason=:r WHERE id=:i AND status<>'closed'",
            ['r' => $REASON, 'i' => $dupId]);
    }
    DB::pdo()->commit();
} catch (\Throwable $e) { DB::pdo()->rollBack(); fwrite(STDERR, "ROLLBACK: " . $e->getMessage() . "\n"); exit(1); }

@file_put_contents(BASE_PATH . '/docs/_audit_backups_2026-06-19/case_cleanup_backup.json', json_encode($backup, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
Audit::log('case.backlog_cleanup', 'cases', 'bulk', 'success', ['closed' => count($backup['closed']), 'relinked' => count($backup['relinked'])]);
echo "\nEXECUTED: closed " . count($backup['closed']) . " cases, relinked " . count($backup['relinked']) . " alerts.\n";
echo "Reversal backup: docs/_audit_backups_2026-06-19/case_cleanup_backup.json\n";
