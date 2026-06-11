<?php
declare(strict_types=1);
ini_set('display_errors', '1');
error_reporting(E_ALL);
define('BASE_PATH', dirname(__DIR__));
require BASE_PATH . '/config/bootstrap.php';
use Spectranox\Core\DB;

echo "\nClearing event/alert data (preserving users, tenants, api_keys, detections, settings)...\n\n";

$tables = [
    'events', 'alerts', 'cases', 'case_notes', 'case_evidence', 'case_alerts',
    'iocs', 'blocklist', 'playbook_runs', 'agent_commands', 'assets',
    'ueba_baselines', 'rate_limits', 'ai_usage',
    'notifications_queue',
];

DB::run("SET FOREIGN_KEY_CHECKS=0");
foreach ($tables as $t) {
    try {
        $n = DB::run("DELETE FROM $t")->rowCount();
        echo "  ✓ cleared $t  ($n rows)\n";
    } catch (\Throwable $e) {
        echo "  ✗ $t — " . $e->getMessage() . "\n";
    }
}
DB::run("SET FOREIGN_KEY_CHECKS=1");

echo "\nPreserved:\n";
foreach (['users','tenants','api_keys','detections','intel_feeds','playbooks','audit_log','system_settings'] as $t) {
    try {
        $n = DB::all("SELECT COUNT(*) c FROM $t")[0]['c'] ?? 0;
        echo "  · $t: $n rows\n";
    } catch (\Throwable $e) {}
}

echo "\n✓ Clean slate. Ready for live data.\n\n";
