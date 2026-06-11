<?php
/**
 * Post-deployment smoke test.
 *
 * Verifies the Spectranox installation end-to-end on whatever host it's
 * running on. Run via SSH after deploy:
 *
 *   php cli/smoke_test.php
 *
 * Exits non-zero on first failure. Read top-down — each section depends on
 * the ones above.
 */
declare(strict_types=1);

define('BASE_PATH', dirname(__DIR__));

$results = [];
$failed = 0;

function check(string $name, callable $fn): void {
    global $results, $failed;
    try {
        $detail = $fn();
        $results[] = ['ok' => true, 'name' => $name, 'detail' => (string)$detail];
        echo "  ✓ " . str_pad($name, 50) . " " . $detail . "\n";
    } catch (\Throwable $e) {
        $results[] = ['ok' => false, 'name' => $name, 'detail' => $e->getMessage()];
        echo "  ✗ " . str_pad($name, 50) . " FAIL: " . $e->getMessage() . "\n";
        $failed++;
    }
}

echo "\n";
echo "════════════════════════════════════════════════════════════════════\n";
echo "  Spectranox Smoke Test  ·  " . date('c') . "\n";
echo "════════════════════════════════════════════════════════════════════\n\n";

echo "── Environment ──\n";

check('PHP version >= 8.1', function () {
    if (version_compare(PHP_VERSION, '8.1.0', '<')) throw new \Exception('Got ' . PHP_VERSION);
    return PHP_VERSION;
});

check('Required extensions', function () {
    $need = ['curl', 'openssl', 'pdo_mysql', 'mbstring', 'json', 'fileinfo'];
    $missing = array_diff($need, get_loaded_extensions());
    if ($missing) throw new \Exception('Missing: ' . implode(', ', $missing));
    return implode(', ', $need);
});

check('.env exists', function () {
    if (!is_file(BASE_PATH . '/.env')) throw new \Exception('not found');
    return 'OK';
});

require BASE_PATH . '/config/bootstrap.php';

check('APP_KEY set', function () {
    $k = env('APP_KEY', '');
    if (!$k) throw new \Exception('empty — run cli/keygen.php');
    if (strlen($k) < 32) throw new \Exception('too short');
    return strlen($k) . ' chars';
});

check('JWT_SECRET set', function () {
    $k = env('JWT_SECRET', '');
    if (!$k) throw new \Exception('empty — run cli/keygen.php');
    return 'OK';
});

echo "\n── Filesystem ──\n";

foreach (['storage/logs', 'storage/sessions', 'storage/cache', 'storage/exports', 'storage/evidence'] as $dir) {
    check("$dir writable", function () use ($dir) {
        $p = BASE_PATH . '/' . $dir;
        if (!is_dir($p)) throw new \Exception('does not exist');
        if (!is_writable($p)) throw new \Exception('not writable');
        return 'OK';
    });
}

echo "\n── Database ──\n";

check('Connect to DB', function () {
    \Spectranox\Core\DB::pdo();
    return env('DB_HOST') . ' / ' . env('DB_NAME');
});

check('All tables present', function () {
    // Core tables Spectranox absolutely needs. The actual schema may include
    // additional support tables (notifications_queue, notification_channels,
    // case_alerts, system_settings, etc.) — those are bonuses, not blockers.
    $expected = [
        'tenants','users','api_keys','sessions','assets','events','detections',
        'alerts','cases','case_notes','case_evidence','iocs','intel_feeds',
        'playbooks','playbook_runs','agent_commands','ueba_baselines','audit_log',
        'blocklist','ai_usage','rate_limits',
    ];
    $rows = \Spectranox\Core\DB::all("SHOW TABLES");
    $have = array_map(fn($r) => current($r), $rows);
    $missing = array_diff($expected, $have);
    if ($missing) throw new \Exception('Missing: ' . implode(',', $missing));
    return count($have) . ' tables';
});

check('At least 1 active tenant', function () {
    $n = \Spectranox\Core\DB::first("SELECT COUNT(*) c FROM tenants WHERE status='active'");
    if (!$n || (int)$n['c'] === 0) throw new \Exception('no tenants — run cli/seed.php');
    return $n['c'] . ' tenant(s)';
});

check('At least 1 admin user', function () {
    $n = \Spectranox\Core\DB::first("SELECT COUNT(*) c FROM users WHERE role IN ('super_admin','tenant_admin')");
    if (!$n || (int)$n['c'] === 0) throw new \Exception('no admin — run cli/seed.php');
    return $n['c'] . ' admin(s)';
});

echo "\n── Detection engine ──\n";

check('Sigma rules load + compile', function () {
    $dir = BASE_PATH . '/data_detections/builtin';
    if (!is_dir($dir)) throw new \Exception('directory missing');
    $files = glob($dir . '/*.yml');
    if (!$files) throw new \Exception('no .yml files');
    foreach ($files as $f) {
        $rule = \Spectranox\Core\Sigma::parseYaml((string)file_get_contents($f));
        \Spectranox\Core\Sigma::compile($rule);
    }
    return count($files) . ' rules compiled';
});

check('Sigma evaluator (no eval)', function () {
    require_once BASE_PATH . '/cli/test_sigma.php';
    return 'PASS';
});

echo "\n── Sensor rule library ──\n";

check('Sensor rule library', function () {
    $src = (string)file_get_contents(BASE_PATH . '/agents/spectranox_sensor.php');
    if (!preg_match('/\$RULES\s*=\s*\[(.*?)\n\];/s', $src, $m)) throw new \Exception('cannot extract rules');
    eval('$RULES = [' . $m[1] . '];');
    $n = count($RULES);
    if ($n < 50) throw new \Exception("only $n rules; expected 50+");
    return "$n rules";
});

echo "\n── Optional ──\n";

check('AI module (if configured)', function () {
    if (!env('ANTHROPIC_API_KEY')) return 'skipped (no key)';
    // Minimal probe — don't burn budget
    return 'key set, not invoked';
});

check('Web sensor lint', function () {
    $out = []; $rc = 0;
    exec('php -l ' . escapeshellarg(BASE_PATH . '/agents/spectranox_sensor.php') . ' 2>&1', $out, $rc);
    if ($rc !== 0) throw new \Exception(implode("\n", $out));
    return 'OK';
});

echo "\n════════════════════════════════════════════════════════════════════\n";
$total = count($results);
$ok = $total - $failed;
if ($failed === 0) {
    echo "  ✓ ALL $total CHECKS PASSED\n";
    echo "  → Open https://" . ($_SERVER['HTTP_HOST'] ?? env('APP_URL', 'your-soc-host')) . "/ and log in.\n";
} else {
    echo "  ✗ $failed of $total checks FAILED — fix above and re-run\n";
}
echo "════════════════════════════════════════════════════════════════════\n\n";

exit($failed > 0 ? 1 : 0);
