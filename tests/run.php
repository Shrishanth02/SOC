<?php
/**
 * Minimal test runner (no PHPUnit dependency — matches project convention).
 *
 *   php tests/run.php            # run all tests/*Test.php
 *   php tests/run.php Task1Auth  # run a single suite by name
 *
 * Each *Test.php file returns a callable array: name => fn(): void that throws
 * on failure. Helpers assert*() are defined here in the global namespace.
 */
declare(strict_types=1);

define('BASE_PATH', dirname(__DIR__));
require BASE_PATH . '/config/bootstrap.php';

$GLOBALS['__assertions'] = 0;

function assertTrue(bool $cond, string $msg = 'expected true'): void {
    $GLOBALS['__assertions']++;
    if (!$cond) throw new \Exception($msg);
}
function assertEquals($expected, $actual, string $msg = ''): void {
    $GLOBALS['__assertions']++;
    if ($expected !== $actual) {
        throw new \Exception(($msg ?: 'not equal') . " — expected " . var_export($expected, true) . ", got " . var_export($actual, true));
    }
}
function assertNull($actual, string $msg = 'expected null'): void {
    $GLOBALS['__assertions']++;
    if ($actual !== null) throw new \Exception($msg . " — got " . var_export($actual, true));
}

$filter = $argv[1] ?? '';
$files = glob(BASE_PATH . '/tests/*Test.php');
$pass = 0; $fail = 0;

echo "\nSpectranox test runner — " . date('c') . "\n";
echo str_repeat('=', 68) . "\n";

foreach ($files as $file) {
    $suiteName = basename($file, 'Test.php');
    if ($filter !== '' && stripos($suiteName, $filter) === false) continue;

    $tests = require $file;
    echo "\n[$suiteName]\n";
    foreach ($tests as $name => $fn) {
        try {
            $fn();
            echo "  PASS  $name\n";
            $pass++;
        } catch (\Throwable $e) {
            echo "  FAIL  $name\n        " . $e->getMessage() . "\n";
            $fail++;
        }
    }
}

echo "\n" . str_repeat('=', 68) . "\n";
echo "  $pass passed, $fail failed, {$GLOBALS['__assertions']} assertions\n\n";
exit($fail > 0 ? 1 : 0);
