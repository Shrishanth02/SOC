<?php
/**
 * Loads schema.sql into the configured DB.
 * Idempotent — all statements use IF NOT EXISTS.
 */
declare(strict_types=1);

define('BASE_PATH', dirname(__DIR__));
require BASE_PATH . '/config/bootstrap.php';

use Spectranox\Core\DB;

$sql = (string)file_get_contents(BASE_PATH . '/schema.sql');
if ($sql === '') { fwrite(STDERR, "schema.sql empty\n"); exit(1); }

// Strip single-line SQL comments line-by-line so they don't poison the splitter.
$lines = preg_split('/\r?\n/', $sql);
$clean = [];
foreach ($lines as $line) {
    $trim = ltrim($line);
    if ($trim === '' || str_starts_with($trim, '--')) continue;
    $clean[] = $line;
}
$sql = implode("\n", $clean);

// Split on a semicolon at end of a line (basic statement terminator).
$statements = preg_split('/;\s*(?=\n|$)/', $sql);

$pdo = DB::pdo();
$ok = 0; $fail = 0;
foreach ($statements as $stmt) {
    $stmt = trim($stmt);
    if ($stmt === '') continue;
    try { $pdo->exec($stmt); $ok++; }
    catch (\PDOException $e) {
        $fail++;
        echo "FAIL: " . substr($stmt, 0, 100) . "...\n  → " . $e->getMessage() . "\n";
    }
}
echo "Applied $ok statements, $fail failed.\n";
