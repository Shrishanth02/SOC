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
echo "Applied $ok statements, $fail failed (schema.sql).\n";

// ---- Numbered migrations under migrations/ ----
// Idempotent: each file is recorded in schema_migrations once it succeeds.
// Within a file, statements that fail with "duplicate column/key/table" are
// tolerated so additive re-runs are safe.
$pdo->exec("CREATE TABLE IF NOT EXISTS schema_migrations (
  version    VARCHAR(190) NOT NULL PRIMARY KEY,
  applied_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB");

$migDir = BASE_PATH . '/migrations';
$files = is_dir($migDir) ? glob($migDir . '/*.sql') : [];
sort($files, SORT_STRING);

$tolerable = ['Duplicate column', 'Duplicate key', 'already exists', 'Multiple primary key', 'check that column/key exists'];
foreach ($files as $file) {
    $version = basename($file, '.sql');
    $done = DB::value("SELECT version FROM schema_migrations WHERE version = :v", ['v' => $version]);
    if ($done !== null) { echo "SKIP $version (already applied)\n"; continue; }

    $raw = (string)file_get_contents($file);
    $mlines = preg_split('/\r?\n/', $raw);
    $mclean = [];
    foreach ($mlines as $ln) {
        $t = ltrim($ln);
        if ($t === '' || str_starts_with($t, '--')) continue;
        $mclean[] = $ln;
    }
    $mstatements = preg_split('/;\s*(?=\n|$)/', implode("\n", $mclean));

    $mok = 0; $mfail = 0;
    foreach ($mstatements as $s) {
        $s = trim($s);
        if ($s === '') continue;
        try { $pdo->exec($s); $mok++; }
        catch (\PDOException $e) {
            $msg = $e->getMessage();
            $tol = false;
            foreach ($tolerable as $needle) { if (stripos($msg, $needle) !== false) { $tol = true; break; } }
            if ($tol) { $mok++; continue; }
            $mfail++;
            echo "  FAIL [$version]: " . substr($s, 0, 90) . "...\n    → $msg\n";
        }
    }
    if ($mfail === 0) {
        DB::run("INSERT INTO schema_migrations (version) VALUES (:v)", ['v' => $version]);
        echo "OK   $version ($mok statements)\n";
    } else {
        echo "PARTIAL $version — not recorded; fix errors and re-run.\n";
    }
}
echo "Migrations complete.\n";
