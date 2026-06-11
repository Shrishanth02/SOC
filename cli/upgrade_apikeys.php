<?php
declare(strict_types=1);
ini_set('display_errors', '1');
define('BASE_PATH', dirname(__DIR__));
require BASE_PATH . '/config/bootstrap.php';
use Spectranox\Core\DB;

$cols = array_column(DB::all("SHOW COLUMNS FROM api_keys"), 'Field');
echo "Existing columns: " . implode(', ', $cols) . "\n\n";

if (!in_array('key_encrypted', $cols)) {
    DB::run("ALTER TABLE api_keys ADD COLUMN key_encrypted TEXT NULL AFTER key_hash");
    echo "✓ Added key_encrypted column\n";
} else {
    echo "  key_encrypted already exists\n";
}

echo "\nSchema upgraded.\n";
