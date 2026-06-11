<?php
declare(strict_types=1);
ini_set('display_errors', '1');
define('BASE_PATH', dirname(__DIR__));
require BASE_PATH . '/config/bootstrap.php';
use Spectranox\Core\{DB, Ulid, Crypto};

$name = $argv[1] ?? 'client-test-' . date('Ymd-His');

// Find any active tenant
$tenant = DB::first("SELECT id, name FROM tenants WHERE status='active' LIMIT 1");
if (!$tenant) { echo "✗ no active tenant — run cli/seed.php\n"; exit(1); }

// Generate the key
$prefix = bin2hex(random_bytes(4));         // 8 hex chars
$secret = bin2hex(random_bytes(24));        // 48 hex chars
$fullKey = $prefix . '.' . $secret;
$hash    = Crypto::hashPassword($secret);

// Probe columns to handle schema variants
$cols = array_column(DB::all("SHOW COLUMNS FROM api_keys"), 'Field');
$data = [
    'id'         => Ulid::generate(),
    'tenant_id'  => $tenant['id'],
    'name'       => $name,
    'prefix'     => $prefix,
    'key_hash'   => $hash,
    'scopes'     => json_encode(['ingest', 'agent']),
    'created_at' => date('Y-m-d H:i:s'),
    'status'     => 'active',
];
$data = array_intersect_key($data, array_flip($cols));

try {
    DB::insert('api_keys', $data);
} catch (\Throwable $e) {
    echo "✗ insert failed: " . $e->getMessage() . "\n";
    echo "  table columns: " . implode(', ', $cols) . "\n";
    exit(1);
}

echo "\n";
echo "════════════════════════════════════════════════════════════════════\n";
echo "  ✓ NEW API KEY CREATED\n";
echo "════════════════════════════════════════════════════════════════════\n";
echo "  Name   : $name\n";
echo "  Tenant : " . $tenant['name'] . " (" . $tenant['id'] . ")\n";
echo "  Prefix : $prefix\n";
echo "\n";
echo "  ┌──────────── FULL KEY (copy entire line below) ──────────┐\n";
echo "\n";
echo "    $fullKey\n";
echo "\n";
echo "  └─────────────────────────────────────────────────────────┘\n";
echo "\n";
echo "  This is the ONLY time you'll see the full key.\n";
echo "  Paste it into your client's .htaccess as SPECTRA_API_KEY\n";
echo "════════════════════════════════════════════════════════════════════\n\n";
