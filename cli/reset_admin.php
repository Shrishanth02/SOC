<?php
/**
 * Reset / repair admin login.
 *
 * Robust against missing columns, missing tenant, stale rate-limits,
 * broken hashes, MFA enrollment, and locked accounts.
 *
 * Usage:
 *   php cli/reset_admin.php                     # default: admin@spectranox.local
 *   php cli/reset_admin.php admin@spectranox.com
 *
 * Output: prints a fresh password you can use to log in immediately.
 */
declare(strict_types=1);
ini_set('display_errors', '1');
ini_set('display_startup_errors', '1');
error_reporting(E_ALL);

define('BASE_PATH', dirname(__DIR__));
require BASE_PATH . '/config/bootstrap.php';

use Spectranox\Core\{DB, Crypto, Ulid};

$targetEmail = $argv[1] ?? 'admin@spectranox.local';

echo "\n══════════════════════════════════════════════════════\n";
echo "  Spectranox Admin Reset\n";
echo "══════════════════════════════════════════════════════\n\n";

// ── Show current state ──
echo "── Current users ──\n";
$users = DB::all("SELECT id, email, role, status, tenant_id, failed_logins, mfa_enabled FROM users");
if (!$users) {
    echo "  (none)\n";
} else {
    foreach ($users as $u) {
        printf("  %-30s  %-12s  %-8s  tenant=%-26s  fails=%d  mfa=%s\n",
            $u['email'] ?? '?',
            $u['role'] ?? '?',
            $u['status'] ?? '?',
            $u['tenant_id'] ?? '(none)',
            (int)($u['failed_logins'] ?? 0),
            !empty($u['mfa_enabled']) ? 'on' : 'off'
        );
    }
}

echo "\n── Current tenants ──\n";
$tenants = DB::all("SELECT id, name, slug, status FROM tenants");
if (!$tenants) {
    echo "  (none — will create default)\n";
} else {
    foreach ($tenants as $t) {
        printf("  %-26s  name=%-20s  slug=%-15s  status=%s\n",
            $t['id'], $t['name'] ?? '?', $t['slug'] ?? '?', $t['status'] ?? '?');
    }
}

// ── Ensure an active tenant exists ──
$tenant = DB::first("SELECT id FROM tenants WHERE status = 'active' LIMIT 1");
if (!$tenant) {
    echo "\n→ No active tenant found. Creating default tenant…\n";
    $tid = Ulid::generate();
    DB::insert('tenants', [
        'id'         => $tid,
        'name'       => 'Default',
        'slug'       => 'default',
        'status'     => 'active',
        'plan'       => 'enterprise',
        'created_at' => date('Y-m-d H:i:s'),
    ]);
    echo "  ✓ Tenant created: $tid\n";
} else {
    // Ensure the existing one is marked active (in case it was 'pending' or similar)
    DB::run("UPDATE tenants SET status='active' WHERE id = :i", ['i' => $tenant['id']]);
    $tid = $tenant['id'];
    echo "\n→ Using existing tenant: $tid (forced status=active)\n";
}

// ── Reset the admin user ──
$password = 'Admin@' . random_int(10000, 99999);
$hash = Crypto::hashPassword($password);
$now  = date('Y-m-d H:i:s');

$existing = DB::first("SELECT id FROM users WHERE email = :e", ['e' => $targetEmail]);

if ($existing) {
    echo "\n→ Updating existing user $targetEmail (id={$existing['id']})…\n";
    DB::run(
        "UPDATE users
            SET password_hash = :h,
                tenant_id     = :t,
                role          = 'super_admin',
                status        = 'active',
                failed_logins = 0,
                mfa_enabled   = 0,
                mfa_secret    = NULL
          WHERE id = :i",
        ['h' => $hash, 't' => $tid, 'i' => $existing['id']]
    );
    $userId = $existing['id'];
} else {
    echo "\n→ Creating new admin user $targetEmail…\n";
    $userId = Ulid::generate();
    $data = [
        'id'            => $userId,
        'tenant_id'     => $tid,
        'email'         => $targetEmail,
        'password_hash' => $hash,
        'role'          => 'super_admin',
        'display_name'  => 'Admin',
        'status'        => 'active',
        'failed_logins' => 0,
        'mfa_enabled'   => 0,
        'created_at'    => $now,
    ];
    // Probe columns to avoid "unknown column" errors on slightly different schemas
    $cols = array_column(DB::all("SHOW COLUMNS FROM users"), 'Field');
    $data = array_intersect_key($data, array_flip($cols));
    DB::insert('users', $data);
}

// ── Clear rate-limit / login throttle ──
try {
    DB::run("DELETE FROM rate_limits WHERE bucket_key LIKE 'login:%'");
    echo "  ✓ Cleared login rate-limits\n";
} catch (\Throwable $e) {
    // table may not exist on every schema — non-fatal
}

// ── Verify the hash actually verifies the password ──
$check = DB::first("SELECT password_hash FROM users WHERE id = :i", ['i' => $userId]);
$ok = $check && Crypto::verifyPassword($password, $check['password_hash']);

echo "\n══════════════════════════════════════════════════════\n";
if ($ok) {
    echo "  ✓ ADMIN READY TO LOG IN\n";
    echo "──────────────────────────────────────────────────────\n";
    echo "  URL      : " . env('APP_URL', 'https://socastra.spectranox.com') . "/login\n";
    echo "  Email    : $targetEmail\n";
    echo "  Password : $password\n";
    echo "  Tenant   : $tid\n";
    echo "──────────────────────────────────────────────────────\n";
    echo "  ⚠ Change this password immediately after first login.\n";
} else {
    echo "  ✗ Hash verification failed — something is wrong with Crypto class.\n";
    echo "    Check APP_KEY in .env (must be 64+ hex chars).\n";
}
echo "══════════════════════════════════════════════════════\n\n";
