<?php
/**
 * Seed default tenant, admin user, built-in detections and playbooks.
 * Safe to run multiple times — uses INSERT IGNORE / upsert.
 */
declare(strict_types=1);

define('BASE_PATH', dirname(__DIR__));
require BASE_PATH . '/config/bootstrap.php';

use Spectranox\Core\{DB, Crypto, Ulid, Sigma};

echo "Seeding Spectranox...\n";

// ---- Seed-anchor tenant ----
// Global content (detections, feeds, hunt packs) is tenant_id=NULL, but the seed
// admin needs a home tenant. Only bootstrap a 'default' tenant on a truly fresh
// install; if any tenant already exists, anchor the seed to it so a re-run never
// resurrects a removed 'default'.
$tenantId = DB::value("SELECT id FROM tenants WHERE slug='default'");
if (!$tenantId) {
    $tenantId = DB::value("SELECT id FROM tenants ORDER BY created_at LIMIT 1");
    if ($tenantId) {
        echo "  · using existing tenant as seed anchor ($tenantId) — 'default' not recreated\n";
    } else {
        $tenantId = Ulid::generate();
        DB::insert('tenants', [
            'id'   => $tenantId,
            'slug' => 'default',
            'name' => 'Default Tenant',
            'tier' => 'enterprise',
        ]);
        echo "  + tenant 'default' created ($tenantId)\n";
    }
} else {
    echo "  · tenant 'default' exists ($tenantId)\n";
}

// ---- Admin user ----
// Honor env overrides for repeatable seeds:
//   SEED_ADMIN_USERNAME, SEED_ADMIN_PASSWORD, SEED_ADMIN_EMAIL
$adminUsername = env('SEED_ADMIN_USERNAME', 'admin');
$adminEmail    = env('SEED_ADMIN_EMAIL', 'admin@spectranox.local');
$adminPw       = env('SEED_ADMIN_PASSWORD', null);

$admin = DB::first(
    "SELECT id FROM users WHERE tenant_id=:t AND (email=:e OR username=:u)",
    ['t' => $tenantId, 'e' => $adminEmail, 'u' => $adminUsername]
);

$pw = null;
if (!$admin) {
    $pw = $adminPw ?: bin2hex(random_bytes(8));
    DB::insert('users', [
        'id'              => Ulid::generate(),
        'tenant_id'       => $tenantId,
        'email'           => $adminEmail,
        'username'        => $adminUsername,
        'password_hash'   => Crypto::hashPassword($pw),
        'display_name'    => 'Default Admin',
        'role'            => 'super_admin',
        'status'          => 'active',
        'password_set_at' => date('Y-m-d H:i:s'),
    ]);
    echo "  + admin user created — login: $adminUsername / $pw\n";
} else {
    // If the admin already exists AND we were given a password, reset it (useful for re-runs)
    if ($adminPw) {
        DB::update('users', [
            'password_hash'   => Crypto::hashPassword($adminPw),
            'status'          => 'active',
            'failed_logins'   => 0,
            'password_set_at' => date('Y-m-d H:i:s'),
        ], ['id' => $admin['id']]);
        echo "  · admin user exists — password reset to provided value\n";
    } else {
        echo "  · admin user exists (no password change)\n";
    }
}

// ---- API key ----
$keyExists = DB::value("SELECT id FROM api_keys WHERE tenant_id=:t AND name='Default Ingest Key'", ['t' => $tenantId]);
$apiKeyOut = null;
if (!$keyExists) {
    $prefix = substr(bin2hex(random_bytes(8)), 0, 8);
    $secret = bin2hex(random_bytes(28));
    DB::insert('api_keys', [
        'id'       => Ulid::generate(),
        'tenant_id'=> $tenantId,
        'name'     => 'Default Ingest Key',
        'prefix'   => $prefix,
        'key_hash' => Crypto::hashPassword($secret),
        'scopes'   => json_encode(['events:write','agent:report']),
    ]);
    $apiKeyOut = "$prefix.$secret";
    echo "  + API key created — store it now: $apiKeyOut\n";
} else {
    echo "  · API key exists (regenerate in admin UI if you lost the secret)\n";
}

// ---- Built-in detections ----
$dir = BASE_PATH . '/data_detections/builtin';
$loaded = 0;
if (is_dir($dir)) {
    foreach (glob($dir . '/*.yml') as $f) {
        $yaml = (string)file_get_contents($f);
        try {
            $parsed = Sigma::parseYaml($yaml);
            $sid = $parsed['id'] ?? basename($f);
            $exists = DB::value("SELECT id FROM detections WHERE sigma_id=:s AND tenant_id IS NULL", ['s' => $sid]);
            if ($exists) continue;
            $tagsArr = (array)($parsed['tags'] ?? []);
            $tactics = []; $techniques = [];
            foreach ($tagsArr as $t) {
                if (preg_match('/^attack\.(t\d+(\.\d+)?)$/i', $t, $m)) $techniques[] = strtoupper($m[1]);
                elseif (str_starts_with($t, 'attack.')) $tactics[] = substr($t, 7);
            }
            DB::insert('detections', [
                'id'               => Ulid::generate(),
                'tenant_id'        => null,
                'sigma_id'         => $sid,
                'title'            => $parsed['title'] ?? 'Untitled',
                'description'      => $parsed['description'] ?? null,
                'author'           => $parsed['author'] ?? 'Spectranox',
                'severity'         => strtoupper((string)($parsed['level'] ?? 'MEDIUM')),
                'status'           => 'production',
                'category'         => $parsed['logsource']['category'] ?? null,
                'mitre_tactics'    => json_encode($tactics),
                'mitre_techniques' => json_encode($techniques),
                'log_source'       => $parsed['logsource']['category'] ?? null,
                'rule_yaml'        => $yaml,
                'rule_compiled'    => json_encode($parsed),
            ]);
            $loaded++;
        } catch (\Throwable $e) {
            echo "  ! failed to load " . basename($f) . ": " . $e->getMessage() . "\n";
        }
    }
}
echo "  + loaded $loaded built-in detection rules\n";

// ---- Built-in YARA content rules (Task 1, Detection Engine 3.0) ----
try {
    $yn = \Spectranox\Modules\Detection\Yara::importDir(BASE_PATH . '/data_detections/yara');
    echo "  + loaded $yn built-in YARA rules\n";
} catch (\Throwable $e) {
    echo "  · YARA rules skipped (" . $e->getMessage() . ")\n";
}

// ---- Built-in playbooks ----
$pbDir = BASE_PATH . '/data_playbooks/builtin';
$pbLoaded = 0;
if (is_dir($pbDir)) {
    foreach (glob($pbDir . '/*.json') as $f) {
        $j = json_decode((string)file_get_contents($f), true);
        if (!is_array($j)) continue;
        $name = $j['name'] ?? basename($f);
        $exists = DB::value("SELECT id FROM playbooks WHERE name=:n AND (tenant_id IS NULL OR tenant_id=:t)", ['n' => $name, 't' => $tenantId]);
        if ($exists) continue;
        DB::insert('playbooks', [
            'id'           => Ulid::generate(),
            'tenant_id'    => null,
            'name'         => $name,
            'description'  => $j['description'] ?? null,
            'trigger_json' => json_encode($j['trigger'] ?? ['type' => 'manual']),
            'graph_json'   => json_encode($j['graph'] ?? []),
            'enabled'      => !empty($j['enabled']) ? 1 : 0,
        ]);
        $pbLoaded++;
    }
}
echo "  + loaded $pbLoaded built-in playbooks\n";

// ---- Built-in global threat-intel feeds (free, no API key) ----
// Pulled by the worker (FeedRunner::runDue, off the ingestion hot path) and
// scored/aged by Intel\Aging. tenant_id NULL = visible to every tenant.
$builtinFeeds = [
    // [name, provider, url, format, refresh_minutes]
    ['abuse.ch Feodo Tracker C2',  'abuse.ch',     'https://feodotracker.abuse.ch/downloads/ipblocklist.txt',                         'plain', 120],
    ['abuse.ch URLhaus (online)',  'abuse.ch',     'https://urlhaus.abuse.ch/downloads/text_online/',                                 'plain', 120],
    ['blocklist.de attackers',     'blocklist.de', 'https://lists.blocklist.de/lists/all.txt',                                        'plain', 360],
    ['CISA KEV Catalog',           'cisa',         'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', 'kev', 1440],
];
$feedSeeded = 0;
foreach ($builtinFeeds as [$fname, $fprovider, $furl, $fformat, $frefresh]) {
    $exists = DB::value("SELECT id FROM intel_feeds WHERE tenant_id IS NULL AND name = :n", ['n' => $fname]);
    if ($exists) continue;
    DB::insert('intel_feeds', [
        'id'              => Ulid::generate(),
        'tenant_id'       => null,
        'name'            => $fname,
        'provider'        => $fprovider,
        'url'             => $furl,
        'format'          => $fformat,
        'enabled'         => 1,
        'refresh_minutes' => $frefresh,
    ]);
    $feedSeeded++;
}
echo "  + seeded $feedSeeded built-in threat-intel feeds\n";

// ---- Built-in threat-hunt packs ----
$huntSeeded = \Spectranox\Modules\Hunt\Manager::seedBuiltins(BASE_PATH . '/data_hunts/builtin');
echo "  + seeded $huntSeeded built-in hunt packs\n";

// ---- Notification channel from .env ----
if (env('SLACK_WEBHOOK', '')) {
    $exists = DB::value("SELECT id FROM notification_channels WHERE tenant_id=:t AND type='slack'", ['t' => $tenantId]);
    if (!$exists) {
        DB::insert('notification_channels', [
            'id'        => Ulid::generate(),
            'tenant_id' => $tenantId,
            'type'      => 'slack',
            'name'      => 'Default Slack',
            'config'    => json_encode(['webhook' => env('SLACK_WEBHOOK')]),
        ]);
        echo "  + Slack channel registered from .env\n";
    }
}

echo "\nDone.\n";
if ($pw) echo "ADMIN LOGIN: admin@spectranox.local / $pw\n";
if ($apiKeyOut) echo "API KEY: $apiKeyOut  (store securely — not shown again)\n";
