<?php
/**
 * cli/notify_setup.php — idempotent production notification setup.
 *
 *   php cli/notify_setup.php
 *
 * 1. Seeds the severity routing matrix into system_settings (notify.routing).
 * 2. Registers the "High Alert Auto-Case" builtin playbook (if absent).
 * 3. Creates DISABLED channel templates (email/slack/teams) per tenant.
 *
 * Channels are created DISABLED with empty config on purpose: an operator must
 * paste the real endpoint (SMTP recipient / Slack or Teams webhook URL) and set
 * enabled=1 to activate delivery. No credentials are invented here.
 */
declare(strict_types=1);

define('BASE_PATH', dirname(__DIR__));
define('SPECTRANOX_START', microtime(true));
require BASE_PATH . '/config/bootstrap.php';

use Spectranox\Core\{DB, Ulid};

$matrix = [
    'CRITICAL' => ['email', 'teams', 'slack', 'case'],
    'HIGH'     => ['email', 'case'],
    'MEDIUM'   => ['dashboard', 'digest'],
    'LOW'      => ['dashboard'],
    'INFO'     => ['dashboard'],
];

// 1) routing matrix ----------------------------------------------------------
$exists = DB::value("SELECT k FROM system_settings WHERE k = 'notify.routing'");
if ($exists) {
    DB::run("UPDATE system_settings SET v = :v, updated_at = NOW() WHERE k = 'notify.routing'", ['v' => json_encode($matrix)]);
    echo "matrix: updated notify.routing\n";
} else {
    DB::insert('system_settings', ['k' => 'notify.routing', 'v' => json_encode($matrix), 'updated_at' => date('Y-m-d H:i:s')]);
    echo "matrix: inserted notify.routing\n";
}

// 2) HIGH auto-case playbook -------------------------------------------------
$pbFile = BASE_PATH . '/data_playbooks/builtin/high_alert_autocase.json';
$j = json_decode((string)file_get_contents($pbFile), true);
$name = $j['name'] ?? 'High Alert Auto-Case';
$pbExists = DB::value("SELECT id FROM playbooks WHERE name = :n", ['n' => $name]);
if ($pbExists) {
    echo "playbook: '$name' already present ($pbExists)\n";
} else {
    $pid = Ulid::generate();
    DB::insert('playbooks', [
        'id'           => $pid,
        'tenant_id'    => null,
        'name'         => $name,
        'description'  => $j['description'] ?? null,
        'trigger_json' => json_encode($j['trigger'] ?? ['type' => 'manual']),
        'graph_json'   => json_encode($j['graph'] ?? []),
        'enabled'      => !empty($j['enabled']) ? 1 : 0,
    ]);
    echo "playbook: inserted '$name' ($pid)\n";
}

// 3) disabled channel templates per tenant -----------------------------------
$templates = [
    ['type' => 'email', 'name' => 'Default Email', 'config' => ['to' => '']],
    ['type' => 'slack', 'name' => 'Default Slack', 'config' => ['webhook' => '']],
    ['type' => 'teams', 'name' => 'Default Teams', 'config' => ['webhook' => '']],
];
$tenants = DB::all("SELECT id, name FROM tenants ORDER BY created_at");
foreach ($tenants as $t) {
    foreach ($templates as $tpl) {
        $has = DB::value(
            "SELECT id FROM notification_channels WHERE tenant_id = :t AND type = :ty",
            ['t' => $t['id'], 'ty' => $tpl['type']]
        );
        if ($has) { echo "channel: {$t['name']}/{$tpl['type']} exists ($has)\n"; continue; }
        $cid = Ulid::generate();
        DB::insert('notification_channels', [
            'id'        => $cid,
            'tenant_id' => $t['id'],
            'type'      => $tpl['type'],
            'name'      => $tpl['name'],
            'config'    => json_encode($tpl['config']),
            'enabled'   => 0,
        ]);
        echo "channel: created DISABLED {$t['name']}/{$tpl['type']} ($cid)\n";
    }
}

echo "\nDone. Next steps to ACTIVATE delivery:\n";
echo "  - Email:  set MAIL_HOST/MAIL_PORT/MAIL_USER/MAIL_PASSWORD/MAIL_FROM in .env,\n";
echo "            then set the channel config {\"to\":\"soc@yourco\"} and enabled=1.\n";
echo "  - Slack:  set channel config {\"webhook\":\"https://hooks.slack.com/...\"} and enabled=1.\n";
echo "  - Teams:  set channel config {\"webhook\":\"https://...webhook.office.com/...\"} and enabled=1.\n";
