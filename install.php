<?php
/**
 * Spectranox Web Installer
 *
 * One-page browser-driven setup for Hostinger / cPanel / any shared host
 * where you can't easily run CLI. Workflow:
 *
 *   Step 1: enter DB host/name/user/password, app URL, admin credentials.
 *   Step 2: installer creates .env, generates APP_KEY + JWT_SECRET,
 *           loads schema.sql, seeds tenant + admin + detections + playbooks,
 *           shows you the API key (ONCE).
 *   Step 3: Self-locks. Delete this file from server when done.
 *
 * SAFETY: refuses to run if a non-empty .env already exists with APP_KEY set,
 * unless ?force=1 is supplied AND a one-time install token in /install.lock matches.
 */
declare(strict_types=1);

session_start();

define('BASE_PATH', __DIR__);
define('INSTALL_LOCK', __DIR__ . '/install.lock');
define('ENV_FILE',     __DIR__ . '/.env');

// ---------- safety ----------
$alreadyInstalled = is_file(ENV_FILE) && str_contains((string)file_get_contents(ENV_FILE), 'APP_KEY=') && !str_contains((string)file_get_contents(ENV_FILE), 'APP_KEY=' . PHP_EOL);
$forceToken       = $_GET['force'] ?? null;
$lockedOut        = $alreadyInstalled && !(is_file(INSTALL_LOCK) && $forceToken && hash_equals(trim((string)file_get_contents(INSTALL_LOCK)), $forceToken));

function html_response(string $body): void {
    header('Content-Type: text/html; charset=utf-8');
    echo <<<HTML
<!doctype html><html><head><meta charset="utf-8"><title>Spectranox Installer</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body{font-family:ui-sans-serif,system-ui;background:#020617;color:#e2e8f0;margin:0;padding:2rem;}
.card{max-width:640px;margin:0 auto;background:#0f172a;border:1px solid #1e293b;border-radius:.75rem;padding:2rem;}
h1{margin:0 0 .5rem;color:#22d3ee}
h2{font-size:1rem;margin:1.5rem 0 .5rem;color:#94a3b8;text-transform:uppercase;letter-spacing:.1em}
label{display:block;margin:.75rem 0 .25rem;font-size:.85rem;color:#cbd5e1}
input,select{width:100%;padding:.5rem .75rem;background:#1e293b;border:1px solid #334155;color:#fff;border-radius:.25rem;box-sizing:border-box;font-family:inherit}
button{background:#06b6d4;color:#020617;font-weight:700;padding:.75rem 1.5rem;border:0;border-radius:.5rem;cursor:pointer;font-size:.95rem;width:100%;margin-top:1rem}
button:hover{background:#22d3ee}
.ok{color:#34d399}.err{color:#fb7185;background:#7f1d1d20;padding:.75rem;border:1px solid #7f1d1d;border-radius:.25rem}
.warn{color:#fbbf24;background:#78350f20;padding:.75rem;border:1px solid #78350f;border-radius:.25rem;margin:1rem 0}
.box{background:#020617;border:1px solid #334155;padding:.75rem;border-radius:.25rem;font-family:ui-monospace,Menlo,monospace;font-size:.8rem;word-break:break-all}
.step{margin:.4rem 0;font-size:.9rem}
.step:before{content:"\\2713 ";color:#34d399;font-weight:700}
.fail:before{content:"\\2717 ";color:#fb7185}
small{color:#64748b}
</style></head><body><div class="card">$body</div></body></html>
HTML;
}

if ($lockedOut) {
    html_response('<h1>Already installed</h1><p>This Spectranox instance has already been configured.</p>
<p class="warn"><strong>Security:</strong> please delete <code>install.php</code> from your web root.</p>
<p>To re-run the installer, place a one-time token in <code>install.lock</code> next to install.php, then visit <code>install.php?force=&lt;your-token&gt;</code>.</p>
<p><a href="/login" style="color:#22d3ee">Go to login →</a></p>');
    exit;
}

// ---------- step 2: handle POST ----------
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $errors = [];
    $f = $_POST;

    foreach (['db_host','db_name','db_user','app_url','admin_user','admin_pass'] as $req) {
        if (empty($f[$req])) $errors[] = "Missing field: $req";
    }
    if (strlen($f['admin_pass'] ?? '') < 8) $errors[] = "Admin password must be at least 8 characters.";

    if (!$errors) {
        try {
            $port = (int)($f['db_port'] ?? 3306);
            $pdo = new PDO("mysql:host={$f['db_host']};port=$port", $f['db_user'], $f['db_pass'] ?? '');
            $pdo->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
        } catch (Throwable $e) {
            $errors[] = "DB connection failed: " . $e->getMessage();
        }
    }

    if (!$errors) {
        // Create database if missing
        $dbName = preg_replace('/[^A-Za-z0-9_]/', '', $f['db_name']);
        try {
            $pdo->exec("CREATE DATABASE IF NOT EXISTS `$dbName` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
            $pdo->exec("USE `$dbName`");
        } catch (Throwable $e) {
            $errors[] = "Cannot create/use database '$dbName': " . $e->getMessage();
        }
    }

    if (!$errors) {
        // Write .env
        $env = is_readable(__DIR__.'/.env.example') ? (string)file_get_contents(__DIR__.'/.env.example') : '';
        $set = function (string $key, string $val) use (&$env): void {
            if (preg_match("/^$key=/m", $env)) $env = preg_replace("/^$key=.*$/m", "$key=$val", $env);
            else $env .= "\n$key=$val\n";
        };
        $set('APP_ENV',            'production');
        $set('APP_DEBUG',          'false');
        $set('APP_URL',            rtrim($f['app_url'], '/'));
        $set('APP_KEY',            bin2hex(random_bytes(32)));
        $set('JWT_SECRET',         bin2hex(random_bytes(48)));
        $set('DB_HOST',            $f['db_host']);
        $set('DB_PORT',            (string)$port);
        $set('DB_NAME',            $dbName);
        $set('DB_USER',            $f['db_user']);
        $set('DB_PASSWORD',        $f['db_pass'] ?? '');
        $set('ENFORCE_HTTPS',      isset($f['enforce_https']) ? 'true' : 'false');
        $set('SESSION_SECURE',     isset($f['enforce_https']) ? 'true' : 'false');
        $set('MAIL_FROM',          $f['mail_from'] ?? 'noreply@example.com');
        $set('SLACK_WEBHOOK',      $f['slack_webhook'] ?? '');
        $set('ANTHROPIC_API_KEY',  $f['anthropic_key'] ?? '');
        $set('SEED_ADMIN_USERNAME',$f['admin_user']);
        $set('SEED_ADMIN_EMAIL',   $f['admin_email'] ?? ($f['admin_user'].'@spectranox.local'));
        $set('SEED_ADMIN_PASSWORD',$f['admin_pass']);
        $set('CRON_SECRET',        bin2hex(random_bytes(16)));
        if (file_put_contents(ENV_FILE, $env) === false) {
            $errors[] = "Cannot write .env (check directory permissions).";
        } else {
            @chmod(ENV_FILE, 0640);
        }
    }

    if (!$errors) {
        // bootstrap now that .env exists
        require_once __DIR__ . '/config/bootstrap.php';

        // Run migrate
        try {
            ob_start(); require __DIR__ . '/cli/migrate.php'; $migrateOut = ob_get_clean();
        } catch (Throwable $e) { $errors[] = "Migrate failed: " . $e->getMessage(); $migrateOut = ''; }
    }

    if (!$errors) {
        // Run seed
        try {
            ob_start(); require __DIR__ . '/cli/seed.php'; $seedOut = ob_get_clean();
        } catch (Throwable $e) { $errors[] = "Seed failed: " . $e->getMessage(); $seedOut = ''; }
    }

    if (!$errors) {
        // Write install lock with a re-install token
        $token = bin2hex(random_bytes(16));
        @file_put_contents(INSTALL_LOCK, $token);
        @chmod(INSTALL_LOCK, 0600);

        // Best-effort: also write storage paths
        foreach (['logs','sessions','exports','evidence','cache'] as $d) @mkdir(__DIR__ . "/storage/$d", 0750, true);

        // Parse the API key out of seed output (printed once)
        $apiKey = null;
        if (preg_match('/API KEY:\s*([a-f0-9]{8}\.[a-f0-9]{56})/i', $seedOut, $m)) $apiKey = $m[1];

        $cronSecret = trim((string)file_get_contents(ENV_FILE));
        if (preg_match('/^CRON_SECRET=(.+)$/m', $cronSecret, $m)) $cronSecret = trim($m[1]); else $cronSecret = '';
        $cronUrl = rtrim($f['app_url'], '/') . '/cron.php?token=' . $cronSecret;

        html_response('<h1>Installation complete</h1>
<div class="step">Database connection verified</div>
<div class="step">.env written</div>
<div class="step">Schema migrated</div>
<div class="step">Default tenant seeded</div>
<div class="step">Admin user created</div>
<div class="step">14 detection rules + 4 playbooks loaded</div>
<div class="step">API key generated</div>

<h2>Save these — shown only once</h2>
<p><strong>Admin login</strong></p>
<div class="box">Username: ' . htmlspecialchars($f['admin_user']) . '<br>URL: ' . htmlspecialchars($f['app_url']) . '/login</div>

<p style="margin-top:1rem"><strong>Tenant API key</strong> (for the sensor and endpoint agents)</p>
<div class="box">' . htmlspecialchars($apiKey ?: '(see installer log)') . '</div>

<p style="margin-top:1rem"><strong>Cron URL</strong> (configure as recurring HTTP fetch every minute via Hostinger hPanel → Cron Jobs)</p>
<div class="box">' . htmlspecialchars($cronUrl) . '</div>

<p class="warn"><strong>Now do this:</strong><br>
1. Delete <code>install.php</code> from your web root (security).<br>
2. Set up the cron URL above (Hostinger: hPanel → Advanced → Cron Jobs → Add new).<br>
3. Go to <a href="/login" style="color:#22d3ee">/login</a> and sign in.<br>
4. Deploy the sensor to your client sites (see <code>docs/CLIENT-INTEGRATION.md</code>).</p>');
        exit;
    }

    // fallthrough to form with errors
    $errBlock = '<div class="err"><strong>Errors:</strong><ul>';
    foreach ($errors as $e) $errBlock .= '<li>' . htmlspecialchars($e) . '</li>';
    $errBlock .= '</ul></div>';
} else {
    $errBlock = '';
}

// ---------- step 1: render form ----------
$defaults = $_POST + [
    'db_host' => 'localhost', 'db_port' => '3306',
    'db_name' => 'spectranox', 'db_user' => '', 'db_pass' => '',
    'app_url' => 'https://' . ($_SERVER['HTTP_HOST'] ?? 'soc.example.com'),
    'admin_user' => 'admin', 'admin_email' => '', 'admin_pass' => '',
    'mail_from' => '', 'slack_webhook' => '', 'anthropic_key' => '',
];

html_response('<h1>Spectranox SOC — Installer</h1>
<p><small>One-time setup. Delete this file when done.</small></p>
' . $errBlock . '
<form method="POST">
  <h2>Database</h2>
  <label>Host</label><input name="db_host" value="' . htmlspecialchars($defaults['db_host']) . '" required>
  <label>Port</label><input name="db_port" value="' . htmlspecialchars($defaults['db_port']) . '">
  <label>Database name</label><input name="db_name" value="' . htmlspecialchars($defaults['db_name']) . '" required>
  <label>Username</label><input name="db_user" value="' . htmlspecialchars($defaults['db_user']) . '" required>
  <label>Password</label><input type="password" name="db_pass" value="' . htmlspecialchars($defaults['db_pass']) . '">

  <h2>Application</h2>
  <label>Public URL</label><input name="app_url" value="' . htmlspecialchars($defaults['app_url']) . '" required>
  <label><input type="checkbox" name="enforce_https" checked> Enforce HTTPS (recommended)</label>

  <h2>Admin user</h2>
  <label>Username</label><input name="admin_user" value="' . htmlspecialchars($defaults['admin_user']) . '" required>
  <label>Email</label><input name="admin_email" type="email" value="' . htmlspecialchars($defaults['admin_email']) . '">
  <label>Password (min 8 chars)</label><input name="admin_pass" type="password" value="' . htmlspecialchars($defaults['admin_pass']) . '" required>

  <h2>Optional integrations</h2>
  <label>Mail "from" address</label><input name="mail_from" value="' . htmlspecialchars($defaults['mail_from']) . '">
  <label>Slack webhook URL</label><input name="slack_webhook" value="' . htmlspecialchars($defaults['slack_webhook']) . '">
  <label>Anthropic API key (enables AI copilot)</label><input name="anthropic_key" value="' . htmlspecialchars($defaults['anthropic_key']) . '">

  <button type="submit">Install Spectranox</button>
</form>');
