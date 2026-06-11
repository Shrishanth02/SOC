<?php
/**
 * Spectranox cron endpoint — for hosts that can't run PHP CLI on schedule.
 *
 * Hostinger setup:
 *   hPanel → Advanced → Cron Jobs → Add new
 *   Command: wget -q -O - "https://your-host/cron.php?token=<CRON_SECRET>"
 *   Schedule: every 1 minute
 *
 * Token comes from .env (CRON_SECRET=...). Requests without the right token
 * are rejected to prevent abuse.
 */
declare(strict_types=1);

define('BASE_PATH', __DIR__);
require __DIR__ . '/config/bootstrap.php';

header('Content-Type: text/plain; charset=utf-8');

$secret = env('CRON_SECRET', '');
$provided = $_GET['token'] ?? '';

if (!$secret || !hash_equals($secret, (string)$provided)) {
    http_response_code(403);
    echo "forbidden\n";
    exit;
}

// Localhost / scheduled host also welcome (defensive)
@set_time_limit(120);

// Reuse the same worker logic
require __DIR__ . '/cli/worker.php';
