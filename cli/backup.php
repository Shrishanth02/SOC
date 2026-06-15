<?php
/**
 * cli/backup.php — database backup (mysqldump -> gzip), stored OUTSIDE the webroot.
 *
 * Schedule (hPanel cron, e.g. daily 03:00):
 *   /usr/bin/php /home/.../public_html/cli/backup.php >> storage/logs/backup.log 2>&1
 *
 * Backups go to  <domain>/backups/  (one level ABOVE public_html) so they are
 * never web-accessible. Retains RETENTION_BACKUPS (default 14) most-recent files.
 * Credentials are passed via a 0600 defaults-extra-file, never on the command line.
 */
declare(strict_types=1);

define('BASE_PATH', dirname(__DIR__));
define('SPECTRANOX_START', microtime(true));
require BASE_PATH . '/config/bootstrap.php';

$host = env('DB_HOST', '127.0.0.1');
$port = env('DB_PORT', '3306');
$name = env('DB_NAME', '');
$user = env('DB_USER', '');
$pass = env('DB_PASSWORD', env('DB_PASS', ''));
if ($name === '' || $user === '') { fwrite(STDERR, "db not configured\n"); exit(1); }

$dump = trim((string)shell_exec('command -v mysqldump'));
if ($dump === '') { fwrite(STDERR, "mysqldump not found\n"); exit(1); }

$outDir = dirname(BASE_PATH) . '/backups';            // outside webroot
if (!is_dir($outDir)) @mkdir($outDir, 0700, true);
@chmod($outDir, 0700);

$stamp = date('Ymd-His');
$file  = "$outDir/spectranox-$stamp.sql.gz";

// 0600 defaults file so the password never appears in argv / process list.
$cnf = tempnam(sys_get_temp_dir(), 'sxbk');
file_put_contents($cnf, "[mysqldump]\nuser=$user\npassword=\"$pass\"\nhost=$host\nport=$port\n");
@chmod($cnf, 0600);

$cmd = sprintf(
    '%s --defaults-extra-file=%s --single-transaction --quick --routines --triggers %s 2>%s | gzip > %s',
    escapeshellarg($dump), escapeshellarg($cnf), escapeshellarg($name),
    escapeshellarg($cnf . '.err'), escapeshellarg($file)
);
$t0 = microtime(true);
exec($cmd, $o, $rc);
$err = @file_get_contents($cnf . '.err');
@unlink($cnf); @unlink($cnf . '.err');

$size = is_file($file) ? filesize($file) : 0;
if ($rc !== 0 || $size < 100) {
    @unlink($file);
    fwrite(STDERR, "backup failed (rc=$rc): " . trim((string)$err) . "\n");
    exit(1);
}
@chmod($file, 0600);

// Retention — keep N most-recent backups.
$keep = (int)env('RETENTION_BACKUPS', '14');
$all = glob("$outDir/spectranox-*.sql.gz") ?: [];
rsort($all);
foreach (array_slice($all, $keep) as $old) @unlink($old);

printf("[%s] backup ok: %s (%s bytes, %.1fs) — %d retained\n",
    date('c'), basename($file), number_format($size), microtime(true) - $t0, min(count($all), $keep));
