<?php
/**
 * Spectranox security scan (Task 16).
 *
 *   php cli/security_scan.php
 *
 * Runs three local checks for CI / pre-commit:
 *   1. Secret detection across source (core/SecretScanner).
 *   2. Dependency / extension audit against composer.json requirements.
 *   3. Supply-chain note: records composer.lock presence + hash.
 *
 * Exits non-zero if secrets are found or a required extension is missing.
 */
declare(strict_types=1);

define('BASE_PATH', dirname(__DIR__));
require BASE_PATH . '/config/bootstrap.php';

use Spectranox\Core\SecretScanner;

$exit = 0;

echo "── Secret detection ──\n";
$skipDirs = ['.git/', 'vendor/', 'storage/', 'spectranox-deploy/', 'node_modules/', 'tests/'];
$exts = ['php', 'js', 'py', 'sh', 'yml', 'yaml', 'json', 'env', 'ini', 'sql'];
$baseFwd = str_replace('\\', '/', BASE_PATH);
$rii = new RecursiveIteratorIterator(new RecursiveDirectoryIterator(BASE_PATH, FilesystemIterator::SKIP_DOTS));
$secretCount = 0; $scanned = 0;
foreach ($rii as $file) {
    /** @var SplFileInfo $file */
    $path = str_replace('\\', '/', $file->getPathname());
    // Match skip patterns against the path RELATIVE to BASE_PATH (the worktree
    // itself may live under .claude/, which must not blanket-skip everything).
    $rel = ltrim(str_replace($baseFwd, '', $path), '/');
    foreach ($skipDirs as $s) if (str_starts_with($rel, $s)) continue 2;
    $ext = strtolower($file->getExtension());
    if (!in_array($ext, $exts, true) && $file->getFilename() !== '.env') continue;
    if (str_ends_with($rel, '.env.example')) continue;
    if (str_ends_with($rel, 'core/SecretScanner.php')) continue;
    $scanned++;
    $findings = SecretScanner::scan((string)@file_get_contents($file->getPathname()));
    foreach ($findings as $f) {
        $secretCount++;
        echo "  ! {$f['type']}  $rel:{$f['line']}  ({$f['match']})\n";
    }
}
echo "  scanned $scanned files; " . ($secretCount === 0 ? "no secrets found.\n" : "$secretCount potential secret(s).\n");
if ($secretCount > 0) $exit = 1;

echo "\n── Dependency / extension audit ──\n";
$composer = json_decode((string)@file_get_contents(BASE_PATH . '/composer.json'), true) ?: [];
$req = $composer['require'] ?? [];
foreach ($req as $name => $ver) {
    if ($name === 'php') {
        $ok = version_compare(PHP_VERSION, ltrim((string)$ver, '>=^~ '), '>=');
        echo '  ' . ($ok ? '✓' : '✗') . " php $ver (have " . PHP_VERSION . ")\n";
        if (!$ok) $exit = 1;
    } elseif (str_starts_with((string)$name, 'ext-')) {
        $ext = substr((string)$name, 4);
        $ok = extension_loaded($ext);
        echo '  ' . ($ok ? '✓' : '✗') . " ext-$ext\n";
        if (!$ok) $exit = 1;
    }
}

echo "\n── Supply chain ──\n";
$lock = BASE_PATH . '/composer.lock';
if (is_file($lock)) {
    echo '  composer.lock present, sha256=' . substr(hash_file('sha256', $lock), 0, 16) . "…\n";
} else {
    echo "  composer.lock absent — no third-party Composer packages (zero external supply-chain surface).\n";
}

echo "\n" . ($exit === 0 ? "✓ security scan passed\n" : "✗ security scan found issues\n");
exit($exit);
