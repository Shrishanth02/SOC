<?php
/**
 * Application bootstrap: env loading, autoloader, error handling, session.
 */
declare(strict_types=1);

// ---- Environment loader ----
$envFile = BASE_PATH . '/.env';
if (is_readable($envFile)) {
    foreach (file($envFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES) as $line) {
        $line = trim($line);
        if ($line === '' || $line[0] === '#' || $line[0] === ';') continue;
        [$k, $v] = array_pad(explode('=', $line, 2), 2, '');
        $k = trim($k); $v = trim($v);
        if (strlen($v) >= 2 && (($v[0] === '"' && substr($v, -1) === '"') || ($v[0] === "'" && substr($v, -1) === "'"))) {
            $v = substr($v, 1, -1);
        }
        $_ENV[$k] = $v;
        putenv("$k=$v");
    }
}

function env(string $key, ?string $default = null): ?string {
    return $_ENV[$key] ?? getenv($key) ?: $default;
}

// ---- Autoloader (PSR-4) ----
spl_autoload_register(function (string $class): void {
    $prefixes = [
        'Spectranox\\Core\\'    => BASE_PATH . '/core/',
        'Spectranox\\Modules\\' => BASE_PATH . '/modules/',
    ];
    foreach ($prefixes as $prefix => $dir) {
        if (str_starts_with($class, $prefix)) {
            $relative = substr($class, strlen($prefix));
            $path = $dir . str_replace('\\', '/', $relative) . '.php';
            if (is_file($path)) { require $path; return; }
        }
    }
});

// ---- Timezone ----
date_default_timezone_set(env('APP_TIMEZONE', 'UTC'));

// ---- Error reporting ----
$debug = env('APP_DEBUG', 'false') === 'true';
error_reporting($debug ? E_ALL : E_ERROR | E_WARNING | E_PARSE);
ini_set('display_errors', $debug ? '1' : '0');
ini_set('log_errors', '1');
ini_set('error_log', BASE_PATH . '/storage/logs/php-' . date('Y-m-d') . '.log');

// ---- Session hardening ----
ini_set('session.use_strict_mode', '1');
ini_set('session.cookie_httponly', '1');
ini_set('session.cookie_samesite', env('SESSION_SAMESITE', 'Lax'));
ini_set('session.cookie_secure', env('SESSION_SECURE', 'true') === 'true' ? '1' : '0');
ini_set('session.gc_maxlifetime', (string)((int)env('SESSION_LIFETIME', '480') * 60));
ini_set('session.save_path', BASE_PATH . '/storage/sessions');

// ---- Hide server identity ----
header_remove('X-Powered-By');

// ---- Security headers (also set via .htaccess; redundancy is fine) ----
if (!headers_sent()) {
    if (env('ENABLE_HSTS', 'true') === 'true') {
        header('Strict-Transport-Security: max-age=63072000; includeSubDomains; preload');
    }
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    header("Content-Security-Policy: default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; font-src 'self' data:; frame-ancestors 'none'; base-uri 'self'; form-action 'self'");
    header('Permissions-Policy: geolocation=(), microphone=(), camera=(), payment=()');
}

// ---- HTTPS enforcement ----
if (env('ENFORCE_HTTPS', 'true') === 'true' && env('APP_ENV') === 'production') {
    $isHttps = (
        ($_SERVER['HTTPS'] ?? '') === 'on' ||
        ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https' ||
        (int)($_SERVER['SERVER_PORT'] ?? 80) === 443
    );
    if (!$isHttps && PHP_SAPI !== 'cli') {
        header('Location: https://' . ($_SERVER['HTTP_HOST'] ?? 'localhost') . ($_SERVER['REQUEST_URI'] ?? '/'), true, 301);
        exit;
    }
}

// ---- Ensure storage dirs ----
foreach (['logs', 'sessions', 'exports', 'evidence', 'cache'] as $dir) {
    $p = BASE_PATH . '/storage/' . $dir;
    if (!is_dir($p)) @mkdir($p, 0750, true);
}
