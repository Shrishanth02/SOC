<?php
/**
 * Generate APP_KEY and JWT_SECRET in .env (creates from .env.example if missing).
 */
declare(strict_types=1);

$base = dirname(__DIR__);
$env  = $base . '/.env';
$tpl  = $base . '/.env.example';

if (!is_file($env)) {
    if (!is_file($tpl)) { fwrite(STDERR, "Neither .env nor .env.example found.\n"); exit(1); }
    copy($tpl, $env);
    echo "Created .env from .env.example\n";
}

$content = (string)file_get_contents($env);

$replace = function (string $key, string $value) use (&$content): void {
    if (preg_match("/^$key=/m", $content)) {
        $content = preg_replace("/^$key=.*$/m", "$key=$value", $content) ?? $content;
    } else {
        $content .= "\n$key=$value\n";
    }
};

$replace('APP_KEY',    bin2hex(random_bytes(32)));
$replace('JWT_SECRET', bin2hex(random_bytes(48)));

file_put_contents($env, $content);
chmod($env, 0640);
echo "APP_KEY and JWT_SECRET set in .env\n";
