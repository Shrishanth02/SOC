<?php
declare(strict_types=1);

namespace Spectranox\Core;

final class Csrf
{
    public static function token(): string
    {
        if (session_status() !== PHP_SESSION_ACTIVE) session_start();
        if (empty($_SESSION['_csrf'])) {
            $_SESSION['_csrf'] = bin2hex(random_bytes(32));
        }
        return $_SESSION['_csrf'];
    }

    public static function check(?string $supplied): bool
    {
        if (session_status() !== PHP_SESSION_ACTIVE) session_start();
        $token = $_SESSION['_csrf'] ?? '';
        return $supplied !== null && $token !== '' && hash_equals($token, $supplied);
    }

    public static function field(): string
    {
        $t = htmlspecialchars(self::token(), ENT_QUOTES, 'UTF-8');
        return "<input type=\"hidden\" name=\"_csrf\" value=\"$t\">";
    }

    public static function header(): string
    {
        return self::token();
    }
}
