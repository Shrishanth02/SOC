<?php
declare(strict_types=1);

namespace Spectranox\Core;

/**
 * Symmetric crypto (AES-256-GCM), password hashing (Argon2id),
 * HMAC chains, constant-time compares.
 */
final class Crypto
{
    private static function key(): string
    {
        $hex = env('APP_KEY', '');
        if (strlen($hex) < 64) {
            throw new \RuntimeException('APP_KEY must be 64+ hex chars. Run: php cli/keygen.php');
        }
        return hex2bin(substr($hex, 0, 64));
    }

    public static function encrypt(string $plaintext, string $aad = ''): string
    {
        $iv = random_bytes(12);
        $tag = '';
        $ct = openssl_encrypt($plaintext, 'aes-256-gcm', self::key(), OPENSSL_RAW_DATA, $iv, $tag, $aad, 16);
        if ($ct === false) throw new \RuntimeException('encrypt failed');
        return base64_encode($iv . $tag . $ct);
    }

    public static function decrypt(string $blob, string $aad = ''): string
    {
        $raw = base64_decode($blob, true);
        if ($raw === false || strlen($raw) < 28) throw new \RuntimeException('decrypt: bad input');
        $iv  = substr($raw, 0, 12);
        $tag = substr($raw, 12, 16);
        $ct  = substr($raw, 28);
        $pt = openssl_decrypt($ct, 'aes-256-gcm', self::key(), OPENSSL_RAW_DATA, $iv, $tag, $aad);
        if ($pt === false) throw new \RuntimeException('decrypt failed');
        return $pt;
    }

    public static function hashPassword(string $password): string
    {
        return password_hash($password, PASSWORD_ARGON2ID, [
            'memory_cost' => 64 * 1024,
            'time_cost'   => 3,
            'threads'     => 1,
        ]);
    }

    public static function verifyPassword(string $password, string $hash): bool
    {
        return password_verify($password, $hash);
    }

    public static function needsRehash(string $hash): bool
    {
        return password_needs_rehash($hash, PASSWORD_ARGON2ID, [
            'memory_cost' => 64 * 1024,
            'time_cost'   => 3,
            'threads'     => 1,
        ]);
    }

    public static function hmac(string $data, ?string $key = null): string
    {
        return hash_hmac('sha256', $data, $key ?? self::key());
    }

    public static function safeEquals(string $a, string $b): bool
    {
        return hash_equals($a, $b);
    }

    public static function randomToken(int $bytes = 32): string
    {
        return bin2hex(random_bytes($bytes));
    }
}
