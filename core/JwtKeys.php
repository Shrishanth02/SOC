<?php
declare(strict_types=1);

namespace Spectranox\Core;

/**
 * JWT signing-key management with rotation.
 *
 * Keys live in `jwt_keys` (secret encrypted at rest via Crypto/AES-256-GCM).
 * Tokens carry the key id (`kid`) in their header so verification can pick the
 * right key even mid-rotation. Backward compatible: if no DB key exists yet,
 * the legacy `JWT_SECRET` env value is used (kid `env`), so existing tokens and
 * config keep working with zero migration.
 *
 * Rotation flow:
 *   1. rotate() inserts a new active key and marks the previous active one
 *      'retiring' (still accepted for verification, no longer used to sign).
 *   2. After all old tokens expire, retire('kid') flips it to 'retired'
 *      (no longer accepted) — typically run by the worker.
 */
final class JwtKeys
{
    /** @var array<string,string>|null kid => raw secret (decrypted), cached per-request */
    private static ?array $cache = null;

    /** The key to sign new tokens with: [kid, secret]. */
    public static function signingKey(): array
    {
        $keys = self::all();
        foreach ($keys as $kid => $k) {
            if ($k['status'] === 'active') return [$kid, $k['secret']];
        }
        // No active DB key — fall back to env (backward compatibility).
        $env = (string)env('JWT_SECRET', '');
        if (strlen($env) >= 32) return ['env', $env];
        throw new \RuntimeException('No active JWT signing key and JWT_SECRET unset');
    }

    /** Resolve a kid to its secret for verification, or null if unknown/retired. */
    public static function verificationKey(?string $kid): ?string
    {
        if ($kid === null || $kid === 'env') {
            $env = (string)env('JWT_SECRET', '');
            return strlen($env) >= 32 ? $env : null;
        }
        $keys = self::all();
        if (!isset($keys[$kid])) return null;
        if ($keys[$kid]['status'] === 'retired') return null;
        return $keys[$kid]['secret'];
    }

    /** Create a new active signing key; demote the current active to retiring. */
    public static function rotate(): string
    {
        $kid    = substr(bin2hex(random_bytes(8)), 0, 16);
        $secret = bin2hex(random_bytes(48));
        DB::transaction(function () use ($kid, $secret) {
            DB::run("UPDATE jwt_keys SET status='retiring' WHERE status='active'");
            DB::insert('jwt_keys', [
                'kid'        => $kid,
                'secret_enc' => Crypto::encrypt($secret),
                'algorithm'  => 'HS256',
                'status'     => 'active',
            ]);
        });
        self::$cache = null;
        Audit::log('auth.jwt.key_rotated', 'jwt_key', $kid, 'success');
        return $kid;
    }

    public static function retire(string $kid): void
    {
        DB::run("UPDATE jwt_keys SET status='retired', retired_at=NOW() WHERE kid=:k", ['k' => $kid]);
        self::$cache = null;
    }

    /** @return array<string,array{secret:string,status:string}> */
    private static function all(): array
    {
        if (self::$cache !== null) return self::$cache;
        self::$cache = [];
        // Degrade to pure-env mode if the DB is unreachable (non-fatal) or the
        // operator has disabled rotation.
        if (env('JWT_KEY_ROTATION', 'on') !== 'on' || !DB::available()) {
            return self::$cache = [];
        }
        try {
            $rows = DB::all("SELECT kid, secret_enc, status FROM jwt_keys WHERE status <> 'retired'");
        } catch (\Throwable $e) {
            // jwt_keys table not migrated yet — pure env mode.
            return self::$cache = [];
        }
        foreach ($rows as $r) {
            try {
                self::$cache[$r['kid']] = [
                    'secret' => Crypto::decrypt((string)$r['secret_enc']),
                    'status' => $r['status'],
                ];
            } catch (\Throwable $e) {
                Logger::error('jwt_key_decrypt_failed', ['kid' => $r['kid']]);
            }
        }
        return self::$cache;
    }
}
