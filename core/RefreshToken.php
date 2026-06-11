<?php
declare(strict_types=1);

namespace Spectranox\Core;

/**
 * Opaque refresh tokens with rotation and reuse detection.
 *
 * Each refresh is single-use: presenting it mints a new token in the same
 * "family" and marks the old one used. If a token that has already been used
 * is presented again (replay / theft), the entire family is revoked — the
 * canonical OAuth refresh-token-reuse defense.
 *
 * The wire token is `<id>.<secret>`; only sha256(secret) is stored.
 */
final class RefreshToken
{
    private static function ttl(): int
    {
        // Honor the existing JWT_REFRESH_TTL config option (seconds); default 30d.
        return (int)env('JWT_REFRESH_TTL', (string)(60 * 60 * 24 * 30));
    }

    /** Issue a brand-new family (called at login). Returns the wire token. */
    public static function issue(array $user, ?string $sessionId = null): string
    {
        $family = Ulid::generate();
        return self::mint($user, $family, null, $sessionId);
    }

    /**
     * Rotate a presented token. Returns [user, wireToken] on success, or null
     * on any failure (invalid / expired / revoked). On reuse, revokes family.
     */
    public static function rotate(string $wire): ?array
    {
        [$id, $secret] = array_pad(explode('.', $wire, 2), 2, '');
        if ($id === '' || $secret === '') return null;

        $row = DB::first("SELECT * FROM refresh_tokens WHERE id = :i", ['i' => $id]);
        if (!$row) return null;
        if (!hash_equals((string)$row['token_hash'], hash('sha256', $secret))) return null;

        if ($row['revoked_at'] !== null) return null;
        if (strtotime((string)$row['expires_at']) < time()) return null;

        // Reuse detection: a token already rotated is being presented again.
        if ($row['used_at'] !== null) {
            self::revokeFamily((string)$row['family_id'], 'reuse_detected');
            Audit::log('auth.refresh.reuse_detected', 'refresh_token', $id, 'denied',
                       ['family' => $row['family_id'], 'user' => $row['user_id']]);
            return null;
        }

        $user = DB::first("SELECT * FROM users WHERE id = :i AND status='active'", ['i' => $row['user_id']]);
        if (!$user) return null;

        return DB::transaction(function () use ($row, $user, $id) {
            DB::run("UPDATE refresh_tokens SET used_at = NOW() WHERE id = :i", ['i' => $id]);
            $wire = self::mint($user, (string)$row['family_id'], $id, $row['session_id']);
            return ['user' => $user, 'token' => $wire];
        });
    }

    public static function revokeFamily(string $familyId, string $reason = 'manual'): int
    {
        return DB::run("UPDATE refresh_tokens SET revoked_at = NOW()
                         WHERE family_id = :f AND revoked_at IS NULL",
                       ['f' => $familyId])->rowCount();
    }

    public static function revokeForUser(string $userId): int
    {
        return DB::run("UPDATE refresh_tokens SET revoked_at = NOW()
                         WHERE user_id = :u AND revoked_at IS NULL",
                       ['u' => $userId])->rowCount();
    }

    private static function mint(array $user, string $family, ?string $parent, ?string $sessionId): string
    {
        $id     = Ulid::generate();
        $secret = bin2hex(random_bytes(32));
        DB::insert('refresh_tokens', [
            'id'         => $id,
            'tenant_id'  => $user['tenant_id'],
            'user_id'    => $user['id'],
            'family_id'  => $family,
            'token_hash' => hash('sha256', $secret),
            'parent_id'  => $parent,
            'session_id' => $sessionId,
            'expires_at' => date('Y-m-d H:i:s', time() + self::ttl()),
        ]);
        return "$id.$secret";
    }
}
