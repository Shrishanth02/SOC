<?php
declare(strict_types=1);

namespace Spectranox\Core;

/**
 * Server-side session registry layered on top of PHP sessions.
 *
 * Provides what raw PHP sessions cannot: a queryable list of a user's active
 * sessions, server-side revocation, concurrent-session limits, and
 * session-hijacking detection by binding each session to a device fingerprint
 * (and, softly, to an IP/geo).
 *
 * The PHP session still holds auth state ($_SESSION['user_id'] etc.); this
 * registry holds the *metadata* and the kill switch. A session whose registry
 * row is revoked is treated as logged out even if the PHP session cookie is
 * still valid.
 */
final class SessionManager
{
    /**
     * Stable per-device fingerprint. Derived from headers a browser sends
     * consistently within a session. Not a secret — a binding signal. A
     * mismatch mid-session is a strong hijack indicator (cookie replayed from
     * a different client).
     */
    public static function fingerprint(): string
    {
        $parts = [
            $_SERVER['HTTP_USER_AGENT']       ?? '',
            $_SERVER['HTTP_ACCEPT_LANGUAGE']  ?? '',
            $_SERVER['HTTP_ACCEPT_ENCODING']  ?? '',
            // Sec-CH-UA when present (Chromium) adds entropy without volatility.
            $_SERVER['HTTP_SEC_CH_UA_PLATFORM'] ?? '',
        ];
        return hash('sha256', implode('|', $parts));
    }

    /**
     * Register a new authenticated session. Returns the auth_sessions id (sid),
     * which is also stashed in $_SESSION so validate() can find it.
     */
    public static function start(array $user, float $riskScore = 0.0, bool $mfaSatisfied = false): string
    {
        $sid = Ulid::generate();
        $ip  = $_SERVER['REMOTE_ADDR'] ?? null;
        $geo = $ip ? Geo::lookup($ip, false) : ['country' => null, 'cc' => null, 'lat' => null, 'lon' => null];

        $lifetimeMin = (int)env('SESSION_LIFETIME', '480');
        DB::insert('auth_sessions', [
            'id'            => $sid,
            'tenant_id'     => $user['tenant_id'],
            'user_id'       => $user['id'],
            'fingerprint'   => self::fingerprint(),
            'ip_address'    => $ip,
            'user_agent'    => substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 510),
            'geo_cc'        => $geo['cc'] ?: null,
            'geo_country'   => $geo['country'] ?: null,
            'geo_lat'       => $geo['lat'] ?: null,
            'geo_lon'       => $geo['lon'] ?: null,
            'risk_score'    => round($riskScore, 2),
            'mfa_satisfied' => $mfaSatisfied ? 1 : 0,
            'expires_at'    => date('Y-m-d H:i:s', time() + $lifetimeMin * 60),
        ]);

        $_SESSION['sid'] = $sid;
        return $sid;
    }

    /** sid of the current PHP session, if registered. */
    public static function current(): ?string
    {
        return $_SESSION['sid'] ?? null;
    }

    /**
     * Validate the current request against its registry row.
     * Returns true if the session is live and bound to this device.
     * On fingerprint mismatch the session is revoked (hijack defense) and an
     * audit event is written.
     */
    public static function validate(): bool
    {
        $sid = self::current();
        if (!$sid) return true; // session predates registry (legacy) — fail open

        $row = DB::first(
            "SELECT * FROM auth_sessions WHERE id = :i",
            ['i' => $sid]
        );
        if (!$row) return true; // not registered — legacy session, don't lock out
        if ($row['revoked_at'] !== null) return false;
        if ($row['expires_at'] !== null && strtotime((string)$row['expires_at']) < time()) {
            self::revoke($sid, 'expired');
            return false;
        }

        if (!hash_equals((string)$row['fingerprint'], self::fingerprint())) {
            self::revoke($sid, 'fingerprint_mismatch');
            Audit::log('auth.session.hijack_suspected', 'auth_session', $sid, 'denied', [
                'expected_fp' => substr((string)$row['fingerprint'], 0, 12),
                'got_ip'      => $_SERVER['REMOTE_ADDR'] ?? null,
            ]);
            return false;
        }

        self::touch($sid);
        return true;
    }

    public static function touch(string $sid): void
    {
        DB::run("UPDATE auth_sessions SET last_seen_at = CURRENT_TIMESTAMP(3) WHERE id = :i AND revoked_at IS NULL",
                ['i' => $sid]);
    }

    /** @return array<int,array> non-revoked, non-expired sessions for a user. */
    public static function listForUser(string $userId): array
    {
        return DB::all(
            "SELECT id, ip_address, user_agent, geo_cc, geo_country, risk_score,
                    mfa_satisfied, created_at, last_seen_at, expires_at
               FROM auth_sessions
              WHERE user_id = :u AND revoked_at IS NULL
                AND (expires_at IS NULL OR expires_at > NOW())
              ORDER BY last_seen_at DESC",
            ['u' => $userId]
        );
    }

    public static function revoke(string $sid, string $reason = 'manual'): bool
    {
        $n = DB::run(
            "UPDATE auth_sessions SET revoked_at = NOW(), revoked_reason = :r
              WHERE id = :i AND revoked_at IS NULL",
            ['r' => substr($reason, 0, 120), 'i' => $sid]
        )->rowCount();
        return $n > 0;
    }

    public static function revokeAllForUser(string $userId, ?string $exceptSid = null, string $reason = 'revoke_all'): int
    {
        $params = ['u' => $userId, 'r' => substr($reason, 0, 120)];
        $sql = "UPDATE auth_sessions SET revoked_at = NOW(), revoked_reason = :r
                 WHERE user_id = :u AND revoked_at IS NULL";
        if ($exceptSid !== null) { $sql .= " AND id <> :x"; $params['x'] = $exceptSid; }
        return DB::run($sql, $params)->rowCount();
    }

    /**
     * Enforce a maximum number of concurrent sessions per user. Oldest
     * sessions beyond the limit are revoked. Pass the just-created sid so it is
     * never the one culled.
     */
    public static function enforceConcurrency(string $userId, int $max, string $keepSid): int
    {
        if ($max <= 0) return 0;
        $rows = DB::all(
            "SELECT id FROM auth_sessions
              WHERE user_id = :u AND revoked_at IS NULL
                AND (expires_at IS NULL OR expires_at > NOW())
              ORDER BY last_seen_at DESC",
            ['u' => $userId]
        );
        $revoked = 0;
        $kept = 0;
        foreach ($rows as $r) {
            if ($r['id'] === $keepSid) { $kept++; continue; }
            $kept++;
            if ($kept > $max) {
                if (self::revoke($r['id'], 'concurrency_limit')) $revoked++;
            }
        }
        return $revoked;
    }
}
