<?php
declare(strict_types=1);

namespace Spectranox\Core;

/**
 * Authentication & authorization.
 * - Session login with Argon2id + TOTP MFA
 * - JWT for stateless API
 * - API key bearer for ingestion/agent
 * - Role-based + capability checks
 */
final class Auth
{
    private static ?array $user = null;
    private static ?array $apiKey = null;

    public const ROLE_HIERARCHY = [
        'super_admin'   => 100,
        'tenant_admin'  => 80,
        'engineer'      => 70,
        'analyst_l3'    => 60,
        'analyst_l2'    => 50,
        'responder'     => 45,
        'analyst_l1'    => 40,
        'auditor'       => 30,
        'viewer'        => 10,
    ];

    public const CAPABILITIES = [
        'alert.read'        => ['viewer','auditor','analyst_l1','analyst_l2','analyst_l3','responder','engineer','tenant_admin','super_admin'],
        'alert.update'      => ['analyst_l1','analyst_l2','analyst_l3','responder','engineer','tenant_admin','super_admin'],
        'alert.close'       => ['analyst_l2','analyst_l3','responder','engineer','tenant_admin','super_admin'],
        'case.create'       => ['analyst_l1','analyst_l2','analyst_l3','responder','engineer','tenant_admin','super_admin'],
        'case.update'       => ['analyst_l1','analyst_l2','analyst_l3','responder','engineer','tenant_admin','super_admin'],
        'detection.read'    => ['viewer','auditor','analyst_l1','analyst_l2','analyst_l3','responder','engineer','tenant_admin','super_admin'],
        'detection.write'   => ['analyst_l3','engineer','tenant_admin','super_admin'],
        'playbook.run'      => ['responder','engineer','tenant_admin','super_admin'],
        'playbook.write'    => ['engineer','tenant_admin','super_admin'],
        'agent.command'     => ['responder','engineer','tenant_admin','super_admin'],
        'agent.isolate'     => ['analyst_l3','responder','engineer','tenant_admin','super_admin'],
        'admin.users'       => ['tenant_admin','super_admin'],
        'admin.api_keys'    => ['tenant_admin','super_admin'],
        'admin.tenants'     => ['super_admin'],
        'admin.audit.read'  => ['auditor','tenant_admin','super_admin'],
        'admin.settings'    => ['tenant_admin','super_admin'],
        'ai.use'            => ['analyst_l1','analyst_l2','analyst_l3','responder','engineer','tenant_admin','super_admin'],
    ];

    public static function startSession(): void
    {
        if (session_status() !== PHP_SESSION_ACTIVE) session_start();
    }

    public static function attempt(string $usernameOrEmail, string $password, ?string $tenantSlug = null): array
    {
        $ip = $_SERVER['REMOTE_ADDR'] ?? '';
        $rl = RateLimit::hit("login:$ip", 10, 300);
        if (!$rl['allowed']) {
            Audit::log('auth.login.throttled', 'user', null, 'denied', ['ip' => $ip]);
            return ['ok' => false, 'error' => 'too_many_attempts'];
        }

        $tenant = $tenantSlug ? Tenant::findBySlug($tenantSlug) : null;
        $where  = $tenant ? "AND u.tenant_id = :t" : '';
        $params = ['u1' => $usernameOrEmail, 'u2' => $usernameOrEmail];
        if ($tenant) $params['t'] = $tenant['id'];

        $user = DB::first(
            "SELECT u.*, t.slug AS tenant_slug, t.name AS tenant_name
               FROM users u JOIN tenants t ON t.id = u.tenant_id
              WHERE (u.email = :u1 OR u.username = :u2) $where
                AND u.status = 'active' AND t.status = 'active'
              LIMIT 1",
            $params
        );

        if (!$user || !$user['password_hash'] || !Crypto::verifyPassword($password, $user['password_hash'])) {
            usleep(random_int(100_000, 400_000));
            if ($user) {
                DB::run("UPDATE users SET failed_logins = failed_logins + 1 WHERE id = :i", ['i' => $user['id']]);
                if ((int)$user['failed_logins'] + 1 >= 10) {
                    DB::run("UPDATE users SET status='locked' WHERE id=:i", ['i' => $user['id']]);
                }
            }
            Audit::log('auth.login.failed', 'user', $user['id'] ?? null, 'failure', ['ip' => $ip, 'username' => $usernameOrEmail]);
            return ['ok' => false, 'error' => 'invalid_credentials'];
        }

        if (Crypto::needsRehash($user['password_hash'])) {
            DB::update('users', ['password_hash' => Crypto::hashPassword($password)], ['id' => $user['id']]);
        }

        DB::run("UPDATE users SET failed_logins = 0, last_login_at = NOW(), last_login_ip = :ip WHERE id = :i",
                ['i' => $user['id'], 'ip' => $ip]);

        if ((int)$user['mfa_enabled'] === 1) {
            self::startSession();
            $_SESSION['_pending_user'] = $user['id'];
            $_SESSION['_pending_at']   = time();
            Audit::log('auth.login.mfa_required', 'user', $user['id'], 'success');
            return ['ok' => true, 'mfa_required' => true];
        }

        self::completeLogin($user);
        Audit::log('auth.login.success', 'user', $user['id'], 'success');
        return ['ok' => true, 'user' => $user];
    }

    public static function verifyMfa(string $code): bool
    {
        self::startSession();
        $userId = $_SESSION['_pending_user'] ?? null;
        $at     = (int)($_SESSION['_pending_at'] ?? 0);
        if (!$userId || (time() - $at) > 300) return false;

        $user = DB::first("SELECT * FROM users WHERE id = :i", ['i' => $userId]);
        if (!$user) return false;

        if (!self::verifyTotp((string)$user['mfa_secret'], $code)) {
            $codes = json_decode((string)($user['backup_codes'] ?? '[]'), true) ?: [];
            $hashed = hash('sha256', $code);
            $idx = array_search($hashed, $codes, true);
            if ($idx === false) return false;
            unset($codes[$idx]);
            DB::update('users', ['backup_codes' => json_encode(array_values($codes))], ['id' => $user['id']]);
        }

        unset($_SESSION['_pending_user'], $_SESSION['_pending_at']);
        self::completeLogin($user);
        Audit::log('auth.mfa.verified', 'user', $user['id'], 'success');
        return true;
    }

    private static function completeLogin(array $user): void
    {
        self::startSession();
        session_regenerate_id(true);
        $_SESSION['user_id']   = $user['id'];
        $_SESSION['tenant_id'] = $user['tenant_id'];
        $_SESSION['role']      = $user['role'];
        $_SESSION['email']     = $user['email'];
        $_SESSION['issued_at'] = time();
        Tenant::set($user['tenant_id']);
        self::$user = $user;
    }

    public static function check(): bool
    {
        if (self::$user) return true;
        self::startSession();
        if (empty($_SESSION['user_id'])) return false;

        $lifetime = (int)env('SESSION_LIFETIME', '480') * 60;
        if (time() - (int)($_SESSION['issued_at'] ?? 0) > $lifetime) {
            self::logout();
            return false;
        }

        $u = DB::first("SELECT * FROM users WHERE id = :i AND status='active'", ['i' => $_SESSION['user_id']]);
        if (!$u) { self::logout(); return false; }
        self::$user = $u;
        Tenant::set($u['tenant_id']);
        return true;
    }

    public static function requireAuth(): void
    {
        if (!self::check()) {
            if (str_starts_with($_SERVER['REQUEST_URI'] ?? '', '/api/')) {
                if (self::tryApiAuth()) return;
                http_response_code(401);
                exit(json_encode(['error' => 'unauthenticated']));
            }
            header('Location: /login');
            exit;
        }
    }

    /** API key OR JWT bearer. Returns true on success. */
    public static function tryApiAuth(): bool
    {
        $hdr = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
        $apiKey = $_SERVER['HTTP_X_API_KEY'] ?? '';

        if ($apiKey === '' && stripos($hdr, 'bearer ') === 0) {
            $token = substr($hdr, 7);
            $payload = self::verifyJwt($token);
            if ($payload && !empty($payload['sub'])) {
                $u = DB::first("SELECT * FROM users WHERE id = :i AND status='active'", ['i' => $payload['sub']]);
                if ($u) { self::$user = $u; Tenant::set($u['tenant_id']); return true; }
            }
        }

        if ($apiKey !== '' && preg_match('/^[a-f0-9]{8}\.[a-f0-9]{56}$/i', $apiKey)) {
            [$prefix, $secret] = explode('.', $apiKey);
            $k = DB::first("SELECT * FROM api_keys WHERE prefix = :p AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > NOW())", ['p' => $prefix]);
            if ($k && Crypto::verifyPassword($secret, $k['key_hash'])) {
                self::$apiKey = $k;
                Tenant::set($k['tenant_id']);
                DB::run("UPDATE api_keys SET last_used_at = NOW() WHERE id = :i", ['i' => $k['id']]);
                return true;
            }
        }
        return false;
    }

    public static function user(): ?array { return self::$user; }
    public static function apiKey(): ?array { return self::$apiKey; }

    public static function logout(): void
    {
        self::startSession();
        if (Auth::user()) Audit::log('auth.logout', 'user', Auth::user()['id'], 'success');
        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $p = session_get_cookie_params();
            setcookie(session_name(), '', time()-42000, $p['path'], $p['domain'], $p['secure'], $p['httponly']);
        }
        session_destroy();
        self::$user = null;
    }

    public static function can(string $capability): bool
    {
        $role = self::$user['role'] ?? ($_SESSION['role'] ?? null);
        if (!$role) {
            // API key — implicit ingest/agent scope only
            if (self::$apiKey) {
                $scopes = json_decode((string)self::$apiKey['scopes'], true) ?: [];
                return in_array($capability, $scopes, true) || in_array('*', $scopes, true);
            }
            return false;
        }
        $allowed = self::CAPABILITIES[$capability] ?? [];
        return in_array($role, $allowed, true);
    }

    public static function require(string $capability): void
    {
        if (!self::can($capability)) {
            Audit::log('access.denied', null, null, 'denied', ['capability' => $capability]);
            http_response_code(403);
            exit(json_encode(['error' => 'forbidden', 'capability' => $capability]));
        }
    }

    // ---------- JWT (HS256) ----------
    public static function issueJwt(array $user, int $ttl = null): string
    {
        $ttl ??= (int)env('JWT_TTL', '900');
        $now  = time();
        $payload = [
            'iss' => env('APP_URL', ''),
            'sub' => $user['id'],
            'tid' => $user['tenant_id'],
            'rol' => $user['role'],
            'iat' => $now,
            'exp' => $now + $ttl,
            'jti' => bin2hex(random_bytes(8)),
        ];
        return self::signJwt($payload);
    }

    private static function signJwt(array $payload): string
    {
        $secret = env('JWT_SECRET', '');
        if (strlen($secret) < 32) throw new \RuntimeException('JWT_SECRET not set');
        $b64 = fn(string $s) => rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
        $h   = $b64(json_encode(['alg' => 'HS256', 'typ' => 'JWT']));
        $p   = $b64(json_encode($payload));
        $sig = $b64(hash_hmac('sha256', "$h.$p", $secret, true));
        return "$h.$p.$sig";
    }

    public static function verifyJwt(string $token): ?array
    {
        $secret = env('JWT_SECRET', '');
        if (strlen($secret) < 32) return null;
        $parts = explode('.', $token);
        if (count($parts) !== 3) return null;
        [$h, $p, $sig] = $parts;
        $expected = rtrim(strtr(base64_encode(hash_hmac('sha256', "$h.$p", $secret, true)), '+/', '-_'), '=');
        if (!hash_equals($expected, $sig)) return null;
        $payload = json_decode(base64_decode(strtr($p, '-_', '+/')), true);
        if (!is_array($payload) || ($payload['exp'] ?? 0) < time()) return null;
        return $payload;
    }

    // ---------- TOTP (RFC 6238) ----------
    public static function generateTotpSecret(): string
    {
        // 20 bytes base32-encoded
        $bytes = random_bytes(20);
        return self::base32Encode($bytes);
    }

    public static function verifyTotp(string $secret, string $code, int $window = 1): bool
    {
        $code = preg_replace('/\s+/', '', $code);
        if (!ctype_digit($code) || strlen($code) !== 6) return false;
        $t = (int)floor(time() / 30);
        for ($i = -$window; $i <= $window; $i++) {
            if (hash_equals(self::totpAt($secret, $t + $i), $code)) return true;
        }
        return false;
    }

    private static function totpAt(string $secret, int $counter): string
    {
        $key = self::base32Decode($secret);
        $bin = pack('N*', 0, $counter);
        $hash = hash_hmac('sha1', $bin, $key, true);
        $off = ord($hash[strlen($hash) - 1]) & 0x0F;
        $code = (
            ((ord($hash[$off]) & 0x7F) << 24) |
            ((ord($hash[$off + 1]) & 0xFF) << 16) |
            ((ord($hash[$off + 2]) & 0xFF) << 8)  |
             (ord($hash[$off + 3]) & 0xFF)
        ) % 1_000_000;
        return str_pad((string)$code, 6, '0', STR_PAD_LEFT);
    }

    private static function base32Encode(string $data): string
    {
        $alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        $binary = '';
        foreach (str_split($data) as $c) $binary .= str_pad(decbin(ord($c)), 8, '0', STR_PAD_LEFT);
        $chunks = str_split($binary, 5);
        $out = '';
        foreach ($chunks as $chunk) {
            $chunk = str_pad($chunk, 5, '0');
            $out .= $alpha[bindec($chunk)];
        }
        return $out;
    }

    private static function base32Decode(string $s): string
    {
        $alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        $s = strtoupper(preg_replace('/[^A-Z2-7]/', '', $s));
        $binary = '';
        foreach (str_split($s) as $c) {
            $i = strpos($alpha, $c);
            if ($i === false) continue;
            $binary .= str_pad(decbin($i), 5, '0', STR_PAD_LEFT);
        }
        $out = '';
        foreach (str_split($binary, 8) as $byte) {
            if (strlen($byte) === 8) $out .= chr(bindec($byte));
        }
        return $out;
    }
}
