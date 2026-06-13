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
    private static ?array $lastRisk = null;

    /** Risk assessment from the most recent attempt() call, for callers/UI. */
    public static function lastRisk(): ?array { return self::$lastRisk; }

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

        // ---- Risk-based authentication (Task 1). Guarded: unmigrated installs
        // (no login_history table) degrade gracefully to the legacy flow. ----
        $risk = ['score' => 0.0, 'action' => 'allow', 'factors' => [], 'geo' => []];
        try {
            $risk = RiskEngine::assess($user, $ip);
        } catch (\Throwable $e) {
            Logger::error('risk_assess_failed', ['err' => $e->getMessage()]);
        }
        self::$lastRisk = $risk;

        if ($risk['action'] === 'deny') {
            try { RiskEngine::record($user, $usernameOrEmail, 'denied', $risk); } catch (\Throwable $e) {}
            Audit::log('auth.login.risk_denied', 'user', $user['id'], 'denied', ['factors' => $risk['factors']]);
            return ['ok' => false, 'error' => 'risk_denied'];
        }

        $stepUp = $risk['action'] === 'step_up';
        if ((int)$user['mfa_enabled'] === 1 || (int)($user['mfa_enforced'] ?? 0) === 1 || ($stepUp && $user['mfa_secret'])) {
            self::startSession();
            $_SESSION['_pending_user'] = $user['id'];
            $_SESSION['_pending_at']   = time();
            try { RiskEngine::record($user, $usernameOrEmail, 'mfa_required', $risk); } catch (\Throwable $e) {}
            Audit::log('auth.login.mfa_required', 'user', $user['id'], 'success',
                       $stepUp ? ['reason' => 'risk_step_up', 'factors' => $risk['factors']] : []);
            return ['ok' => true, 'mfa_required' => true];
        }

        self::completeLogin($user, (float)$risk['score'], false);
        try { RiskEngine::record($user, $usernameOrEmail, 'success', $risk); } catch (\Throwable $e) {}
        Audit::log('auth.login.success', 'user', $user['id'], 'success', ['risk' => $risk['score']]);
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
        self::completeLogin($user, (float)(self::$lastRisk['score'] ?? 0), true);
        try { RiskEngine::record($user, (string)($user['email'] ?? ''), 'success', self::$lastRisk ?? []); } catch (\Throwable $e) {}
        Audit::log('auth.mfa.verified', 'user', $user['id'], 'success');
        return true;
    }

    /**
     * Public entry to establish an authenticated session for a user that has
     * already proven identity by a non-password factor (e.g. WebAuthn passkey).
     */
    public static function startAuthenticatedSession(array $user, bool $mfaSatisfied = true): void
    {
        self::completeLogin($user, 0.0, $mfaSatisfied);
    }

    private static function completeLogin(array $user, float $risk = 0.0, bool $mfaSatisfied = false): void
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

        // Register in the server-side session registry (Task 1). Guarded so
        // unmigrated installs keep working with plain PHP sessions.
        try {
            $sid = SessionManager::start($user, $risk, $mfaSatisfied);
            $max = (int)env('MAX_CONCURRENT_SESSIONS', '0');
            if ($max > 0) SessionManager::enforceConcurrency($user['id'], $max, $sid);
        } catch (\Throwable $e) {
            Logger::error('session_register_failed', ['err' => $e->getMessage()]);
        }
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

        // Server-side session validity + hijack detection (Task 1). Guarded:
        // legacy sessions with no registry row fail open inside validate().
        try {
            if (!SessionManager::validate()) { self::logout(); return false; }
        } catch (\Throwable $e) {
            Logger::error('session_validate_failed', ['err' => $e->getMessage()]);
        }

        self::$user = $u;
        Tenant::set($u['tenant_id']);
        // MSSP context (client viewer): a super_admin views a client's data. Use the
        // explicitly-chosen client; otherwise DEFAULT to the first real client so the
        // tenant-scoped views (dashboard, network/threat map, alerts) show client data
        // instead of the empty operator tenant. 'self' explicitly views the operator.
        if (($u['role'] ?? '') === 'super_admin') {
            if (!empty($_SESSION['active_tenant'])) {
                Tenant::set((string)$_SESSION['active_tenant']);
            } else {
                $firstClient = DB::value(
                    "SELECT id FROM tenants WHERE status='active' AND id <> :h ORDER BY created_at LIMIT 1",
                    ['h' => (string)$u['tenant_id']]
                );
                if ($firstClient) Tenant::set((string)$firstClient);
            }
        }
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

    /**
     * The logged-in user's HOME tenant id. For a super_admin this is the operator
     * (platform) tenant — infrastructure that must be hidden from client lists /
     * pickers. Stable even when a super_admin switches into a client's context.
     */
    public static function homeTenantId(): ?string
    {
        return self::$user['tenant_id'] ?? ($_SESSION['tenant_id'] ?? null);
    }

    public static function logout(): void
    {
        self::startSession();
        if (Auth::user()) Audit::log('auth.logout', 'user', Auth::user()['id'], 'success');
        // Revoke the server-side session record (Task 1). Guarded for legacy.
        try {
            $sid = SessionManager::current();
            if ($sid) SessionManager::revoke($sid, 'logout');
        } catch (\Throwable $e) {}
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
    public static function issueJwt(array $user, ?int $ttl = null): string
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
        // Prefer a rotating DB-managed key (Task 1); fall back to JWT_SECRET.
        try {
            [$kid, $secret] = JwtKeys::signingKey();
        } catch (\Throwable $e) {
            $secret = env('JWT_SECRET', '');
            $kid = 'env';
        }
        if (strlen($secret) < 32) throw new \RuntimeException('No usable JWT signing key');
        $b64 = fn(string $s) => rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
        $header = ['alg' => 'HS256', 'typ' => 'JWT'];
        if ($kid !== 'env') $header['kid'] = $kid;
        $h   = $b64(json_encode($header));
        $p   = $b64(json_encode($payload));
        $sig = $b64(hash_hmac('sha256', "$h.$p", $secret, true));
        return "$h.$p.$sig";
    }

    public static function verifyJwt(string $token): ?array
    {
        $parts = explode('.', $token);
        if (count($parts) !== 3) return null;
        [$h, $p, $sig] = $parts;

        $header = json_decode((string)base64_decode(strtr($h, '-_', '+/')), true);
        $kid = is_array($header) ? ($header['kid'] ?? null) : null;

        // Resolve the verification secret from the kid (rotation-aware), with
        // env fallback for legacy tokens that carry no kid.
        $secret = null;
        try { $secret = JwtKeys::verificationKey($kid); } catch (\Throwable $e) {}
        if ($secret === null) $secret = env('JWT_SECRET', '');
        if (strlen((string)$secret) < 32) return null;

        $expected = rtrim(strtr(base64_encode(hash_hmac('sha256', "$h.$p", $secret, true)), '+/', '-_'), '=');
        if (!hash_equals($expected, $sig)) return null;
        $payload = json_decode((string)base64_decode(strtr($p, '-_', '+/')), true);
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
