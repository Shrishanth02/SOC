<?php
declare(strict_types=1);

/**
 * SSO / OpenID Connect login — Google, Microsoft (Entra ID), Okta.
 * Dependency-free Authorization Code flow. Accessed directly:
 *   /api/auth/sso.php?go=google      → redirect to provider
 *   /api/auth/sso.php?code=...&state → callback (provider redirects here)
 *
 * Register this EXACT redirect URI with each provider:
 *   https://socastra.spectranox.com/api/auth/sso.php
 *
 * SSO logs in users that an admin has already created (matched by email).
 * Optional auto-provisioning via SSO_AUTO_PROVISION + SSO_ALLOWED_DOMAINS.
 */
if (!defined('BASE_PATH')) {
    define('BASE_PATH', dirname(__DIR__, 2));
    require BASE_PATH . '/config/bootstrap.php';
}

use Spectranox\Core\{Auth, DB, Audit, Ulid};

Auth::startSession();

function sso_redirect(string $to): void { header('Location: ' . $to); exit; }
function sso_fail(string $reason): void { sso_redirect('/login?error=sso_' . urlencode($reason)); }

function sso_http(string $method, string $url, array $data = [], array $headers = []): array
{
    if (!function_exists('curl_init')) return [];
    $ch = curl_init($url);
    $opts = [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 10, CURLOPT_CONNECTTIMEOUT => 8, CURLOPT_HTTPHEADER => $headers];
    if ($method === 'POST') { $opts[CURLOPT_POST] = true; $opts[CURLOPT_POSTFIELDS] = http_build_query($data); }
    curl_setopt_array($ch, $opts);
    $resp = curl_exec($ch); $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
    if ($resp === false || $code >= 400) return [];
    $j = json_decode((string)$resp, true);
    return is_array($j) ? $j : [];
}

$base = rtrim((string)(env('SSO_REDIRECT_BASE', '') ?: env('APP_URL', '')), '/');
$redirectUri = $base . '/api/auth/sso.php';
$msTenant = env('SSO_MICROSOFT_TENANT', 'common');
$oktaDomain = rtrim((string)env('SSO_OKTA_DOMAIN', ''), '/');

$providers = [
    'google' => [
        'client_id'     => env('SSO_GOOGLE_CLIENT_ID', ''),
        'client_secret' => env('SSO_GOOGLE_CLIENT_SECRET', ''),
        'authorize'     => 'https://accounts.google.com/o/oauth2/v2/auth',
        'token'         => 'https://oauth2.googleapis.com/token',
        'userinfo'      => 'https://openidconnect.googleapis.com/v1/userinfo',
        'scope'         => 'openid email profile',
    ],
    'microsoft' => [
        'client_id'     => env('SSO_MICROSOFT_CLIENT_ID', ''),
        'client_secret' => env('SSO_MICROSOFT_CLIENT_SECRET', ''),
        'authorize'     => "https://login.microsoftonline.com/$msTenant/oauth2/v2.0/authorize",
        'token'         => "https://login.microsoftonline.com/$msTenant/oauth2/v2.0/token",
        'userinfo'      => 'https://graph.microsoft.com/oidc/userinfo',
        'scope'         => 'openid email profile',
    ],
    'okta' => [
        'client_id'     => env('SSO_OKTA_CLIENT_ID', ''),
        'client_secret' => env('SSO_OKTA_CLIENT_SECRET', ''),
        'authorize'     => "$oktaDomain/oauth2/v1/authorize",
        'token'         => "$oktaDomain/oauth2/v1/token",
        'userinfo'      => "$oktaDomain/oauth2/v1/userinfo",
        'scope'         => 'openid email profile',
    ],
];

// ── START: redirect to provider ──
if (isset($_GET['go'])) {
    $prov = (string)$_GET['go'];
    $cfg = $providers[$prov] ?? null;
    if (!$cfg || empty($cfg['client_id'])) sso_fail('not_configured');
    $state = bin2hex(random_bytes(16));
    $_SESSION['sso_state'] = $state;
    $_SESSION['sso_provider'] = $prov;
    $url = $cfg['authorize'] . '?' . http_build_query([
        'client_id'     => $cfg['client_id'],
        'redirect_uri'  => $redirectUri,
        'response_type' => 'code',
        'scope'         => $cfg['scope'],
        'state'         => $state,
        'prompt'        => 'select_account',
    ]);
    sso_redirect($url);
}

// ── CALLBACK ──
if (isset($_GET['code'])) {
    $state = (string)($_GET['state'] ?? '');
    if ($state === '' || !hash_equals((string)($_SESSION['sso_state'] ?? ''), $state)) sso_fail('state');
    $prov = (string)($_SESSION['sso_provider'] ?? '');
    unset($_SESSION['sso_state'], $_SESSION['sso_provider']);
    $cfg = $providers[$prov] ?? null;
    if (!$cfg) sso_fail('provider');

    $tok = sso_http('POST', $cfg['token'], [
        'grant_type'    => 'authorization_code',
        'code'          => (string)$_GET['code'],
        'redirect_uri'  => $redirectUri,
        'client_id'     => $cfg['client_id'],
        'client_secret' => $cfg['client_secret'],
    ], ['Content-Type: application/x-www-form-urlencoded', 'Accept: application/json']);

    $access = $tok['access_token'] ?? '';
    if ($access === '') sso_fail('token');

    $ui = sso_http('GET', $cfg['userinfo'], [], ['Authorization: Bearer ' . $access, 'Accept: application/json']);
    $email = strtolower(trim((string)($ui['email'] ?? '')));
    $name  = (string)($ui['name'] ?? ($ui['given_name'] ?? ''));
    if ($email === '') sso_fail('no_email');

    $u = DB::first("SELECT * FROM users WHERE email = :e AND status = 'active'", ['e' => $email]);

    if (!$u) {
        // Optional auto-provisioning (off by default).
        $auto = env('SSO_AUTO_PROVISION', 'false') === 'true';
        $allowed = array_filter(array_map('trim', explode(',', strtolower((string)env('SSO_ALLOWED_DOMAINS', '')))));
        $domain = substr(strrchr($email, '@') ?: '', 1);
        if ($auto && ($allowed === [] || in_array($domain, $allowed, true))) {
            $tenantId = (string)(DB::value("SELECT id FROM tenants WHERE slug='default'") ?: DB::value("SELECT id FROM tenants ORDER BY created_at ASC LIMIT 1"));
            if (!$tenantId) sso_fail('no_tenant');
            $u = [
                'id' => Ulid::generate(), 'tenant_id' => $tenantId, 'email' => $email,
                'username' => explode('@', $email)[0], 'password_hash' => password_hash(bin2hex(random_bytes(16)), PASSWORD_DEFAULT),
                'display_name' => $name ?: explode('@', $email)[0], 'role' => env('SSO_DEFAULT_ROLE', 'viewer'),
                'status' => 'active', 'password_set_at' => date('Y-m-d H:i:s'),
            ];
            DB::insert('users', $u);
            Audit::log('auth.sso_provisioned', 'user', $u['id'], 'success', ['provider' => $prov, 'email' => $email]);
        } else {
            Audit::log('auth.sso_denied', 'user', null, 'denied', ['provider' => $prov, 'email' => $email, 'reason' => 'no_account']);
            sso_fail('no_account');
        }
    }

    // Establish the session (mirrors password login).
    session_regenerate_id(true);
    $_SESSION['user_id']   = $u['id'];
    $_SESSION['tenant_id'] = $u['tenant_id'];
    $_SESSION['role']      = $u['role'];
    $_SESSION['email']     = $u['email'];
    $_SESSION['issued_at'] = time();
    try { DB::update('users', ['last_login_at' => date('Y-m-d H:i:s'), 'failed_logins' => 0], ['id' => $u['id']]); } catch (\Throwable $e) {}
    Audit::log('auth.sso_login', 'user', $u['id'], 'success', ['provider' => $prov, 'email' => $email]);
    sso_redirect('/');
}

// Neither start nor callback → back to login.
sso_redirect('/login');
