<?php
/**
 * Task 1 — Enterprise Authentication & Session Security unit tests.
 *
 * These cover the cryptographic / algorithmic surface that does not require a
 * database: TOTP, device fingerprinting, impossible-travel distance, JWT
 * sign/verify (env-key path) + tamper + key-rotation header, CBOR decoding,
 * WebAuthn base64url + COSE→PEM key reconstruction (verified against OpenSSL).
 */
declare(strict_types=1);

use Spectranox\Core\{Auth, SessionManager, RiskEngine, Cbor, WebAuthn};

return [
    'totp_round_trip' => function (): void {
        $secret = Auth::generateTotpSecret();
        assertTrue(strlen($secret) >= 16, 'secret length');
        // Use reflection to compute the code for the current 30s window.
        $ref = new \ReflectionMethod(Auth::class, 'totpAt');
        $counter = (int)floor(time() / 30);
        $code = $ref->invoke(null, $secret, $counter);
        assertEquals(6, strlen($code), 'code is 6 digits');
        assertTrue(Auth::verifyTotp($secret, $code), 'current code verifies');
        assertTrue(!Auth::verifyTotp($secret, '000000') || $code === '000000', 'wrong code rejected');
    },

    'device_fingerprint_stable_and_distinct' => function (): void {
        $_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 TestBrowser';
        $_SERVER['HTTP_ACCEPT_LANGUAGE'] = 'en-US';
        $a = SessionManager::fingerprint();
        $b = SessionManager::fingerprint();
        assertEquals($a, $b, 'fingerprint stable for same client');
        assertEquals(64, strlen($a), 'sha256 hex length');
        $_SERVER['HTTP_USER_AGENT'] = 'Mozilla/5.0 DifferentBrowser';
        $c = SessionManager::fingerprint();
        assertTrue($a !== $c, 'fingerprint changes with UA');
    },

    'impossible_travel_haversine' => function (): void {
        // London (51.5074,-0.1278) to New York (40.7128,-74.0060) ≈ 5570 km.
        $km = RiskEngine::haversineKm(51.5074, -0.1278, 40.7128, -74.0060);
        assertTrue($km > 5400 && $km < 5700, "distance plausible: $km km");
        // Same point ≈ 0.
        assertTrue(RiskEngine::haversineKm(10.0, 20.0, 10.0, 20.0) < 0.001, 'zero distance');
        // Impossible-travel check: 5570 km in 1 hour ⇒ 5570 km/h ≫ 1000 ceiling.
        assertTrue($km / 1.0 > 1000.0, 'flagged as impossible at 1h');
    },

    'jwt_sign_verify_and_tamper' => function (): void {
        // Ensures a real signing key path. JwtKeys falls back to JWT_SECRET when
        // no DB key exists; if JWT_SECRET is unset in this env, skip cleanly.
        if (strlen((string)env('JWT_SECRET', '')) < 32) {
            // Provide an ephemeral secret for the test process only.
            $_ENV['JWT_SECRET'] = bin2hex(random_bytes(32));
        }
        $user = ['id' => 'U1', 'tenant_id' => 'T1', 'role' => 'analyst_l1'];
        $token = Auth::issueJwt($user, 300);
        $payload = Auth::verifyJwt($token);
        assertTrue(is_array($payload), 'token verifies');
        assertEquals('U1', $payload['sub'], 'subject preserved');
        assertEquals('T1', $payload['tid'], 'tenant preserved');

        // Tamper with the payload segment.
        [$h, $p, $s] = explode('.', $token);
        $badPayload = rtrim(strtr(base64_encode(json_encode(['sub' => 'EVIL', 'exp' => time() + 300])), '+/', '-_'), '=');
        $tampered = "$h.$badPayload.$s";
        assertNull(Auth::verifyJwt($tampered), 'tampered token rejected');

        // Expired token rejected.
        $expired = Auth::issueJwt($user, -10);
        assertNull(Auth::verifyJwt($expired), 'expired token rejected');
    },

    'cbor_decode_primitives' => function (): void {
        assertEquals(100, Cbor::decode("\x18\x64"), 'uint 100');
        assertEquals(-1, Cbor::decode("\x20"), 'neg -1');
        assertEquals(-10, Cbor::decode("\x29"), 'neg -10');
        assertEquals("\x01\x02", Cbor::decode("\x42\x01\x02"), 'byte string');
        assertEquals([1, 2, 3], Cbor::decode("\x83\x01\x02\x03"), 'array');
        $map = Cbor::decode("\xa1\x01\x18\x64"); // {1: 100}
        assertEquals(100, $map[1], 'map int key');
    },

    'webauthn_base64url_round_trip' => function (): void {
        $raw = random_bytes(40);
        $enc = WebAuthn::b64url($raw);
        assertTrue(strpos($enc, '=') === false, 'no padding');
        assertTrue(strpos($enc, '+') === false && strpos($enc, '/') === false, 'url-safe alphabet');
        assertEquals($raw, WebAuthn::b64urlDecode($enc), 'round trips');
    },

    'webauthn_cose_es256_to_pem_verifies' => function (): void {
        if (!function_exists('openssl_pkey_new')) { return; } // openssl required
        $pk = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
        if ($pk === false) { return; } // EC unsupported in this build — skip
        $details = openssl_pkey_get_details($pk);
        $x = str_pad($details['ec']['x'], 32, "\x00", STR_PAD_LEFT);
        $y = str_pad($details['ec']['y'], 32, "\x00", STR_PAD_LEFT);

        // COSE EC2 P-256 ES256 key map: 1=kty(2), 3=alg(-7), -1=crv(1), -2=x, -3=y
        $cose = [1 => 2, 3 => -7, -1 => 1, -2 => $x, -3 => $y];

        $ref = new \ReflectionMethod(WebAuthn::class, 'cosePem');
        $pem = $ref->invoke(null, $cose);
        assertTrue(is_string($pem) && str_contains($pem, 'BEGIN PUBLIC KEY'), 'PEM built');

        // Sign with the private key, verify with the reconstructed public PEM.
        $msg = random_bytes(64);
        $sig = '';
        assertTrue(openssl_sign($msg, $sig, $pk, OPENSSL_ALGO_SHA256), 'sign');
        assertEquals(1, openssl_verify($msg, $sig, $pem, OPENSSL_ALGO_SHA256), 'reconstructed key verifies signature');
    },
];
