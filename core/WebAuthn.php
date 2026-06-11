<?php
declare(strict_types=1);

namespace Spectranox\Core;

/**
 * WebAuthn / FIDO2 relying-party server (passkeys).
 *
 * Implements the registration ("create") and authentication ("get")
 * ceremonies with server-side verification per the W3C WebAuthn spec:
 *  - challenge binding (anti-replay)
 *  - origin + rpIdHash binding
 *  - user-presence flag enforcement
 *  - signature verification (ES256 / RS256) via OpenSSL
 *  - signature-counter clone detection
 *
 * Attestation formats `none` and `packed` (self) are accepted; full FIDO
 * metadata attestation-chain validation is intentionally out of scope.
 *
 * Challenges are held in $_SESSION between the options and verify calls.
 */
final class WebAuthn
{
    private const ALG_ES256 = -7;
    private const ALG_RS256 = -257;

    private static function rpId(): string
    {
        $host = (string)(parse_url((string)env('APP_URL', ''), PHP_URL_HOST) ?: ($_SERVER['HTTP_HOST'] ?? 'localhost'));
        return preg_replace('/:\d+$/', '', $host);
    }

    private static function origin(): string
    {
        $url = (string)env('APP_URL', '');
        if ($url !== '') return rtrim($url, '/');
        $scheme = (($_SERVER['HTTPS'] ?? '') === 'on') ? 'https' : 'http';
        return $scheme . '://' . ($_SERVER['HTTP_HOST'] ?? 'localhost');
    }

    // ---------------- Registration ----------------

    public static function registerOptions(array $user): array
    {
        Auth::startSession();
        $challenge = random_bytes(32);
        $_SESSION['_webauthn_reg_challenge'] = base64_encode($challenge);

        $existing = DB::all("SELECT credential_id FROM webauthn_credentials WHERE user_id = :u", ['u' => $user['id']]);
        $exclude = array_map(fn($r) => ['type' => 'public-key', 'id' => $r['credential_id']], $existing);

        return [
            'rp'   => ['name' => (string)env('APP_NAME', 'Spectranox'), 'id' => self::rpId()],
            'user' => [
                'id'          => self::b64url((string)$user['id']),
                'name'        => $user['email'] ?? $user['username'],
                'displayName' => $user['display_name'] ?? $user['username'],
            ],
            'challenge'        => self::b64url($challenge),
            'pubKeyCredParams' => [
                ['type' => 'public-key', 'alg' => self::ALG_ES256],
                ['type' => 'public-key', 'alg' => self::ALG_RS256],
            ],
            'timeout'              => 60000,
            'attestation'          => 'none',
            'excludeCredentials'   => $exclude,
            'authenticatorSelection' => ['userVerification' => 'preferred', 'residentKey' => 'preferred'],
        ];
    }

    /**
     * Verify a registration response and persist the credential.
     * @param array $resp { id, rawId(b64url), response:{ clientDataJSON(b64url), attestationObject(b64url) } }
     * @return array{ok:bool, error?:string, credential_id?:string}
     */
    public static function verifyRegistration(array $user, array $resp, ?string $label = null): array
    {
        Auth::startSession();
        $expectedChallenge = $_SESSION['_webauthn_reg_challenge'] ?? null;
        unset($_SESSION['_webauthn_reg_challenge']);
        if (!$expectedChallenge) return ['ok' => false, 'error' => 'no_challenge'];

        $clientDataJSON = self::b64urlDecode((string)($resp['response']['clientDataJSON'] ?? ''));
        $attObj         = self::b64urlDecode((string)($resp['response']['attestationObject'] ?? ''));
        if ($clientDataJSON === '' || $attObj === '') return ['ok' => false, 'error' => 'malformed'];

        $cd = json_decode($clientDataJSON, true);
        if (!is_array($cd)) return ['ok' => false, 'error' => 'bad_client_data'];
        if (($cd['type'] ?? '') !== 'webauthn.create') return ['ok' => false, 'error' => 'bad_type'];
        if (!hash_equals(base64_decode($expectedChallenge), self::b64urlDecode((string)($cd['challenge'] ?? ''))))
            return ['ok' => false, 'error' => 'challenge_mismatch'];
        if (rtrim((string)($cd['origin'] ?? ''), '/') !== self::origin())
            return ['ok' => false, 'error' => 'origin_mismatch'];

        $att = Cbor::decode($attObj);
        if (!is_array($att) || !isset($att['authData'])) return ['ok' => false, 'error' => 'bad_attestation'];
        $authData = (string)$att['authData'];

        $parsed = self::parseAuthData($authData);
        if (!$parsed) return ['ok' => false, 'error' => 'bad_auth_data'];
        if (!hash_equals(hash('sha256', self::rpId(), true), $parsed['rpIdHash']))
            return ['ok' => false, 'error' => 'rpid_mismatch'];
        if (!($parsed['flags']['up'] ?? false)) return ['ok' => false, 'error' => 'user_not_present'];
        if (empty($parsed['credentialId']) || empty($parsed['cose']))
            return ['ok' => false, 'error' => 'no_credential'];

        // Validate we can build a usable public key now (fail early, not at auth).
        if (self::cosePem($parsed['cose']) === null) return ['ok' => false, 'error' => 'unsupported_key'];

        $credIdB64 = self::b64url($parsed['credentialId']);
        $dup = DB::value("SELECT id FROM webauthn_credentials WHERE credential_id = :c", ['c' => $credIdB64]);
        if ($dup !== null) return ['ok' => false, 'error' => 'already_registered'];

        DB::insert('webauthn_credentials', [
            'id'            => Ulid::generate(),
            'tenant_id'     => $user['tenant_id'],
            'user_id'       => $user['id'],
            'credential_id' => $credIdB64,
            'public_key'    => json_encode(self::coseToJson($parsed['cose'])),
            'sign_count'    => $parsed['signCount'],
            'transports'    => json_encode($resp['transports'] ?? []),
            'aaguid'        => $parsed['aaguid'],
            'label'         => $label !== null ? substr($label, 0, 120) : 'passkey',
        ]);
        Audit::log('auth.webauthn.registered', 'webauthn_credential', $credIdB64, 'success', ['user' => $user['id']]);
        return ['ok' => true, 'credential_id' => $credIdB64];
    }

    // ---------------- Authentication ----------------

    public static function authOptions(?array $user = null): array
    {
        Auth::startSession();
        $challenge = random_bytes(32);
        $_SESSION['_webauthn_auth_challenge'] = base64_encode($challenge);

        $allow = [];
        if ($user) {
            foreach (DB::all("SELECT credential_id, transports FROM webauthn_credentials WHERE user_id = :u", ['u' => $user['id']]) as $r) {
                $allow[] = ['type' => 'public-key', 'id' => $r['credential_id'],
                            'transports' => json_decode((string)$r['transports'], true) ?: []];
            }
        }
        return [
            'challenge'        => self::b64url($challenge),
            'timeout'          => 60000,
            'rpId'             => self::rpId(),
            'userVerification' => 'preferred',
            'allowCredentials' => $allow,
        ];
    }

    /**
     * Verify an assertion. Returns the owning user row on success.
     * @return array{ok:bool, error?:string, user?:array}
     */
    public static function verifyAuthentication(array $resp): array
    {
        Auth::startSession();
        $expectedChallenge = $_SESSION['_webauthn_auth_challenge'] ?? null;
        unset($_SESSION['_webauthn_auth_challenge']);
        if (!$expectedChallenge) return ['ok' => false, 'error' => 'no_challenge'];

        $credId = (string)($resp['id'] ?? $resp['rawId'] ?? '');
        if ($credId === '') return ['ok' => false, 'error' => 'no_credential_id'];
        // Normalize to stored base64url form.
        $credIdB64 = self::b64url(self::b64urlDecode($credId));

        $cred = DB::first("SELECT * FROM webauthn_credentials WHERE credential_id = :c", ['c' => $credIdB64]);
        if (!$cred) return ['ok' => false, 'error' => 'unknown_credential'];

        $clientDataJSON = self::b64urlDecode((string)($resp['response']['clientDataJSON'] ?? ''));
        $authData       = self::b64urlDecode((string)($resp['response']['authenticatorData'] ?? ''));
        $signature      = self::b64urlDecode((string)($resp['response']['signature'] ?? ''));
        if ($clientDataJSON === '' || $authData === '' || $signature === '')
            return ['ok' => false, 'error' => 'malformed'];

        $cd = json_decode($clientDataJSON, true);
        if (!is_array($cd) || ($cd['type'] ?? '') !== 'webauthn.get') return ['ok' => false, 'error' => 'bad_type'];
        if (!hash_equals(base64_decode($expectedChallenge), self::b64urlDecode((string)($cd['challenge'] ?? ''))))
            return ['ok' => false, 'error' => 'challenge_mismatch'];
        if (rtrim((string)($cd['origin'] ?? ''), '/') !== self::origin())
            return ['ok' => false, 'error' => 'origin_mismatch'];

        $parsed = self::parseAuthData($authData, false);
        if (!$parsed) return ['ok' => false, 'error' => 'bad_auth_data'];
        if (!hash_equals(hash('sha256', self::rpId(), true), $parsed['rpIdHash']))
            return ['ok' => false, 'error' => 'rpid_mismatch'];
        if (!($parsed['flags']['up'] ?? false)) return ['ok' => false, 'error' => 'user_not_present'];

        // Signature is over authenticatorData || SHA-256(clientDataJSON).
        $signedData = $authData . hash('sha256', $clientDataJSON, true);
        $cose = self::coseFromJson(json_decode((string)$cred['public_key'], true) ?: []);
        $pem  = self::cosePem($cose);
        if ($pem === null) return ['ok' => false, 'error' => 'unsupported_key'];

        $alg = (int)($cose[3] ?? self::ALG_ES256);
        $ok = openssl_verify($signedData, $signature, $pem, OPENSSL_ALGO_SHA256);
        if ($ok !== 1) return ['ok' => false, 'error' => 'signature_invalid'];

        // Clone detection via signature counter.
        $newCount = $parsed['signCount'];
        $oldCount = (int)$cred['sign_count'];
        if ($newCount !== 0 || $oldCount !== 0) {
            if ($newCount <= $oldCount) {
                Audit::log('auth.webauthn.counter_anomaly', 'webauthn_credential', $credIdB64, 'denied',
                           ['old' => $oldCount, 'new' => $newCount]);
                return ['ok' => false, 'error' => 'counter_anomaly'];
            }
        }

        DB::run("UPDATE webauthn_credentials SET sign_count = :s, last_used_at = NOW() WHERE id = :i",
                ['s' => $newCount, 'i' => $cred['id']]);

        $user = DB::first("SELECT * FROM users WHERE id = :i AND status='active'", ['i' => $cred['user_id']]);
        if (!$user) return ['ok' => false, 'error' => 'user_inactive'];

        Audit::log('auth.webauthn.verified', 'webauthn_credential', $credIdB64, 'success', ['user' => $user['id']]);
        return ['ok' => true, 'user' => $user];
    }

    // ---------------- authenticatorData parsing ----------------

    /** @return array|null { rpIdHash, flags, signCount, aaguid, credentialId, cose } */
    private static function parseAuthData(string $authData, bool $expectAttested = true): ?array
    {
        if (strlen($authData) < 37) return null;
        $rpIdHash = substr($authData, 0, 32);
        $flagsByte = ord($authData[32]);
        $flags = [
            'up' => (bool)($flagsByte & 0x01),
            'uv' => (bool)($flagsByte & 0x04),
            'at' => (bool)($flagsByte & 0x40),
            'ed' => (bool)($flagsByte & 0x80),
        ];
        $signCount = unpack('N', substr($authData, 33, 4))[1];

        $out = ['rpIdHash' => $rpIdHash, 'flags' => $flags, 'signCount' => $signCount,
                'aaguid' => null, 'credentialId' => null, 'cose' => null];

        if ($flags['at']) {
            if (strlen($authData) < 55) return null;
            $aaguidRaw = substr($authData, 37, 16);
            $credLen = unpack('n', substr($authData, 53, 2))[1];
            $credId = substr($authData, 55, $credLen);
            $cosePos = 55 + $credLen;
            $coseBytes = substr($authData, $cosePos);
            $offset = 0;
            $cose = Cbor::decodeFirst($coseBytes, $offset);
            $out['aaguid'] = self::guidString($aaguidRaw);
            $out['credentialId'] = $credId;
            $out['cose'] = is_array($cose) ? $cose : null;
        } elseif ($expectAttested) {
            return null;
        }
        return $out;
    }

    // ---------------- COSE key handling ----------------

    /** Build an OpenSSL-readable PEM public key from a COSE key map, or null. */
    private static function cosePem(array $cose): ?string
    {
        $kty = $cose[1] ?? null;
        $alg = $cose[3] ?? null;

        if ($kty === 2 && (int)$alg === self::ALG_ES256) { // EC2 / P-256
            $x = $cose[-2] ?? null; $y = $cose[-3] ?? null;
            if (!is_string($x) || !is_string($y) || strlen($x) !== 32 || strlen($y) !== 32) return null;
            $der = hex2bin('3059301306072a8648ce3d020106082a8648ce3d030107034200')
                 . "\x04" . $x . $y;
            return self::derToPem($der, 'PUBLIC KEY');
        }

        if ($kty === 3 && (int)$alg === self::ALG_RS256) { // RSA
            $n = $cose[-1] ?? null; $e = $cose[-2] ?? null;
            if (!is_string($n) || !is_string($e)) return null;
            $rsaPub = self::derSeq(self::derInt($n) . self::derInt($e));
            // Wrap PKCS#1 in SubjectPublicKeyInfo (algorithm = rsaEncryption).
            $algId = self::derSeq(hex2bin('06092a864886f70d0101010500'));
            $spki = self::derSeq($algId . self::derBitString("\x00" . $rsaPub));
            return self::derToPem($spki, 'PUBLIC KEY');
        }

        return null;
    }

    /** @return array<int,mixed> stored JSON -> COSE map with binary values restored. */
    private static function coseFromJson(array $json): array
    {
        $cose = [];
        foreach ($json as $k => $v) {
            $ik = (int)$k;
            $cose[$ik] = (in_array($ik, [-1, -2, -3], true) && is_string($v)) ? base64_decode($v) : $v;
        }
        return $cose;
    }

    /** COSE map -> JSON-safe (binary components base64'd). */
    private static function coseToJson(array $cose): array
    {
        $out = [];
        foreach ($cose as $k => $v) {
            $out[(string)$k] = (in_array($k, [-1, -2, -3], true) && is_string($v)) ? base64_encode($v) : $v;
        }
        return $out;
    }

    // ---------------- DER helpers ----------------

    private static function derInt(string $bytes): string
    {
        $bytes = ltrim($bytes, "\x00");
        if ($bytes === '') $bytes = "\x00";
        if (ord($bytes[0]) & 0x80) $bytes = "\x00" . $bytes;
        return "\x02" . self::derLen(strlen($bytes)) . $bytes;
    }

    private static function derSeq(string $content): string
    {
        return "\x30" . self::derLen(strlen($content)) . $content;
    }

    private static function derBitString(string $content): string
    {
        return "\x03" . self::derLen(strlen($content)) . $content;
    }

    private static function derLen(int $len): string
    {
        if ($len < 0x80) return chr($len);
        $bytes = '';
        while ($len > 0) { $bytes = chr($len & 0xFF) . $bytes; $len >>= 8; }
        return chr(0x80 | strlen($bytes)) . $bytes;
    }

    private static function derToPem(string $der, string $label): string
    {
        return "-----BEGIN $label-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END $label-----\n";
    }

    // ---------------- encoding helpers ----------------

    public static function b64url(string $raw): string
    {
        return rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
    }

    public static function b64urlDecode(string $s): string
    {
        $s = strtr($s, '-_', '+/');
        $pad = strlen($s) % 4;
        if ($pad) $s .= str_repeat('=', 4 - $pad);
        $d = base64_decode($s, true);
        return $d === false ? '' : $d;
    }

    private static function guidString(string $raw): ?string
    {
        if (strlen($raw) !== 16) return null;
        $h = bin2hex($raw);
        return sprintf('%s-%s-%s-%s-%s',
            substr($h, 0, 8), substr($h, 8, 4), substr($h, 12, 4), substr($h, 16, 4), substr($h, 20, 12));
    }
}
