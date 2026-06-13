<?php
declare(strict_types=1);

namespace Spectranox\Modules\ASM;

use Spectranox\Core\{DB, Ulid, Ssrf};

/**
 * TLS certificate inventory + expiry monitoring (ASM 2.0).
 *
 * For each external-facing asset with a hostname, the worker fetches the leaf
 * certificate over a TLS handshake and records issuer/subject/SANs/validity.
 * Two wins from one mechanism: (1) certificate expiry monitoring, and (2) passive
 * subdomain discovery — the certificate's SANs are additional names for the org.
 *
 * Network fetch is worker-only (off the ingestion hot path). Pure parsing and
 * classification (parseCert / classify / daysToExpiry) are unit-tested.
 */
final class Certificates
{
    public const EXPIRING_DAYS = 30;

    /** Days until expiry from a unix timestamp. Pure. */
    public static function daysToExpiry(int $validToTs, ?int $now = null): int
    {
        $now ??= time();
        return (int)floor(($validToTs - $now) / 86400);
    }

    /** Classify certificate status. Pure. */
    public static function classify(int $daysToExpiry, bool $selfSigned): string
    {
        if ($daysToExpiry < 0)  return 'expired';
        if ($selfSigned)        return 'self_signed';
        if ($daysToExpiry <= self::EXPIRING_DAYS) return 'expiring';
        return 'valid';
    }

    /**
     * Normalize the output of openssl_x509_parse() into our inventory shape. Pure.
     * @param array $cert openssl_x509_parse() structure
     */
    public static function parseCert(array $cert): array
    {
        $subjectCn = $cert['subject']['CN'] ?? ($cert['subject']['O'] ?? '');
        $issuerCn  = $cert['issuer']['CN'] ?? ($cert['issuer']['O'] ?? '');
        $issuerOrg = $cert['issuer']['O'] ?? '';
        $issuer    = trim($issuerCn . ($issuerOrg && $issuerOrg !== $issuerCn ? " ($issuerOrg)" : ''));

        $sans = [];
        $san = $cert['extensions']['subjectAltName'] ?? '';
        if ($san !== '') {
            foreach (explode(',', $san) as $part) {
                $part = trim($part);
                if (stripos($part, 'DNS:') === 0) $sans[] = strtolower(substr($part, 4));
            }
        }

        $from = isset($cert['validFrom_time_t']) ? (int)$cert['validFrom_time_t'] : null;
        $to   = isset($cert['validTo_time_t']) ? (int)$cert['validTo_time_t'] : null;
        // Self-signed: subject DN equals issuer DN.
        $selfSigned = !empty($cert['subject']) && ($cert['subject'] === ($cert['issuer'] ?? null));

        return [
            'subject_cn'  => $subjectCn,
            'issuer'      => $issuer,
            'sans'        => array_values(array_unique($sans)),
            'serial'      => (string)($cert['serialNumberHex'] ?? ($cert['serialNumber'] ?? '')),
            'valid_from'  => $from,
            'valid_to'    => $to,
            'self_signed' => $selfSigned,
        ];
    }

    /**
     * Fetch the leaf certificate from a host over TLS. Returns the parseCert()
     * shape, or null when unreachable. Worker-only network call; guarded against
     * connecting to private/internal addresses.
     */
    public static function fetch(string $host, int $port = 443, int $timeout = 8): ?array
    {
        $host = strtolower(trim($host));
        if ($host === '' || !preg_match('/^[a-z0-9.-]+$/', $host)) return null;
        $ip = gethostbyname($host);
        if ($ip === $host || Ssrf::isPrivateIp($ip)) return null; // unresolved or internal

        $ctx = stream_context_create(['ssl' => [
            'capture_peer_cert' => true,
            'verify_peer'       => false,
            'verify_peer_name'  => false,
            'SNI_enabled'       => true,
            'peer_name'         => $host,
        ]]);
        $client = @stream_socket_client(
            "ssl://$host:$port", $errno, $errstr, $timeout,
            STREAM_CLIENT_CONNECT, $ctx
        );
        if (!$client) return null;
        $params = stream_context_get_params($client);
        @fclose($client);
        $peer = $params['options']['ssl']['peer_certificate'] ?? null;
        if (!$peer) return null;
        $parsed = @openssl_x509_parse($peer);
        if (!is_array($parsed)) return null;
        return self::parseCert($parsed);
    }

    public static function recomputeAll(string $tenantId): int
    {
        $assets = DB::all(
            "SELECT id, hostname FROM assets
              WHERE tenant_id = :t AND external_facing = 1 AND hostname IS NOT NULL AND hostname <> ''",
            ['t' => $tenantId]
        );
        $n = 0;
        foreach ($assets as $a) {
            if (self::scan($tenantId, (string)$a['hostname'], 443, $a['id'])) $n++;
        }
        return $n;
    }

    /** Fetch + upsert one host's certificate. Returns true on a successful read. */
    public static function scan(string $tenantId, string $host, int $port = 443, ?string $assetId = null): bool
    {
        $cert = self::fetch($host, $port);
        $now  = date('Y-m-d H:i:s.v');

        if ($cert === null) {
            DB::run(
                "INSERT INTO asm_certificates (id, tenant_id, asset_id, host, port, status, last_checked_at)
                 VALUES (:id,:t,:aid,:h,:p,'unreachable',:ts)
                 ON DUPLICATE KEY UPDATE status='unreachable', last_checked_at=:ts, asset_id=:aid",
                ['id' => Ulid::generate(), 't' => $tenantId, 'aid' => $assetId, 'h' => $host, 'p' => $port, 'ts' => $now]
            );
            return false;
        }

        $days = $cert['valid_to'] !== null ? self::daysToExpiry($cert['valid_to']) : 9999;
        $status = self::classify($days, $cert['self_signed']);

        DB::run(
            "INSERT INTO asm_certificates
               (id, tenant_id, asset_id, host, port, subject_cn, issuer, sans, serial, valid_from, valid_to, days_to_expiry, self_signed, status, last_checked_at)
             VALUES (:id,:t,:aid,:h,:p,:cn,:iss,:sans,:ser,:vf,:vt,:days,:ss,:st,:ts)
             ON DUPLICATE KEY UPDATE
               asset_id=:aid, subject_cn=:cn, issuer=:iss, sans=:sans, serial=:ser,
               valid_from=:vf, valid_to=:vt, days_to_expiry=:days, self_signed=:ss, status=:st, last_checked_at=:ts",
            [
                'id' => Ulid::generate(), 't' => $tenantId, 'aid' => $assetId, 'h' => $host, 'p' => $port,
                'cn' => $cert['subject_cn'], 'iss' => $cert['issuer'],
                'sans' => json_encode($cert['sans']), 'ser' => $cert['serial'],
                'vf' => $cert['valid_from'] ? date('Y-m-d H:i:s', $cert['valid_from']) : null,
                'vt' => $cert['valid_to'] ? date('Y-m-d H:i:s', $cert['valid_to']) : null,
                'days' => $days, 'ss' => $cert['self_signed'] ? 1 : 0, 'st' => $status, 'ts' => $now,
            ]
        );
        return true;
    }
}
