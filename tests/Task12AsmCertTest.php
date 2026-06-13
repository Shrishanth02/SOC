<?php
/**
 * Task 12 — ASM 2.0 certificate inventory (database-free).
 *
 * Validates the pure cert logic: parseCert normalizes openssl_x509_parse output
 * (subject/issuer/SANs/self-signed), daysToExpiry math, and status classification
 * (valid / expiring / expired / self_signed).
 */
declare(strict_types=1);

use Spectranox\Modules\ASM\Certificates;

return [
    'parse_cert_extracts_fields' => function (): void {
        $cert = [
            'subject' => ['CN' => 'example.com', 'O' => 'Example Inc'],
            'issuer'  => ['CN' => 'R3', 'O' => "Let's Encrypt"],
            'serialNumberHex' => 'AB12',
            'validFrom_time_t' => 1700000000,
            'validTo_time_t'   => 1800000000,
            'extensions' => ['subjectAltName' => 'DNS:example.com, DNS:www.example.com, DNS:api.example.com'],
        ];
        $p = Certificates::parseCert($cert);
        assertEquals('example.com', $p['subject_cn']);
        assertTrue(str_contains($p['issuer'], 'R3'), 'issuer carries CN');
        assertEquals(3, count($p['sans']), 'three SANs (subdomain discovery)');
        assertTrue(in_array('api.example.com', $p['sans'], true), 'SAN subdomain captured');
        assertTrue(!$p['self_signed'], 'CA-issued is not self-signed');
    },
    'parse_cert_detects_self_signed' => function (): void {
        $dn = ['CN' => 'internal.local', 'O' => 'Acme'];
        $p = Certificates::parseCert(['subject' => $dn, 'issuer' => $dn, 'validTo_time_t' => 1800000000]);
        assertTrue($p['self_signed'], 'subject == issuer → self-signed');
    },
    'days_to_expiry' => function (): void {
        $now = 1_000_000_000;
        assertEquals(10, Certificates::daysToExpiry($now + 10 * 86400, $now), '10 days out');
        assertTrue(Certificates::daysToExpiry($now - 5 * 86400, $now) < 0, 'expired is negative');
    },
    'classify_status' => function (): void {
        assertEquals('expired', Certificates::classify(-1, false), 'past valid_to → expired');
        assertEquals('expiring', Certificates::classify(10, false), 'within 30d → expiring');
        assertEquals('self_signed', Certificates::classify(200, true), 'self-signed flagged');
        assertEquals('valid', Certificates::classify(200, false), 'long-lived CA cert → valid');
        // Expired takes precedence over self-signed.
        assertEquals('expired', Certificates::classify(-3, true), 'expired beats self_signed');
    },
];
