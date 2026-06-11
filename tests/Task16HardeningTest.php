<?php
/**
 * Task 16 — Security Hardening unit tests (database-free).
 *
 * Covers the SSRF guard (private/metadata blocking, scheme allow-list) and the
 * secret scanner (detection + placeholder suppression).
 */
declare(strict_types=1);

use Spectranox\Core\{Ssrf, SecretScanner};

return [
    'ssrf_blocks_private_and_metadata_ips' => function (): void {
        assertTrue(Ssrf::isPrivateIp('127.0.0.1'), 'loopback blocked');
        assertTrue(Ssrf::isPrivateIp('10.0.0.5'), 'private 10/8 blocked');
        assertTrue(Ssrf::isPrivateIp('192.168.1.1'), 'private 192.168 blocked');
        assertTrue(Ssrf::isPrivateIp('169.254.169.254'), 'cloud metadata blocked');
        assertTrue(Ssrf::isPrivateIp('::1'), 'ipv6 loopback blocked');
        assertTrue(!Ssrf::isPrivateIp('8.8.8.8'), 'public IP allowed');
        assertTrue(!Ssrf::isPrivateIp('1.1.1.1'), 'public IP allowed');
    },

    'ssrf_validate_url' => function (): void {
        assertTrue(!Ssrf::validate('ftp://example.com/x')['ok'], 'non-http scheme blocked');
        assertTrue(!Ssrf::validate('http://127.0.0.1/admin')['ok'], 'literal loopback blocked');
        assertEquals('private_ip', Ssrf::validate('http://169.254.169.254/latest/meta-data')['reason'], 'metadata reason');
        assertTrue(!Ssrf::validate('not a url')['ok'], 'malformed blocked');
        // Public literal IP passes (no DNS needed).
        assertTrue(Ssrf::validate('https://8.8.8.8/')['ok'], 'public literal IP allowed');
    },

    'secret_scanner_detects' => function (): void {
        $aws = SecretScanner::scan('const key = "AKIA1234567890ABCDEF";');
        assertTrue(count($aws) >= 1, 'AWS key detected');
        assertEquals('aws_access_key_id', $aws[0]['type'], 'type is aws key');

        $pk = SecretScanner::scan("foo\n-----BEGIN RSA PRIVATE KEY-----\nbar");
        assertTrue(count($pk) >= 1, 'private key block detected');
        assertEquals(2, $pk[0]['line'], 'line number reported');
    },

    'secret_scanner_ignores_placeholders' => function (): void {
        assertEquals(0, count(SecretScanner::scan('api_key = "your-api-key-here"')), 'placeholder ignored');
        assertEquals(0, count(SecretScanner::scan('password = "changeme123456"')), 'changeme ignored');
        assertEquals(0, count(SecretScanner::scan('token = "${ENV_TOKEN}"')), 'env interpolation ignored');
    },
];
