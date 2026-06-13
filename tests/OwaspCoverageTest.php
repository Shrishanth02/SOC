<?php
/**
 * Task 2 — OWASP Top 10 coverage mapping (database-free).
 * Verifies the action/title/technique → OWASP A01–A10 classifier.
 */
declare(strict_types=1);

use Spectranox\Modules\Detection\Owasp;

return [
    'classify_by_sensor_action' => function (): void {
        assertEquals('A03', Owasp::classify(['action' => 'sqli.union']), 'sqli -> Injection');
        assertEquals('A03', Owasp::classify(['action' => 'xss.script_tag']), 'xss -> Injection');
        assertEquals('A10', Owasp::classify(['action' => 'ssrf.gopher']), 'ssrf -> SSRF');
        assertEquals('A07', Owasp::classify(['action' => 'auth.brute_force']), 'brute -> AuthN failures');
        assertEquals('A05', Owasp::classify(['action' => 'recon.dotgit']), '.git -> Misconfig');
        assertEquals('A06', Owasp::classify(['action' => 'cve.log4shell']), 'cve -> Vulnerable components');
        assertEquals('A08', Owasp::classify(['action' => 'upload.shell_ext']), 'upload -> Integrity failures');
    },
    'ssrf_not_swallowed_by_injection' => function (): void {
        // ssrf.* and sqli.* both relate to T1190; action prefix must keep them distinct.
        assertEquals('A10', Owasp::classify(['action' => 'ssrf.cloud_meta', 'mitre_technique' => 'T1190']));
        assertEquals('A03', Owasp::classify(['action' => 'sqli.tautology', 'mitre_technique' => 'T1190']));
    },
    'title_disambiguates_broad_technique' => function (): void {
        // Alerts only carry a (broad) technique; the title resolves the ambiguity.
        assertEquals('A03', Owasp::classify(['title' => 'SQL Injection Detected', 'mitre_technique' => 'T1190']), 'SQLi alert -> A03 not A01');
        assertEquals('A10', Owasp::classify(['title' => 'SSRF Attempt', 'mitre_technique' => 'T1190']));
        assertEquals('A07', Owasp::classify(['title' => 'Authentication Attack (Brute Force)', 'mitre_technique' => 'T1110']));
    },
    'technique_fallback' => function (): void {
        assertEquals('A07', Owasp::classify(['mitre_technique' => 'T1110.001']), 'T1110.* -> A07');
        assertEquals('A02', Owasp::classify(['mitre_technique' => 'T1552']), 'T1552 -> Crypto/secrets');
    },
    'unknown_is_null' => function (): void {
        assertNull(Owasp::classify(['action' => 'web.heartbeat', 'mitre_technique' => '']), 'benign -> no OWASP class');
    },
    'all_ten_categories_defined' => function (): void {
        assertEquals(10, count(Owasp::CATEGORIES), 'A01..A10 present');
        foreach (Owasp::CATEGORIES as $id => $c) {
            assertTrue(isset($c['name'], $c['techniques'], $c['actions'], $c['hunt']), "category $id well-formed");
        }
    },
];
