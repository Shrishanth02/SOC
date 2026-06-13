<?php
/**
 * Task 3 — OWASP API Security Top 10 (2023) coverage mapping (database-free).
 * Verifies the action/title/technique → API1–API10 classifier.
 */
declare(strict_types=1);

use Spectranox\Modules\Detection\OwaspApi;

return [
    'classify_by_sensor_action' => function (): void {
        assertEquals('API1', OwaspApi::classify(['action' => 'api.bola_enum']), 'bola enum -> BOLA');
        assertEquals('API1', OwaspApi::classify(['action' => 'api.bola_enum_high']), 'bola enum high -> BOLA');
        assertEquals('API2', OwaspApi::classify(['action' => 'auth.brute_force']), 'brute -> Broken Auth');
        assertEquals('API2', OwaspApi::classify(['action' => 'api.jwt_alg_confusion']), 'jwt alg confusion -> Broken Auth');
        assertEquals('API3', OwaspApi::classify(['action' => 'api.mass_assignment']), 'mass assignment -> Property Level');
        assertEquals('API4', OwaspApi::classify(['action' => 'api.graphql_batch']), 'graphql batch -> Resource Consumption');
        assertEquals('API4', OwaspApi::classify(['action' => 'abuse.dos_severe']), 'dos -> Resource Consumption');
        assertEquals('API5', OwaspApi::classify(['action' => 'recon.admin_panel']), 'admin panel -> Function Level');
        assertEquals('API7', OwaspApi::classify(['action' => 'ssrf.cloud_meta']), 'ssrf -> SSRF');
        assertEquals('API8', OwaspApi::classify(['action' => 'recon.dotgit']), '.git -> Misconfig');
        assertEquals('API9', OwaspApi::classify(['action' => 'api.graphql_introspection']), 'introspection -> Inventory');
        assertEquals('API10', OwaspApi::classify(['action' => 'deser.java']), 'deser -> Unsafe Consumption');
    },
    'injection_is_not_an_api_category' => function (): void {
        // API Top 10 (2023) excludes generic injection; sqli/xss must classify to null here.
        assertNull(OwaspApi::classify(['action' => 'sqli.union']), 'sqli -> not an API category');
        assertNull(OwaspApi::classify(['action' => 'xss.script_tag']), 'xss -> not an API category');
    },
    'graphql_batch_vs_introspection_distinct' => function (): void {
        assertEquals('API4', OwaspApi::classify(['action' => 'api.graphql_batch', 'mitre_technique' => 'T1499']));
        assertEquals('API9', OwaspApi::classify(['action' => 'api.graphql_introspection', 'mitre_technique' => 'T1592']));
    },
    'title_disambiguates' => function (): void {
        assertEquals('API1', OwaspApi::classify(['title' => 'IDOR / BOLA on /api/orders', 'mitre_technique' => 'T1190']), 'IDOR alert -> API1 not API7');
        assertEquals('API7', OwaspApi::classify(['title' => 'SSRF Attempt', 'mitre_technique' => 'T1190']));
        assertEquals('API3', OwaspApi::classify(['title' => 'Mass Assignment Detected', 'mitre_technique' => 'T1068']));
    },
    'technique_fallback' => function (): void {
        assertEquals('API2', OwaspApi::classify(['mitre_technique' => 'T1110.001']), 'T1110.* -> API2');
        assertEquals('API3', OwaspApi::classify(['mitre_technique' => 'T1068']), 'T1068 -> API3');
        assertEquals('API4', OwaspApi::classify(['mitre_technique' => 'T1498']), 'T1498 -> API4');
    },
    'unknown_is_null' => function (): void {
        assertNull(OwaspApi::classify(['action' => 'web.heartbeat', 'mitre_technique' => '']), 'benign -> no API class');
    },
    'all_ten_categories_defined' => function (): void {
        assertEquals(10, count(OwaspApi::CATEGORIES), 'API1..API10 present');
        foreach (OwaspApi::CATEGORIES as $id => $c) {
            assertTrue(isset($c['name'], $c['techniques'], $c['actions'], $c['hunt']), "category $id well-formed");
        }
    },
];
