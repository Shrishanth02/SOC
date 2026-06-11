<?php
/**
 * Task 5 — Security Data Lake unit tests (database-free).
 *
 * Validates the pure OpenSearch query-DSL builder and the default driver
 * selection (MySQL fallback when OpenSearch is not configured).
 */
declare(strict_types=1);

use Spectranox\Modules\Search\SearchService;

return [
    'driver_defaults_to_mysql' => function (): void {
        // No SEARCH_DRIVER/OPENSEARCH_HOST in the test env → MySQL fallback.
        assertEquals('mysql', SearchService::driver(), 'defaults to mysql without OpenSearch config');
    },

    'query_builder_tenant_scoped' => function (): void {
        $q = SearchService::buildQuery(['tenant_id' => 'T1']);
        $filters = $q['query']['bool']['filter'];
        $hasTenant = false;
        foreach ($filters as $f) { if (($f['term']['tenant_id'] ?? null) === 'T1') $hasTenant = true; }
        assertTrue($hasTenant, 'tenant_id is always a filter');
        // match_all when no free-text query supplied.
        assertTrue(isset($q['query']['bool']['must'][0]['match_all']), 'match_all when no q');
    },

    'query_builder_terms_and_range' => function (): void {
        $q = SearchService::buildQuery([
            'tenant_id' => 'T1', 'q' => 'powershell', 'severity' => 'HIGH',
            'category' => 'process', 'from' => '2026-06-01T00:00:00Z', 'to' => '2026-06-11T00:00:00Z',
            'size' => 50,
        ]);
        assertEquals(50, $q['size'], 'size honored');
        // free-text becomes a query_string must.
        assertTrue(isset($q['query']['bool']['must'][0]['query_string']), 'query_string for free text');
        // severity + category term filters present.
        $terms = [];
        foreach ($q['query']['bool']['filter'] as $f) {
            if (isset($f['term'])) $terms = array_merge($terms, array_keys($f['term']));
            if (isset($f['range'])) $terms[] = 'range:' . array_key_first($f['range']);
        }
        assertTrue(in_array('severity', $terms, true), 'severity filter');
        assertTrue(in_array('category', $terms, true), 'category filter');
        assertTrue(in_array('range:occurred_at', $terms, true), 'time range filter');
    },

    'query_builder_caps_size' => function (): void {
        $q = SearchService::buildQuery(['tenant_id' => 'T1', 'size' => 999999]);
        assertTrue($q['size'] <= 1000, 'size capped at 1000');
        $q2 = SearchService::buildQuery(['tenant_id' => 'T1', 'size' => -5]);
        assertTrue($q2['size'] >= 1, 'size floored at 1');
    },
];
