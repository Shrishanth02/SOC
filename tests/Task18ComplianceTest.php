<?php
/**
 * Task 18 — Compliance & Governance unit tests (database-free).
 *
 * Covers the framework control mappings and the pure coverage-scoring math.
 */
declare(strict_types=1);

use Spectranox\Modules\Compliance\{Frameworks, ReportEngine};

return [
    'frameworks_present' => function (): void {
        $fw = Frameworks::list();
        foreach (['ISO 27001', 'SOC 2', 'PCI DSS', 'HIPAA', 'NIST CSF'] as $need) {
            assertTrue(in_array($need, $fw, true), "framework $need present");
            assertTrue(count(Frameworks::controls($need)) > 0, "$need has controls");
        }
        assertEquals([], Frameworks::controls('Nonexistent'), 'unknown framework → empty');
    },

    'controls_have_signals' => function (): void {
        foreach (Frameworks::list() as $fw) {
            foreach (Frameworks::controls($fw) as $c) {
                assertTrue(isset($c['id'], $c['name'], $c['signal']), "$fw control shape");
            }
        }
    },

    'coverage_scoring' => function (): void {
        assertEquals(1.0, ReportEngine::weight('met'), 'met = 1');
        assertEquals(0.5, ReportEngine::weight('partial'), 'partial = 0.5');
        assertEquals(0.0, ReportEngine::weight('gap'), 'gap = 0');

        assertEquals(100.0, ReportEngine::coverage(['met', 'met']), 'all met = 100%');
        assertEquals(0.0, ReportEngine::coverage(['gap', 'gap']), 'all gap = 0%');
        assertEquals(75.0, ReportEngine::coverage(['met', 'partial']), 'met+partial = 75%');
        assertEquals(0.0, ReportEngine::coverage([]), 'empty = 0%');
    },
];
