<?php
/**
 * Task 8 — Threat Hunting Platform unit tests (database-free).
 *
 * Covers the pure hunt logic: entity-type → column mapping and ATT&CK
 * technique-vs-tactic detection used to route attack hunts.
 */
declare(strict_types=1);

use Spectranox\Modules\Hunt\HuntEngine;

return [
    'entity_column_mapping' => function (): void {
        assertEquals('src_ip', HuntEngine::entityColumn('ip'), 'ip → src_ip');
        assertEquals('user_name', HuntEngine::entityColumn('user'), 'user → user_name');
        assertEquals('host_name', HuntEngine::entityColumn('host'), 'host → host_name');
        assertNull(HuntEngine::entityColumn('domain'), 'unsupported type → null');
    },

    'attack_technique_detection' => function (): void {
        assertTrue(HuntEngine::isTechnique('T1059'), 'base technique');
        assertTrue(HuntEngine::isTechnique('T1059.001'), 'sub-technique');
        assertTrue(HuntEngine::isTechnique('t1110'), 'case-insensitive');
        assertTrue(!HuntEngine::isTechnique('Execution'), 'tactic name is not a technique');
        assertTrue(!HuntEngine::isTechnique('T123'), 'too short');
        assertTrue(!HuntEngine::isTechnique('Credential Access'), 'tactic phrase');
    },
];
