<?php
/**
 * Task 10 — SOAR approval gates (database-free unit slice).
 *
 * Validates the pure gate decision used by the playbook engine: a step pauses
 * for human approval only when it opts in (requires_approval) and is not already
 * approved for that step — keeping existing playbooks unchanged (backward compat).
 */
declare(strict_types=1);

use Spectranox\Modules\Playbooks\Engine;

return [
    'gate_opt_in_only' => function (): void {
        // Non-gated step never pauses (existing playbooks keep auto-executing).
        assertTrue(!Engine::shouldPause(['action' => 'block_ip'], false), 'no requires_approval → never pauses');
        assertTrue(!Engine::shouldPause(['action' => 'block_ip', 'requires_approval' => false], false), 'explicit false → no pause');
    },
    'gate_pauses_until_approved' => function (): void {
        $step = ['action' => 'isolate_endpoint', 'requires_approval' => true];
        assertTrue(Engine::shouldPause($step, false), 'gated step pauses when not yet approved');
        assertTrue(!Engine::shouldPause($step, true), 'gated step proceeds once approved for this step');
    },
];
