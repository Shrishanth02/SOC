<?php
/**
 * Regression — Correlation/KillChain tactic-taxonomy normalisation.
 * Guards the root cause of attack_chains=0: alerts persisted mitre_tactic in
 * lowercase_snake_case while KillChain keyed on Title-Case ATT&CK names, so
 * pattern/progression matching never matched. Pure functions; no database.
 */
declare(strict_types=1);

use Spectranox\Modules\Detection\KillChain;

return [
    'canon_tactic_normalises_snake_case' => function (): void {
        assertEquals('Initial Access', KillChain::canonTactic('initial_access'), 'snake → Title');
        assertEquals('Credential Access', KillChain::canonTactic('credential_access'), 'snake → Title');
        assertEquals('Command and Control', KillChain::canonTactic('command_and_control'), 'preserves lowercase "and"');
        assertEquals('Execution', KillChain::canonTactic('Execution'), 'already-canonical passes through');
        assertEquals('Execution', KillChain::canonTactic('EXECUTION'), 'case-insensitive');
        assertEquals('not_a_tactic', KillChain::canonTactic('not_a_tactic'), 'unknown passes through unchanged');
    },

    'ordered_subsequence_matches_after_canon' => function (): void {
        // Real alert tactics (snake) → canon → must match a named pattern.
        $seq = array_map([KillChain::class, 'canonTactic'], ['reconnaissance', 'initial_access', 'execution', 'credential_access']);
        assertTrue(KillChain::isOrderedSubsequence($seq, ['Initial Access', 'Execution']), 'IA→Exec subsequence matches');
        assertTrue(!KillChain::isOrderedSubsequence($seq, ['Execution', 'Initial Access']), 'wrong order does not match');
    },

    'progression_stages_built_from_snake_case' => function (): void {
        // Before the fix this returned [] (all tactics dropped by isset() on snake keys).
        $seq = array_map([KillChain::class, 'canonTactic'], ['reconnaissance', 'initial_access', 'execution', 'credential_access']);
        $stages = KillChain::progressionStages($seq);
        assertTrue(count($stages) >= 3, 'progression yields >=3 distinct kill-chain stages (was 0)');
        assertEquals('Reconnaissance', $stages[0], 'progression starts at earliest phase');
    },
];
