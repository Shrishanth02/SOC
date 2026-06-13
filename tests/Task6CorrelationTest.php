<?php
/**
 * Task 6 — Correlation Engine 3.0: generic multi-stage progression detection
 * (database-free). Validates KillChain::progressionStages, the pure logic that
 * surfaces novel attack chains matching no named template.
 */
declare(strict_types=1);

use Spectranox\Modules\Detection\KillChain;

return [
    'progression_detects_ordered_chain' => function (): void {
        // Recon → Execution → Collection → Exfiltration: phases 0,3,10,12 (increasing).
        $seq = ['Reconnaissance', 'Execution', 'Collection', 'Exfiltration'];
        $stages = KillChain::progressionStages($seq);
        assertEquals(4, count($stages), 'four ordered kill-chain stages should be returned');
        assertEquals($seq, $stages, 'progression preserves kill-chain order');
    },
    'progression_ignores_backwards_jump' => function (): void {
        // Impact(13) first, then Recon(0) → Initial Access(2): longest non-decreasing run is the last two.
        $stages = KillChain::progressionStages(['Impact', 'Reconnaissance', 'Initial Access']);
        assertEquals(['Reconnaissance', 'Initial Access'], $stages, 'backwards jump is not a progression');
        assertTrue(count($stages) < 3, 'a non-progressing sequence yields < 3 stages (no generic chain)');
    },
    'progression_collapses_duplicates' => function (): void {
        $stages = KillChain::progressionStages(['Discovery', 'Discovery', 'Lateral Movement']);
        assertEquals(['Discovery', 'Lateral Movement'], $stages, 'duplicate tactics collapse to distinct stages');
    },
    'progression_empty_on_unknown_tactics' => function (): void {
        assertEquals([], KillChain::progressionStages(['Nonsense', 'Bogus']), 'unknown tactics yield no stages');
    },
    'ordered_subsequence_still_matches_named_pattern' => function (): void {
        $seq = ['Initial Access', 'Execution', 'Command and Control'];
        assertTrue(KillChain::isOrderedSubsequence($seq, ['Initial Access', 'Execution', 'Command and Control']));
        assertTrue(KillChain::isOrderedSubsequence(['Initial Access', 'Discovery', 'Execution', 'Command and Control'], ['Initial Access', 'Execution', 'Command and Control']));
    },
];
