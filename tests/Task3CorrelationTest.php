<?php
/**
 * Task 3 — Correlation Engine 2.0 unit tests (database-free).
 *
 * Covers the pure correlation logic: kill-chain ordered-subsequence matching,
 * entity-graph edge extraction, and campaign clustering (union-find).
 */
declare(strict_types=1);

use Spectranox\Modules\Detection\{KillChain, EntityGraph, CampaignDetector};

return [
    'killchain_ordered_subsequence' => function (): void {
        $seq = ['Initial Access', 'Discovery', 'Execution', 'Command and Control'];
        assertTrue(KillChain::isOrderedSubsequence($seq, ['Initial Access', 'Execution', 'Command and Control']), 'in-order subsequence matches');
        // Out of order must not match.
        assertTrue(!KillChain::isOrderedSubsequence($seq, ['Execution', 'Initial Access']), 'reversed order fails');
        // Missing tactic fails.
        assertTrue(!KillChain::isOrderedSubsequence(['Execution'], ['Execution', 'Persistence']), 'missing stage fails');
        // Exact match.
        assertTrue(KillChain::isOrderedSubsequence(['Execution'], ['Execution']), 'single stage matches');
    },

    'entity_graph_edges_are_pairwise_and_canonical' => function (): void {
        $edges = EntityGraph::edgesFromEntities([
            'ips'   => ['1.1.1.1'],
            'hosts' => ['web01'],
            'users' => ['alice'],
        ]);
        // 3 nodes → 3 undirected pairs.
        assertEquals(3, count($edges), 'pairwise count');
        // Canonical ordering: each edge ordered by "type|value" string.
        foreach ($edges as [$st, $sv, $dt, $dv]) {
            assertTrue("$st|$sv" <= "$dt|$dv", 'edge endpoints canonicalized');
        }
        // No edges for a single node.
        assertEquals(0, count(EntityGraph::edgesFromEntities(['ips' => ['9.9.9.9']])), 'single node has no edges');
    },

    'campaign_clustering_unions_shared_indicators' => function (): void {
        // a & b share 1.1.1.1; c is independent.
        $clusters = CampaignDetector::cluster([
            ['id' => 'a', 'indicators' => ['1.1.1.1', 'evil.com']],
            ['id' => 'b', 'indicators' => ['1.1.1.1', 'bad.com']],
            ['id' => 'c', 'indicators' => ['8.8.8.8']],
        ]);
        // Find the cluster containing 'a'.
        $withA = null; $withC = null;
        foreach ($clusters as $cl) { if (in_array('a', $cl, true)) $withA = $cl; if (in_array('c', $cl, true)) $withC = $cl; }
        assertTrue($withA !== null && in_array('b', $withA, true), 'a and b cluster together via shared IP');
        assertTrue($withC !== null && !in_array('a', $withC, true), 'c is separate');
    },

    'campaign_clustering_transitive' => function (): void {
        // a-b share x, b-c share y → a,b,c all one cluster (transitive).
        $clusters = CampaignDetector::cluster([
            ['id' => 'a', 'indicators' => ['x']],
            ['id' => 'b', 'indicators' => ['x', 'y']],
            ['id' => 'c', 'indicators' => ['y']],
        ]);
        $found = null;
        foreach ($clusters as $cl) if (in_array('a', $cl, true)) $found = $cl;
        sort($found);
        assertEquals(['a', 'b', 'c'], $found, 'transitive closure clusters all three');
    },
];
