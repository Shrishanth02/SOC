<?php
/**
 * Task 2 — Detection Engine 2.0 unit tests (database-free).
 *
 * Covers: Sigma rule evaluation via RuleTester, dependency-graph cycle
 * detection, topological ordering, and the performance-scoring formula.
 */
declare(strict_types=1);

use Spectranox\Modules\Detection\{RuleTester, DependencyManager, PerformanceScorer};

$rule = <<<YAML
title: Encoded PowerShell
logsource:
  category: process
detection:
  sel:
    process_name|contains: powershell
    command_line|contains: -enc
  condition: sel
YAML;

return [
    'ruletester_matches_expected_event' => function () use ($rule): void {
        if (!function_exists('mb_strtolower')) return; // ext-mbstring required (prod dep)
        $hit = RuleTester::evaluate($rule, [
            'category' => 'process',
            'process_name' => 'powershell.exe',
            'command_line' => 'powershell -enc ZQBjAGgAbwA=',
        ]);
        assertTrue($hit['matched'], 'matching event should match');
        assertTrue($hit['logsource_matched'], 'logsource matches');
    },

    'ruletester_rejects_nonmatching_event' => function () use ($rule): void {
        if (!function_exists('mb_strtolower')) return; // ext-mbstring required (prod dep)
        $miss = RuleTester::evaluate($rule, [
            'category' => 'process',
            'process_name' => 'cmd.exe',
            'command_line' => 'dir',
        ]);
        assertTrue(!$miss['matched'], 'non-matching event should not match');
    },

    'ruletester_logsource_gate' => function () use ($rule): void {
        $r = RuleTester::evaluate($rule, [
            'category' => 'network',
            'process_name' => 'powershell.exe',
            'command_line' => 'powershell -enc AAAA',
        ]);
        assertTrue(!$r['logsource_matched'], 'wrong logsource is gated out');
        assertTrue(!$r['matched'], 'no match when logsource differs');
    },

    'dependency_cycle_detection' => function (): void {
        // a -> b -> c -> a  (cycle)
        assertTrue(DependencyManager::graphHasCycle(['a' => ['b'], 'b' => ['c'], 'c' => ['a']]), 'cycle found');
        // a -> b -> c        (acyclic)
        assertTrue(!DependencyManager::graphHasCycle(['a' => ['b'], 'b' => ['c'], 'c' => []]), 'no cycle');
        // self-loop
        assertTrue(DependencyManager::graphHasCycle(['a' => ['a']]), 'self loop is a cycle');
    },

    'dependency_topological_order' => function (): void {
        // child depends on parent; parent must come first.
        $rules = [
            ['sigma_id' => 'child',  'depends_on' => json_encode(['parent'])],
            ['sigma_id' => 'parent', 'depends_on' => json_encode([])],
        ];
        $ordered = DependencyManager::order($rules);
        $ids = array_column($ordered, 'sigma_id');
        assertTrue(array_search('parent', $ids) < array_search('child', $ids), 'parent before child');
    },

    'performance_scoring_formula' => function (): void {
        // Clean, frequently-firing, cheap rule → high score.
        $good = PerformanceScorer::computeScore(0.0, 500, 200);
        assertTrue($good['score'] > 80, "clean rule scores high: {$good['score']}");
        // Noisy rule (all false positives) → low fidelity drags score down.
        $noisy = PerformanceScorer::computeScore(1.0, 500, 200);
        assertTrue($noisy['score'] < $good['score'], 'noisy rule scores lower');
        // Dead rule (never fires) → zero productivity.
        $dead = PerformanceScorer::computeScore(0.0, 0, 0);
        assertEquals(0.0, $dead['productivity'], 'dead rule productivity is 0');
        // Expensive rule pays a cost penalty.
        $expensive = PerformanceScorer::computeScore(0.0, 500, 10000);
        assertTrue($expensive['cost_penalty'] > 0, 'expensive rule penalized');
    },
];
