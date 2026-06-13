<?php
/**
 * Task 1 — Detection Engine 3.0 unit tests (database-free).
 * Covers the pure-PHP YARA-lite engine and detection quality/fatigue scoring.
 */
declare(strict_types=1);

use Spectranox\Modules\Detection\Yara;
use Spectranox\Modules\Detection\Quality;

return [
    'yara_text_and_regex_condition' => function (): void {
        $r = Yara::parse('rule x { strings: $a = "eval(" nocase  $b = /\$_(GET|POST)\[/ nocase  condition: $a and $b }');
        assertTrue(Yara::fires($r, 'eval($_POST["c"])'), 'webshell fires');
        assertTrue(!Yara::fires($r, 'echo hello'), 'benign does not fire');
    },
    'yara_hex_string' => function (): void {
        $r = Yara::parse('rule mz { strings: $h = { 4D 5A 90 ?? } condition: $h }');
        assertTrue(Yara::fires($r, "MZ\x90\x00 blob"), 'hex with wildcard fires');
        assertTrue(!Yara::fires($r, 'PK zip'), 'non-match');
    },
    'yara_quantifiers' => function (): void {
        $r = Yara::parse('rule q { strings: $a="aaa" $b="bbb" $c="ccc" condition: 2 of them }');
        assertTrue(Yara::fires($r, 'aaa bbb'), '2-of-them fires');
        assertTrue(!Yara::fires($r, 'aaa only'), '1-of-them does not');
    },
    'yara_not_and_parens_precedence' => function (): void {
        $r = Yara::parse('rule n { strings: $bad="mal" $ok="safe" condition: $bad and not $ok }');
        assertTrue(Yara::fires($r, 'this is mal'), 'bad without ok fires');
        assertTrue(!Yara::fires($r, 'mal but safe'), 'bad with ok suppressed');
        $p = Yara::parse('rule p { strings: $a="x" $b="y" $c="z" condition: ($a or $b) and $c }');
        assertTrue(Yara::fires($p, 'x z'), 'grouped or-and fires');
        assertTrue(!Yara::fires($p, 'only x'), 'missing $c suppresses');
    },
    'yara_meta_and_split' => function (): void {
        $text = "rule one { meta: severity=\"HIGH\" mitre=\"T1059\" strings: \$h = { 7B 7D } condition: \$h }\n"
              . "rule two { strings: \$a = \"foo\" condition: \$a }";
        $rules = Yara::splitRules($text);
        assertEquals(2, count($rules), 'splits two rules (brace-aware over hex {})');
        $meta = Yara::metaOf($rules[0]);
        assertEquals('HIGH', $meta['severity'], 'meta severity parsed');
        assertEquals('T1059', $meta['mitre'], 'meta mitre parsed');
    },
    'quality_scoring_bounds_and_signals' => function (): void {
        $good = Quality::quality(['test_status' => 'passed', 'fp_rate' => 0.02, 'mitre_techniques' => '["T1190"]', 'false_positives' => 'docs', 'status' => 'production', 'hit_count' => 5]);
        $bad  = Quality::quality(['test_status' => 'failed', 'fp_rate' => 0.5, 'mitre_techniques' => '', 'status' => 'production', 'hit_count' => 0]);
        assertTrue($good >= 0 && $good <= 100, 'quality in range');
        assertTrue($good > $bad, 'tested+mapped+low-FP scores higher than failed+noisy');
    },
    'fatigue_volume_vs_engagement' => function (): void {
        assertEquals(0.0, Quality::fatigue(0, 0.0), 'no alerts = no fatigue');
        $noisy = Quality::fatigue(50, 0.0);   // many alerts, never engaged
        $clean = Quality::fatigue(50, 1.0);   // many alerts, all engaged
        assertTrue($noisy > $clean, 'unengaged volume is more fatiguing');
        assertEquals(0.0, $clean, 'fully-engaged = no fatigue');
    },
    'layer_classification' => function (): void {
        assertEquals('threat_intel', Quality::layerOf(['sigma_id' => 'ioc-1', 'category' => 'ioc']));
        assertEquals('behavioral', Quality::layerOf(['category' => 'ueba']));
        assertEquals('signature', Quality::layerOf(['category' => 'web', 'sigma_id' => 'abc']));
    },
];
