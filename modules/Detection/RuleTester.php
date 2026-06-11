<?php
declare(strict_types=1);

namespace Spectranox\Modules\Detection;

use Spectranox\Core\{DB, Sigma, Ulid};

/**
 * Rule testing framework.
 *
 * Runs a detection's Sigma rule against:
 *  - ad-hoc sample events (editor "test this event"),
 *  - stored regression test cases (`detection_tests`) with expected outcomes,
 *  - live recent events (already handled by the detections `test` action).
 *
 * Stored test cases give every rule a regression suite so edits can't silently
 * break coverage. `runAll` updates the detection's `test_status`.
 */
final class RuleTester
{
    /**
     * Evaluate a rule's YAML against a single event.
     * @return array{matched:bool, logsource_matched:bool, error?:string}
     */
    public static function evaluate(string $ruleYaml, array $event): array
    {
        try {
            $parsed = Sigma::parseYaml($ruleYaml);
            $matcher = Sigma::compile($parsed);
            $ls = Sigma::logsourceMatches($parsed, $event);
            $matched = $ls && $matcher($event);
            return ['matched' => $matched, 'logsource_matched' => $ls];
        } catch (\Throwable $e) {
            return ['matched' => false, 'logsource_matched' => false, 'error' => $e->getMessage()];
        }
    }

    /** Create a stored regression test case. Returns the new id. */
    public static function createCase(string $detectionId, ?string $tenantId, string $name, array $sampleEvent, bool $expectMatch, ?string $userId): string
    {
        $id = Ulid::generate();
        DB::insert('detection_tests', [
            'id'           => $id,
            'detection_id' => $detectionId,
            'tenant_id'    => $tenantId,
            'name'         => substr($name, 0, 160),
            'sample_event' => json_encode($sampleEvent),
            'expect_match' => $expectMatch ? 1 : 0,
            'created_by'   => $userId,
        ]);
        return $id;
    }

    public static function deleteCase(string $testId, string $detectionId): int
    {
        return DB::run("DELETE FROM detection_tests WHERE id = :i AND detection_id = :d",
                       ['i' => $testId, 'd' => $detectionId])->rowCount();
    }

    /** @return array<int,array> stored cases for a rule with their last result. */
    public static function listCases(string $detectionId): array
    {
        return DB::all("SELECT id, name, sample_event, expect_match, last_result, last_run_at
                          FROM detection_tests WHERE detection_id = :d ORDER BY created_at",
                       ['d' => $detectionId]);
    }

    /**
     * Run every stored case for a rule, update per-case + rule test_status.
     * @return array{total:int, passed:int, failed:int, cases:array}
     */
    public static function runAll(string $detectionId): array
    {
        $rule = DB::first("SELECT id, rule_yaml FROM detections WHERE id = :i", ['i' => $detectionId]);
        if (!$rule) return ['total' => 0, 'passed' => 0, 'failed' => 0, 'cases' => []];

        $cases = DB::all("SELECT * FROM detection_tests WHERE detection_id = :d", ['d' => $detectionId]);
        $passed = 0; $failed = 0; $results = [];
        foreach ($cases as $c) {
            $event = json_decode((string)$c['sample_event'], true) ?: [];
            $eval = self::evaluate((string)$rule['rule_yaml'], $event);
            $expect = (int)$c['expect_match'] === 1;
            $pass = !isset($eval['error']) && ($eval['matched'] === $expect);
            $pass ? $passed++ : $failed++;
            DB::run("UPDATE detection_tests SET last_result = :r, last_run_at = NOW() WHERE id = :i",
                    ['r' => $pass ? 'pass' : 'fail', 'i' => $c['id']]);
            $results[] = [
                'id' => $c['id'], 'name' => $c['name'], 'expected' => $expect,
                'matched' => $eval['matched'], 'pass' => $pass, 'error' => $eval['error'] ?? null,
            ];
        }

        $total = count($cases);
        $status = $total === 0 ? 'untested' : ($failed === 0 ? 'pass' : 'fail');
        DB::run("UPDATE detections SET test_status = :s, last_tested_at = NOW() WHERE id = :i",
                ['s' => $status, 'i' => $detectionId]);

        return ['total' => $total, 'passed' => $passed, 'failed' => $failed, 'cases' => $results];
    }
}
