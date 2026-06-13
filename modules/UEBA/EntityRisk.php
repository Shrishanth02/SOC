<?php
declare(strict_types=1);

namespace Spectranox\Modules\UEBA;

use Spectranox\Core\DB;

/**
 * Unified per-entity risk (Task 13). Aggregates the platform's existing signals
 * for each scored entity (user / host / ip) into one composite risk score:
 *
 *   - behavioral risk      (ueba_entity_scores.risk_score — UEBA\BehaviorScorer)
 *   - alert pressure       (open alerts referencing the entity, by severity)
 *   - asset exposure       (assets.exposure_score — ASM\Exposure, host/ip only)
 *   - threat-intel hits     (matching enabled IOCs — Intel)
 *   - attack-chain context (membership in an open attack_chain — Detection\KillChain)
 *
 * This is an aggregator over already-computed scores, NOT a parallel scoring
 * engine. It runs on the worker after BehaviorScorer and persists the composite
 * back onto ueba_entity_scores (composite_risk + risk_signals).
 */
final class EntityRisk
{
    /** Alert pressure (0-100) from open-alert severity counts. Pure / testable. */
    public static function alertPressure(int $critical, int $high, int $medium, int $low = 0): float
    {
        $p = $critical * 45 + $high * 22 + $medium * 8 + $low * 2;
        return (float)min(100, $p);
    }

    /**
     * Composite risk (0-100) from the component signals. Weighted blend that is
     * max-leaning (a single strong signal is never buried) plus a fixed boost when
     * the entity is part of a live attack chain. Pure / testable.
     *
     * @return array{score:float, factors:array<string,mixed>}
     */
    public static function composite(float $ueba, float $alertPressure, float $exposure, float $intel, bool $inChain): array
    {
        $ueba = self::clamp($ueba);
        $alertPressure = self::clamp($alertPressure);
        $exposure = self::clamp($exposure);
        $intel = self::clamp($intel);

        $blend = 0.40 * $ueba + 0.25 * $alertPressure + 0.20 * $exposure + 0.15 * $intel;
        $peak  = max($ueba, $alertPressure, $exposure, $intel);
        $score = max($blend, 0.7 * $peak);
        if ($inChain) $score += 25.0;
        $score = (float)min(100.0, round($score, 2));

        return [
            'score' => $score,
            'factors' => [
                'ueba' => $ueba,
                'alert_pressure' => $alertPressure,
                'exposure' => $exposure,
                'intel' => $intel,
                'attack_chain' => $inChain,
            ],
        ];
    }

    private static function clamp(float $v): float
    {
        return $v < 0 ? 0.0 : ($v > 100 ? 100.0 : $v);
    }

    public static function runAllTenants(): int
    {
        $n = 0;
        foreach (DB::all("SELECT id FROM tenants WHERE status='active'") as $t) {
            $n += self::run($t['id']);
        }
        return $n;
    }

    /** Recompute composite risk for every scored entity of a tenant. */
    public static function run(string $tenantId): int
    {
        $entities = DB::all(
            "SELECT entity_type, entity_key, risk_score FROM ueba_entity_scores WHERE tenant_id = :t",
            ['t' => $tenantId]
        );
        $count = 0;
        foreach ($entities as $e) {
            $type = (string)$e['entity_type'];
            $key  = (string)$e['entity_key'];
            $ueba = (float)$e['risk_score'];

            // Alert pressure — open alerts that reference this entity value.
            $sev = DB::first(
                "SELECT
                    SUM(severity='CRITICAL') c, SUM(severity='HIGH') h,
                    SUM(severity='MEDIUM') m, SUM(severity='LOW') l
                   FROM alerts
                  WHERE tenant_id = :t AND status NOT IN ('closed','false_positive')
                    AND (entities LIKE :needle)",
                ['t' => $tenantId, 'needle' => '%' . $key . '%']
            ) ?: [];
            $alertPressure = self::alertPressure((int)($sev['c'] ?? 0), (int)($sev['h'] ?? 0), (int)($sev['m'] ?? 0), (int)($sev['l'] ?? 0));

            // ASM exposure — only meaningful for host/ip entities.
            $exposure = 0.0;
            if ($type === 'host' || $type === 'ip') {
                $exposure = (float)(DB::value(
                    "SELECT MAX(exposure_score) FROM assets WHERE tenant_id = :t AND (hostname = :k OR ip_primary = :k)",
                    ['t' => $tenantId, 'k' => $key]
                ) ?? 0);
            }

            // Threat-intel — matching enabled IOC for this value.
            $intel = (float)(DB::value(
                "SELECT MAX(GREATEST(confidence, CASE severity WHEN 'CRITICAL' THEN 95 WHEN 'HIGH' THEN 80 WHEN 'MEDIUM' THEN 55 ELSE 30 END))
                   FROM iocs WHERE enabled = 1 AND value = :k AND (tenant_id IS NULL OR tenant_id = :t)",
                ['k' => $key, 't' => $tenantId]
            ) ?? 0);

            // Attack-chain membership (entity is a pivot of an open chain).
            $inChain = (int)DB::value(
                "SELECT COUNT(*) FROM attack_chains WHERE tenant_id = :t AND pivot_value = :k AND status = 'open'",
                ['t' => $tenantId, 'k' => $key]
            ) > 0;

            $c = self::composite($ueba, $alertPressure, $exposure, $intel, $inChain);
            DB::run(
                "UPDATE ueba_entity_scores SET composite_risk = :cr, risk_signals = :sig
                  WHERE tenant_id = :t AND entity_type = :et AND entity_key = :k",
                ['cr' => $c['score'], 'sig' => json_encode($c['factors']), 't' => $tenantId, 'et' => $type, 'k' => $key]
            );
            $count++;
        }
        return $count;
    }
}
