<?php
declare(strict_types=1);

namespace Spectranox\Modules\ASM;

use Spectranox\Core\DB;

/**
 * Exposure scoring for attack-surface management.
 *
 * A 0–100 score combining: how reachable the asset is (external-facing + the
 * risk of its open ports), its business criticality, and the severity of its
 * known vulnerabilities. The scoring function is pure and unit-tested; the
 * recompute methods persist it to `assets.exposure_score`.
 */
final class Exposure
{
    /** Ports that materially increase exposure when open. */
    private const RISKY_PORTS = [
        21 => 8, 23 => 12, 25 => 4, 135 => 8, 139 => 8, 445 => 14, 1433 => 10,
        3306 => 10, 3389 => 14, 5432 => 8, 5900 => 10, 6379 => 12, 9200 => 10,
        27017 => 10, 11211 => 10,
    ];

    /**
     * Pure exposure score.
     * @param array<int,int> $openPorts list of open port numbers
     * @param array<int,string> $vulnSeverities severities of open vulns
     */
    public static function score(array $openPorts, bool $externalFacing, int $criticality, array $vulnSeverities): float
    {
        $score = 0.0;

        // Reachability: external-facing is the dominant multiplier.
        $score += $externalFacing ? 25.0 : 5.0;

        // Open-port risk.
        $portRisk = 0.0;
        foreach ($openPorts as $p) $portRisk += self::RISKY_PORTS[(int)$p] ?? 2.0;
        $score += min(30.0, $portRisk);

        // Vulnerability severity weight.
        $vulnRisk = 0.0;
        foreach ($vulnSeverities as $sev) {
            $vulnRisk += match (strtoupper((string)$sev)) {
                'CRITICAL' => 20.0, 'HIGH' => 12.0, 'MEDIUM' => 5.0, 'LOW' => 2.0, default => 0.5,
            };
        }
        $score += min(35.0, $vulnRisk);

        // Business criticality (1=low .. 5=crown-jewel) scales the whole thing up.
        $critMult = 1.0 + (max(1, min(5, $criticality)) - 3) * 0.1; // 0.8 .. 1.2
        if (!$externalFacing && $portRisk === 0.0 && $vulnRisk === 0.0) $critMult = 1.0;

        return round(max(0.0, min(100.0, $score * $critMult)), 2);
    }

    /** Recompute + persist one asset's exposure score. */
    public static function recompute(string $tenantId, string $assetId): float
    {
        $a = DB::first("SELECT id, criticality, external_facing, open_ports FROM assets WHERE id=:i AND tenant_id=:t", ['i' => $assetId, 't' => $tenantId]);
        if (!$a) return 0.0;
        $ports = json_decode((string)($a['open_ports'] ?? '[]'), true) ?: [];
        $sevs = array_column(
            DB::all("SELECT severity FROM vulnerabilities WHERE asset_id=:a AND status='open'", ['a' => $assetId]),
            'severity'
        );
        $score = self::score($ports, (int)($a['external_facing'] ?? 0) === 1, (int)($a['criticality'] ?? 3), $sevs);
        DB::run("UPDATE assets SET exposure_score=:s WHERE id=:i", ['s' => $score, 'i' => $assetId]);
        return $score;
    }

    /** Recompute exposure for every asset in a tenant (worker job). */
    public static function recomputeAll(string $tenantId): int
    {
        $ids = array_column(DB::all("SELECT id FROM assets WHERE tenant_id=:t", ['t' => $tenantId]), 'id');
        foreach ($ids as $id) self::recompute($tenantId, $id);
        return count($ids);
    }
}
