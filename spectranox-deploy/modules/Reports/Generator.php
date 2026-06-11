<?php
declare(strict_types=1);

namespace Spectranox\Modules\Reports;

use Spectranox\Core\DB;

/**
 * Compliance + executive report generators (CSV/JSON/HTML out).
 */
final class Generator
{
    public static function executiveSummary(string $tenantId, int $days = 30): array
    {
        return [
            'period_days' => $days,
            'generated_at'=> date('c'),
            'alerts' => [
                'total'      => (int)DB::value("SELECT COUNT(*) FROM alerts WHERE tenant_id=:t AND created_at >= NOW() - INTERVAL :d DAY", ['t' => $tenantId, 'd' => $days]),
                'critical'   => (int)DB::value("SELECT COUNT(*) FROM alerts WHERE tenant_id=:t AND severity='CRITICAL' AND created_at >= NOW() - INTERVAL :d DAY", ['t' => $tenantId, 'd' => $days]),
                'high'       => (int)DB::value("SELECT COUNT(*) FROM alerts WHERE tenant_id=:t AND severity='HIGH'     AND created_at >= NOW() - INTERVAL :d DAY", ['t' => $tenantId, 'd' => $days]),
                'closed'     => (int)DB::value("SELECT COUNT(*) FROM alerts WHERE tenant_id=:t AND status='closed'     AND closed_at  >= NOW() - INTERVAL :d DAY", ['t' => $tenantId, 'd' => $days]),
                'fp_rate'    => (float)DB::value("SELECT COALESCE(SUM(CASE WHEN status='false_positive' THEN 1 ELSE 0 END)*100/NULLIF(COUNT(*),0),0) FROM alerts WHERE tenant_id=:t AND created_at >= NOW() - INTERVAL :d DAY", ['t' => $tenantId, 'd' => $days]),
            ],
            'cases' => [
                'opened'  => (int)DB::value("SELECT COUNT(*) FROM cases WHERE tenant_id=:t AND opened_at >= NOW() - INTERVAL :d DAY", ['t' => $tenantId, 'd' => $days]),
                'closed'  => (int)DB::value("SELECT COUNT(*) FROM cases WHERE tenant_id=:t AND closed_at >= NOW() - INTERVAL :d DAY", ['t' => $tenantId, 'd' => $days]),
                'avg_mttr_hours' => round((float)DB::value("SELECT AVG(TIMESTAMPDIFF(MINUTE, opened_at, closed_at)/60) FROM cases WHERE tenant_id=:t AND closed_at >= NOW() - INTERVAL :d DAY", ['t' => $tenantId, 'd' => $days]), 2),
            ],
            'top_attacker_ips' => DB::all("SELECT src_ip, COUNT(*) AS c FROM events WHERE tenant_id=:t AND severity IN ('HIGH','CRITICAL') AND occurred_at >= NOW() - INTERVAL :d DAY GROUP BY src_ip ORDER BY c DESC LIMIT 10", ['t' => $tenantId, 'd' => $days]),
            'top_mitre'        => DB::all("SELECT mitre_technique, COUNT(*) AS c FROM alerts WHERE tenant_id=:t AND mitre_technique IS NOT NULL AND created_at >= NOW() - INTERVAL :d DAY GROUP BY mitre_technique ORDER BY c DESC LIMIT 10", ['t' => $tenantId, 'd' => $days]),
            'top_detections'   => DB::all("SELECT d.title, COUNT(a.id) AS c FROM alerts a JOIN detections d ON d.id = a.detection_id WHERE a.tenant_id=:t AND a.created_at >= NOW() - INTERVAL :d DAY GROUP BY d.id ORDER BY c DESC LIMIT 10", ['t' => $tenantId, 'd' => $days]),
        ];
    }

    public static function complianceEvidence(string $tenantId, string $framework, int $days = 90): array
    {
        $base = [
            'framework'    => $framework,
            'tenant_id'    => $tenantId,
            'period_days'  => $days,
            'generated_at' => date('c'),
        ];

        $controls = match (strtoupper($framework)) {
            'SOC2'   => self::soc2Evidence($tenantId, $days),
            'ISO27001' => self::iso27001Evidence($tenantId, $days),
            'GDPR'   => self::gdprEvidence($tenantId, $days),
            'HIPAA'  => self::hipaaEvidence($tenantId, $days),
            'PCIDSS' => self::pciEvidence($tenantId, $days),
            default  => [],
        };
        return $base + ['controls' => $controls];
    }

    private static function soc2Evidence(string $tenantId, int $days): array
    {
        return [
            'CC6.1_logical_access' => [
                'users_total' => (int)DB::value("SELECT COUNT(*) FROM users WHERE tenant_id=:t", ['t' => $tenantId]),
                'users_mfa'   => (int)DB::value("SELECT COUNT(*) FROM users WHERE tenant_id=:t AND mfa_enabled=1", ['t' => $tenantId]),
                'failed_logins_period' => (int)DB::value("SELECT COUNT(*) FROM audit_log WHERE tenant_id=:t AND action='auth.login.failed' AND occurred_at >= NOW() - INTERVAL :d DAY", ['t' => $tenantId, 'd' => $days]),
            ],
            'CC7.2_monitoring' => [
                'alerts_period'   => (int)DB::value("SELECT COUNT(*) FROM alerts WHERE tenant_id=:t AND created_at >= NOW() - INTERVAL :d DAY", ['t' => $tenantId, 'd' => $days]),
                'detections_prod' => (int)DB::value("SELECT COUNT(*) FROM detections WHERE (tenant_id=:t OR tenant_id IS NULL) AND status='production'", ['t' => $tenantId]),
            ],
            'CC8.1_change_mgmt' => [
                'audit_records_period' => (int)DB::value("SELECT COUNT(*) FROM audit_log WHERE tenant_id=:t AND occurred_at >= NOW() - INTERVAL :d DAY", ['t' => $tenantId, 'd' => $days]),
            ],
        ];
    }

    private static function iso27001Evidence(string $tenantId, int $days): array { return self::soc2Evidence($tenantId, $days); }
    private static function gdprEvidence(string $tenantId, int $days): array { return self::soc2Evidence($tenantId, $days); }
    private static function hipaaEvidence(string $tenantId, int $days): array { return self::soc2Evidence($tenantId, $days); }
    private static function pciEvidence(string $tenantId, int $days): array { return self::soc2Evidence($tenantId, $days); }

    public static function toCsv(array $rows): string
    {
        if (!$rows) return '';
        $fp = fopen('php://temp', 'r+');
        fputcsv($fp, array_keys((array)$rows[0]));
        foreach ($rows as $r) fputcsv($fp, array_map(fn($v) => is_array($v) ? json_encode($v) : (string)$v, (array)$r));
        rewind($fp);
        return stream_get_contents($fp) ?: '';
    }
}
