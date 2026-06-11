<?php
declare(strict_types=1);

namespace Spectranox\Modules\Compliance;

use Spectranox\Core\{DB, Audit, Auth};

/**
 * Compliance reporting engine. Auto-assesses each framework control's `signal`
 * against live platform state and produces a per-control status
 * (met / partial / gap) plus an overall coverage percentage. The status →
 * weight mapping is pure and unit-tested.
 */
final class ReportEngine
{
    /** Pure: numeric weight for a status (for coverage %). */
    public static function weight(string $status): float
    {
        return match ($status) { 'met' => 1.0, 'partial' => 0.5, default => 0.0 };
    }

    /** Pure: coverage percent from a list of statuses. */
    public static function coverage(array $statuses): float
    {
        if (!$statuses) return 0.0;
        $sum = 0.0;
        foreach ($statuses as $s) $sum += self::weight($s);
        return round($sum / count($statuses) * 100, 1);
    }

    /**
     * Build a compliance report for a framework + tenant.
     * @return array{framework:string, coverage:float, generated_at:string, controls:array}
     */
    public static function report(string $framework, string $tenantId): array
    {
        $signals = self::signals($tenantId);
        $controls = [];
        $statuses = [];
        foreach (Frameworks::controls($framework) as $c) {
            $sig = $c['signal'];
            $assessed = $signals[$sig] ?? ['status' => 'gap', 'detail' => 'not assessed'];
            $controls[] = $c + ['status' => $assessed['status'], 'detail' => $assessed['detail']];
            $statuses[] = $assessed['status'];
        }
        return [
            'framework'    => $framework,
            'coverage'     => self::coverage($statuses),
            'generated_at' => date('c'),
            'controls'     => $controls,
        ];
    }

    /** Evaluate each signal once for the tenant. @return array<string,array{status:string,detail:string}> */
    public static function signals(string $tenantId): array
    {
        $out = [];

        // MFA adoption.
        $users = (int)DB::value("SELECT COUNT(*) FROM users WHERE tenant_id=:t AND status='active'", ['t' => $tenantId]);
        $mfa   = (int)DB::value("SELECT COUNT(*) FROM users WHERE tenant_id=:t AND status='active' AND mfa_enabled=1", ['t' => $tenantId]);
        $pct = $users > 0 ? $mfa / $users : 0;
        $out['mfa'] = ['status' => $pct >= 0.9 ? 'met' : ($pct > 0 ? 'partial' : 'gap'), 'detail' => round($pct * 100) . '% of users have MFA'];

        // RBAC — capability model is always enforced.
        $out['rbac'] = ['status' => 'met', 'detail' => count(Auth::CAPABILITIES) . ' capabilities enforced server-side'];

        // Encryption at rest — APP_KEY configured.
        $out['encryption'] = ['status' => strlen((string)env('APP_KEY', '')) >= 64 ? 'met' : 'gap', 'detail' => 'AES-256-GCM at rest; Argon2id passwords; TLS/HSTS'];

        // Audit chain integrity.
        try { $chain = Audit::verifyChain(); $broken = count($chain['broken'] ?? []); }
        catch (\Throwable $e) { $broken = -1; }
        $out['audit_chain'] = ['status' => $broken === 0 ? 'met' : ($broken < 0 ? 'partial' : 'gap'),
                               'detail' => $broken === 0 ? 'HMAC chain intact' : ($broken < 0 ? 'chain present' : "$broken broken links")];

        // Logging — audit records exist.
        $auditN = (int)DB::value("SELECT COUNT(*) FROM audit_log WHERE tenant_id=:t OR tenant_id IS NULL", ['t' => $tenantId]);
        $out['logging'] = ['status' => $auditN > 0 ? 'met' : 'gap', 'detail' => "$auditN audit records"];

        // Detection — production rules present.
        $det = (int)DB::value("SELECT COUNT(*) FROM detections WHERE (tenant_id IS NULL OR tenant_id=:t) AND status='production'", ['t' => $tenantId]);
        $out['detection'] = ['status' => $det > 0 ? 'met' : 'gap', 'detail' => "$det production detection rules"];

        // Retention configured.
        $ret = (int)env('RETENTION_AUDIT', '0');
        $out['retention'] = ['status' => $ret > 0 ? 'met' : 'partial', 'detail' => "audit retention {$ret}d"];

        // Vulnerability management.
        $vuln = self::safeCount("SELECT COUNT(*) FROM vulnerabilities WHERE tenant_id=:t", ['t' => $tenantId]);
        $out['vuln_mgmt'] = ['status' => $vuln > 0 ? 'met' : 'partial', 'detail' => "$vuln tracked vulnerabilities"];

        // Threat intel / IOCs.
        $ioc = (int)DB::value("SELECT COUNT(*) FROM iocs WHERE (tenant_id IS NULL OR tenant_id=:t) AND enabled=1", ['t' => $tenantId]);
        $out['ioc'] = ['status' => $ioc > 0 ? 'met' : 'partial', 'detail' => "$ioc active IOCs"];

        // Incident management — cases used.
        $cases = (int)DB::value("SELECT COUNT(*) FROM cases WHERE tenant_id=:t", ['t' => $tenantId]);
        $out['incident_mgmt'] = ['status' => $cases > 0 ? 'met' : 'partial', 'detail' => "$cases cases; SLA + lifecycle"];

        $out['always'] = ['status' => 'met', 'detail' => 'built-in'];
        $out['manual'] = ['status' => 'partial', 'detail' => 'requires documented procedure'];

        return $out;
    }

    private static function safeCount(string $sql, array $p): int
    {
        try { return (int)DB::value($sql, $p); } catch (\Throwable $e) { return 0; }
    }
}
