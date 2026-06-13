<?php
declare(strict_types=1);

namespace Spectranox\Modules\Dashboard;

use Spectranox\Core\DB;
use Spectranox\Modules\Alerts\Manager as Alerts;
use Spectranox\Modules\Cases\Manager as Cases;
use Spectranox\Modules\Dashboard\Metrics;

/**
 * Enterprise dashboard metric builders. Each variant returns a compact,
 * poll-friendly metric set (the UI refreshes ~1s). All queries are
 * tenant-scoped; the MSSP variant is cross-tenant (super_admin only).
 */
final class DashboardService
{
    /** Pure composite risk score from alert counts. */
    public static function riskScore(int $critical, int $high, int $active): int
    {
        return (int)min(100, $critical * 15 + $high * 6 + $active * 2);
    }

    public static function build(string $type, string $tid, bool $isSuper): array
    {
        return match ($type) {
            'exec'       => self::executive($tid),
            'soc'        => self::soc($tid),
            'threat'     => self::threat($tid),
            'compliance' => self::compliance($tid),
            'mssp'       => self::mssp($isSuper),
            default      => ['error' => 'unknown_dashboard'],
        };
    }

    // ---------------- Executive ----------------
    public static function executive(string $tid): array
    {
        $alerts = Alerts::counts($tid);
        $cases  = Cases::metrics($tid);
        $risk = self::riskScore((int)$alerts['critical'], (int)$alerts['high'], (int)$alerts['active']);

        $slaTotal = (int)DB::value("SELECT COUNT(*) FROM cases WHERE tenant_id=:t AND closed_at IS NOT NULL AND closed_at >= NOW() - INTERVAL 30 DAY", ['t' => $tid]);
        $slaMet   = (int)DB::value("SELECT COUNT(*) FROM cases WHERE tenant_id=:t AND closed_at IS NOT NULL AND closed_at >= NOW() - INTERVAL 30 DAY AND (sla_due_at IS NULL OR closed_at <= sla_due_at)", ['t' => $tid]);
        $slaPct   = $slaTotal > 0 ? round($slaMet / $slaTotal * 100, 1) : 100.0;
        $vulns = self::vulnSummary($tid);
        $trend = DB::all("SELECT DATE(occurred_at) d, COUNT(*) c FROM events WHERE tenant_id=:t AND occurred_at >= NOW() - INTERVAL 30 DAY GROUP BY d ORDER BY d", ['t' => $tid]);

        // MTTD — detection latency from first matching event to alert creation (minutes), 30d.
        $mttdMin = (float)(DB::value(
            "SELECT AVG(TIMESTAMPDIFF(SECOND, first_seen, created_at)) FROM alerts
              WHERE tenant_id=:t AND created_at >= NOW() - INTERVAL 30 DAY AND first_seen <= created_at",
            ['t' => $tid]
        ) ?? 0) / 60.0;
        // MTTR (alerts) — created to closed (hours), 30d.
        $alertMttrH = (float)(DB::value(
            "SELECT AVG(TIMESTAMPDIFF(SECOND, created_at, closed_at)) FROM alerts
              WHERE tenant_id=:t AND closed_at IS NOT NULL AND closed_at >= NOW() - INTERVAL 30 DAY",
            ['t' => $tid]
        ) ?? 0) / 3600.0;
        // Triage rate — share of 30d alerts moved beyond 'open'.
        $alertTotal = (int)DB::value("SELECT COUNT(*) FROM alerts WHERE tenant_id=:t AND created_at >= NOW() - INTERVAL 30 DAY", ['t' => $tid]);
        $alertTriaged = (int)DB::value("SELECT COUNT(*) FROM alerts WHERE tenant_id=:t AND created_at >= NOW() - INTERVAL 30 DAY AND status <> 'open'", ['t' => $tid]);
        $triageRate = $alertTotal > 0 ? round($alertTriaged / $alertTotal * 100, 1) : 100.0;

        $mttrHours = round((float)($cases['avg_mttr_h'] ?? 0), 1);
        $scorecard = Metrics::scorecard((float)$risk, $slaPct, $mttrHours, (int)$alerts['critical'], $triageRate);

        return [
            'time' => date('c'), 'variant' => 'exec',
            'risk_score' => $risk,
            'open_critical' => (int)$alerts['critical'], 'open_high' => (int)$alerts['high'],
            'cases_open' => $cases['open'] ?? 0, 'mttr_hours' => $mttrHours,
            'mttd_minutes' => round($mttdMin, 1),
            'alert_mttr_hours' => round($alertMttrH, 1),
            'triage_rate_pct' => $triageRate,
            'sla_compliance_pct' => $slaPct,
            'scorecard' => $scorecard,
            'vulnerabilities' => $vulns,
            'events_trend_30d' => $trend,
        ];
    }

    // ---------------- SOC ----------------
    public static function soc(string $tid): array
    {
        $alerts = Alerts::counts($tid);
        $byStatus = DB::all("SELECT status, COUNT(*) c FROM alerts WHERE tenant_id=:t GROUP BY status", ['t' => $tid]);
        $workload = DB::all("SELECT COALESCE(u.email,'unassigned') analyst, COUNT(*) c FROM alerts a LEFT JOIN users u ON u.id=a.assignee_id WHERE a.tenant_id=:t AND a.status NOT IN ('closed','false_positive') GROUP BY analyst ORDER BY c DESC LIMIT 10", ['t' => $tid]);
        $recent = DB::all("SELECT id, title, severity, status, risk_score, mitre_technique, last_seen FROM alerts WHERE tenant_id=:t ORDER BY created_at DESC LIMIT 20", ['t' => $tid]);
        $events1h = (int)DB::value("SELECT COUNT(*) FROM events WHERE tenant_id=:t AND occurred_at >= NOW() - INTERVAL 1 HOUR", ['t' => $tid]);

        return [
            'time' => date('c'), 'variant' => 'soc',
            'alerts' => $alerts, 'alerts_by_status' => $byStatus,
            'analyst_workload' => $workload, 'recent_alerts' => $recent,
            'events_1h' => $events1h,
        ];
    }

    // ---------------- Threat ----------------
    public static function threat(string $tid): array
    {
        $heatmap = self::attackHeatmap($tid);
        $topIp = DB::all("SELECT src_ip, COUNT(*) c FROM events WHERE tenant_id=:t AND severity IN ('HIGH','CRITICAL') AND occurred_at >= NOW() - INTERVAL 24 HOUR AND src_ip IS NOT NULL GROUP BY src_ip ORDER BY c DESC LIMIT 15", ['t' => $tid]);
        $topTech = DB::all("SELECT mitre_technique, COUNT(*) c FROM events WHERE tenant_id=:t AND mitre_technique IS NOT NULL AND mitre_technique<>'' AND occurred_at >= NOW() - INTERVAL 7 DAY GROUP BY mitre_technique ORDER BY c DESC LIMIT 10", ['t' => $tid]);
        $campaigns = (int)self::safeCount("SELECT COUNT(*) FROM campaigns WHERE tenant_id=:t AND status='active'", ['t' => $tid]);
        $chains    = (int)self::safeCount("SELECT COUNT(*) FROM attack_chains WHERE tenant_id=:t AND status='open'", ['t' => $tid]);
        $iocHits = (int)DB::value("SELECT COALESCE(SUM(hit_count),0) FROM iocs WHERE (tenant_id IS NULL OR tenant_id=:t)", ['t' => $tid]);

        return [
            'time' => date('c'), 'variant' => 'threat',
            'attack_heatmap' => $heatmap, 'top_attacker_ips' => $topIp,
            'top_techniques' => $topTech, 'active_campaigns' => $campaigns,
            'open_attack_chains' => $chains, 'ioc_hits' => $iocHits,
        ];
    }

    // ---------------- Compliance ----------------
    public static function compliance(string $tid): array
    {
        $auditCount = (int)DB::value("SELECT COUNT(*) FROM audit_log WHERE tenant_id=:t OR tenant_id IS NULL", ['t' => $tid]);
        $evidence = (int)DB::value("SELECT COUNT(*) FROM case_evidence ce JOIN cases c ON c.id=ce.case_id WHERE c.tenant_id=:t", ['t' => $tid]);
        $users = (int)DB::value("SELECT COUNT(*) FROM users WHERE tenant_id=:t AND status='active'", ['t' => $tid]);
        $mfaUsers = (int)DB::value("SELECT COUNT(*) FROM users WHERE tenant_id=:t AND status='active' AND mfa_enabled=1", ['t' => $tid]);
        $closed30 = (int)DB::value("SELECT COUNT(*) FROM cases WHERE tenant_id=:t AND closed_at >= NOW() - INTERVAL 30 DAY", ['t' => $tid]);

        return [
            'time' => date('c'), 'variant' => 'compliance',
            'audit_records' => $auditCount, 'evidence_items' => $evidence,
            'mfa_adoption_pct' => $users > 0 ? round($mfaUsers / $users * 100, 1) : 0.0,
            'active_users' => $users, 'cases_closed_30d' => $closed30,
            'audit_chain' => 'hmac_signed',
        ];
    }

    // ---------------- MSSP (cross-tenant) ----------------
    public static function mssp(bool $isSuper): array
    {
        if (!$isSuper) return ['error' => 'forbidden', 'variant' => 'mssp'];
        $home = (string)\Spectranox\Core\Auth::homeTenantId(); // hide operator tenant
        $tenants = DB::all(
            "SELECT t.id, t.name, t.tier,
                    (SELECT COUNT(*) FROM alerts a WHERE a.tenant_id=t.id AND a.status='open') open_alerts,
                    (SELECT COUNT(*) FROM cases c WHERE c.tenant_id=t.id AND c.status<>'closed') open_cases,
                    (SELECT COUNT(*) FROM assets s WHERE s.tenant_id=t.id) assets
               FROM tenants t WHERE t.status='active' AND t.id <> :h ORDER BY open_alerts DESC LIMIT 200",
            ['h' => $home]
        );
        foreach ($tenants as &$row) {
            $row['risk'] = self::riskScore(0, 0, (int)$row['open_alerts']);
        }
        unset($row);
        return ['time' => date('c'), 'variant' => 'mssp', 'tenants' => $tenants, 'tenant_count' => count($tenants)];
    }

    // ---------------- helpers ----------------
    public static function attackHeatmap(string $tid): array
    {
        $rows = DB::all(
            "SELECT mitre_tactic, mitre_technique, COUNT(*) c FROM events
              WHERE tenant_id=:t AND mitre_technique IS NOT NULL AND mitre_technique<>''
                AND occurred_at >= NOW() - INTERVAL 30 DAY
              GROUP BY mitre_tactic, mitre_technique", ['t' => $tid]
        );
        $byTactic = [];
        foreach ($rows as $r) {
            $tac = $r['mitre_tactic'] ?: 'Uncategorized';
            $byTactic[$tac][] = ['technique' => $r['mitre_technique'], 'count' => (int)$r['c']];
        }
        return $byTactic;
    }

    private static function vulnSummary(string $tid): array
    {
        return self::safeRows(
            "SELECT severity, COUNT(*) c FROM vulnerabilities WHERE tenant_id=:t AND status='open' GROUP BY severity",
            ['t' => $tid]
        );
    }

    private static function safeCount(string $sql, array $p): int
    {
        try { return (int)DB::value($sql, $p); } catch (\Throwable $e) { return 0; }
    }

    private static function safeRows(string $sql, array $p): array
    {
        try { return DB::all($sql, $p); } catch (\Throwable $e) { return []; }
    }
}
