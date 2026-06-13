<?php
declare(strict_types=1);

namespace Spectranox\Core;

/**
 * Zero Trust Analytics (Task 15): a continuous per-identity TRUST score (0-100).
 *
 * Trust is "never trust, always verify" made quantitative — it starts high and
 * is eroded by weak posture (no MFA) and accumulating risk signals: login-time
 * risk factors (impossible travel / new country / new device / failures, from
 * RiskEngine → login_history), UEBA behavioural risk + account-takeover score,
 * and privileged-role scrutiny. It informs continuous-auth / step-up decisions.
 *
 * Reuses existing signals (RiskEngine, UEBA composite_risk/ato_score, Auth MFA)
 * — no parallel scoring engine. `compute()` is pure and unit-tested; `forUser`/
 * `forTenant` gather the signals.
 */
final class TrustScore
{
    /** Privileged roles get stricter trust thresholds (more to lose). */
    private const PRIVILEGED = ['super_admin', 'tenant_admin', 'engineer'];

    /**
     * Pure trust computation. Higher trust = lower risk. Returns score +
     * step-up/deny recommendation + the factor breakdown.
     *
     * @param array<string,mixed> $loginFactors latest login_history risk_factors
     *        (keys: impossible_travel, new_country, new_device, recent_failures)
     * @return array{trust:int, recommendation:string, factors:array<string,float>}
     */
    public static function compute(bool $mfaEnabled, float $behaviorRisk, float $atoScore, float $loginRisk, array $loginFactors, bool $privileged = false): array
    {
        $behaviorRisk = self::clamp($behaviorRisk);
        $atoScore     = self::clamp($atoScore);
        $loginRisk    = self::clamp($loginRisk);

        $penalties = [
            'mfa'        => $mfaEnabled ? 0.0 : 30.0,
            'behavior'   => round($behaviorRisk * 0.5, 1),
            'ato'        => round($atoScore * 0.4, 1),
            'login_risk' => round($loginRisk * 0.2, 1),
        ];
        // Hard penalties for specific high-signal login factors.
        if (!empty($loginFactors['impossible_travel'])) $penalties['impossible_travel'] = 40.0;
        if (!empty($loginFactors['new_country']))       $penalties['new_country'] = 12.0;
        if (!empty($loginFactors['new_device']))        $penalties['new_device'] = 8.0;
        if (!empty($loginFactors['recent_failures']))   $penalties['recent_failures'] = 12.0;

        $trust = (int)round(max(0.0, 100.0 - array_sum($penalties)));

        // Privileged identities are held to a higher bar.
        $stepUpAt = $privileged ? 90 : 70;
        $denyAt   = $privileged ? 55 : 40;
        $rec = $trust >= $stepUpAt ? 'allow' : ($trust >= $denyAt ? 'step_up' : 'deny');

        return ['trust' => $trust, 'recommendation' => $rec, 'factors' => $penalties];
    }

    public static function isPrivileged(string $role): bool
    {
        return in_array($role, self::PRIVILEGED, true);
    }

    /** Compute trust for one user (by username), gathering live signals. */
    public static function forUser(string $tenantId, string $username): ?array
    {
        $u = DB::first(
            "SELECT id, username, email, role, mfa_enabled FROM users WHERE tenant_id = :t AND (username = :u OR email = :u) LIMIT 1",
            ['t' => $tenantId, 'u' => $username]
        );
        if (!$u) return null;

        $ueba = DB::first(
            "SELECT risk_score, behavior_score, ato_score, composite_risk FROM ueba_entity_scores
              WHERE tenant_id = :t AND entity_type = 'user' AND entity_key = :k",
            ['t' => $tenantId, 'k' => $username]
        ) ?: [];
        $login = DB::first(
            "SELECT risk_score, risk_factors FROM login_history
              WHERE (tenant_id = :t OR tenant_id IS NULL) AND username = :u
              ORDER BY occurred_at DESC LIMIT 1",
            ['t' => $tenantId, 'u' => $username]
        ) ?: [];

        $factors = json_decode((string)($login['risk_factors'] ?? '{}'), true) ?: [];
        $behavior = (float)($ueba['composite_risk'] ?? $ueba['risk_score'] ?? 0);
        $res = self::compute(
            (bool)($u['mfa_enabled'] ?? 0),
            $behavior,
            (float)($ueba['ato_score'] ?? 0),
            (float)($login['risk_score'] ?? 0),
            $factors,
            self::isPrivileged((string)$u['role'])
        );
        $res['user'] = ['id' => $u['id'], 'username' => $u['username'], 'email' => $u['email'], 'role' => $u['role'], 'mfa_enabled' => (int)$u['mfa_enabled']];
        return $res;
    }

    /** Trust for all users of a tenant, lowest-trust first (operator view). */
    public static function forTenant(string $tenantId, int $limit = 200): array
    {
        $users = DB::all("SELECT username, email, role, mfa_enabled FROM users WHERE tenant_id = :t AND status='active'", ['t' => $tenantId]);
        if (!$users) return [];

        // Batch the behavioural + login signals to avoid N queries.
        $ueba = [];
        foreach (DB::all("SELECT entity_key, risk_score, ato_score, composite_risk FROM ueba_entity_scores WHERE tenant_id = :t AND entity_type='user'", ['t' => $tenantId]) as $r) {
            $ueba[(string)$r['entity_key']] = $r;
        }
        $logins = [];
        foreach (DB::all(
            "SELECT lh.username, lh.risk_score, lh.risk_factors
               FROM login_history lh
               JOIN (SELECT username, MAX(occurred_at) mx FROM login_history WHERE tenant_id = :t2 GROUP BY username) last
                 ON last.username = lh.username AND last.mx = lh.occurred_at
              WHERE lh.tenant_id = :t", ['t' => $tenantId, 't2' => $tenantId]
        ) as $r) {
            $logins[(string)$r['username']] = $r;
        }

        $out = [];
        foreach ($users as $u) {
            $name = (string)$u['username'];
            $ub = $ueba[$name] ?? ($ueba[(string)$u['email']] ?? []);
            $lg = $logins[$name] ?? [];
            $factors = json_decode((string)($lg['risk_factors'] ?? '{}'), true) ?: [];
            $behavior = (float)($ub['composite_risk'] ?? $ub['risk_score'] ?? 0);
            $res = self::compute((bool)$u['mfa_enabled'], $behavior, (float)($ub['ato_score'] ?? 0), (float)($lg['risk_score'] ?? 0), $factors, self::isPrivileged((string)$u['role']));
            $out[] = [
                'username' => $name, 'email' => $u['email'], 'role' => $u['role'],
                'mfa_enabled' => (int)$u['mfa_enabled'],
                'trust' => $res['trust'], 'recommendation' => $res['recommendation'], 'factors' => $res['factors'],
            ];
        }
        usort($out, fn($a, $b) => $a['trust'] <=> $b['trust']);
        return array_slice($out, 0, $limit);
    }

    private static function clamp(float $v): float
    {
        return $v < 0 ? 0.0 : ($v > 100 ? 100.0 : $v);
    }
}
