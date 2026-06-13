<?php
declare(strict_types=1);

namespace Spectranox\Modules\MSSP;

use Spectranox\Core\{DB, Audit};

/**
 * MSSP per-tenant management: branding, quotas (+enforcement), billing, and
 * usage tracking. All additive and guarded — installs without migration 0008
 * fall back to defaults, so single-tenant deployments are unaffected.
 */
final class TenantManager
{
    public const DEFAULT_QUOTAS = [
        'max_events_day' => 0,   // 0 = unlimited
        'max_users'      => 0,
        'max_assets'     => 0,
        'max_ai_usd_day' => 0,
    ];

    public const DEFAULT_BRANDING = [
        'product_name'  => 'Spectranox',
        'primary_color' => '#06b6d4',
        'logo_url'      => '/public/assets/logo.ico',
    ];

    // ---------------- Branding ----------------
    public static function branding(string $tenantId): array
    {
        $row = self::tenantRow($tenantId);
        $b = json_decode((string)($row['branding'] ?? '{}'), true) ?: [];
        return array_merge(self::DEFAULT_BRANDING, array_filter($b, fn($v) => $v !== null && $v !== ''));
    }

    public static function setBranding(string $tenantId, array $branding): void
    {
        $clean = array_intersect_key($branding, self::DEFAULT_BRANDING);
        DB::run("UPDATE tenants SET branding=:b WHERE id=:t", ['b' => json_encode($clean), 't' => $tenantId]);
        Audit::log('mssp.branding_set', 'tenant', $tenantId, 'success');
    }

    // ---------------- Quotas ----------------
    public static function quotas(string $tenantId): array
    {
        $row = self::tenantRow($tenantId);
        $q = json_decode((string)($row['quotas'] ?? '{}'), true) ?: [];
        return array_merge(self::DEFAULT_QUOTAS, $q);
    }

    public static function setQuotas(string $tenantId, array $quotas): void
    {
        $clean = array_intersect_key($quotas, self::DEFAULT_QUOTAS);
        DB::run("UPDATE tenants SET quotas=:q WHERE id=:t", ['q' => json_encode($clean), 't' => $tenantId]);
        Audit::log('mssp.quotas_set', 'tenant', $tenantId, 'success', $clean);
    }

    /**
     * Pure quota check: is `current` within `limit`? A limit of 0 means
     * unlimited. Returns the decision + remaining headroom.
     * @return array{allowed:bool, limit:int, current:int, remaining:int}
     */
    public static function checkQuota(int $limit, int $current): array
    {
        if ($limit <= 0) return ['allowed' => true, 'limit' => 0, 'current' => $current, 'remaining' => -1];
        return [
            'allowed'   => $current < $limit,
            'limit'     => $limit,
            'current'   => $current,
            'remaining' => max(0, $limit - $current),
        ];
    }

    /** Quota utilization percent (null when unlimited). Pure / testable. */
    public static function usagePct(int $current, int $limit): ?float
    {
        if ($limit <= 0) return null;
        return round(min(100.0, $current / $limit * 100), 1);
    }

    /**
     * Fleet risk posture for one tenant: fuse open-alert pressure with the
     * unified top entity risk (UEBA composite) and asset exposure so a quiet
     * tenant that nonetheless harbours a high-risk entity or exposed asset still
     * surfaces. Pure / testable.
     * @return array{risk:int, level:string}
     */
    public static function fleetRisk(int $critical, int $high, int $open, float $entityRisk = 0.0, float $exposure = 0.0): array
    {
        $alertRisk = $critical * 20 + $high * 8 + $open * 2;
        $risk = (int)min(100, max($alertRisk, (int)round($entityRisk * 0.8), (int)round($exposure * 0.6)));
        $level = $risk >= 70 ? 'critical' : ($risk >= 30 ? 'elevated' : ($open > 0 || $risk > 0 ? 'guarded' : 'healthy'));
        return ['risk' => $risk, 'level' => $level];
    }

    /** Enforce a named resource quota for a tenant (events/users/assets). */
    public static function enforce(string $tenantId, string $resource): array
    {
        $quotas = self::quotas($tenantId);
        $limit = (int)match ($resource) {
            'events_day' => $quotas['max_events_day'],
            'users'      => $quotas['max_users'],
            'assets'     => $quotas['max_assets'],
            default      => 0,
        };
        if ($limit <= 0) return self::checkQuota(0, 0);

        $current = (int)match ($resource) {
            'events_day' => DB::value("SELECT events FROM tenant_usage WHERE tenant_id=:t AND day=CURDATE()", ['t' => $tenantId]) ?? 0,
            'users'      => DB::value("SELECT COUNT(*) FROM users WHERE tenant_id=:t AND status<>'disabled'", ['t' => $tenantId]),
            'assets'     => DB::value("SELECT COUNT(*) FROM assets WHERE tenant_id=:t", ['t' => $tenantId]),
            default      => 0,
        };
        return self::checkQuota($limit, $current);
    }

    // ---------------- Billing ----------------
    public static function billing(string $tenantId): array
    {
        $row = self::tenantRow($tenantId);
        return [
            'plan'    => $row['billing_plan'] ?? 'community',
            'details' => json_decode((string)($row['billing'] ?? '{}'), true) ?: [],
        ];
    }

    public static function setBilling(string $tenantId, string $plan, array $details = []): void
    {
        DB::run("UPDATE tenants SET billing_plan=:p, billing=:b WHERE id=:t",
                ['p' => substr($plan, 0, 32), 'b' => json_encode($details), 't' => $tenantId]);
        Audit::log('mssp.billing_set', 'tenant', $tenantId, 'success', ['plan' => $plan]);
    }

    // ---------------- Usage tracking ----------------
    public static function recordUsage(string $tenantId, int $events = 0, int $alerts = 0, float $aiCost = 0.0): void
    {
        DB::run(
            "INSERT INTO tenant_usage (tenant_id, day, events, alerts, ai_cost_usd)
             VALUES (:t, CURDATE(), :e, :a, :c)
             ON DUPLICATE KEY UPDATE events=events+:e2, alerts=alerts+:a2, ai_cost_usd=ai_cost_usd+:c2",
            ['t' => $tenantId, 'e' => $events, 'a' => $alerts, 'c' => $aiCost,
             'e2' => $events, 'a2' => $alerts, 'c2' => $aiCost]
        );
    }

    public static function usage(string $tenantId, int $days = 30): array
    {
        return DB::all("SELECT day, events, alerts, ai_cost_usd, storage_mb FROM tenant_usage
                          WHERE tenant_id=:t AND day >= (CURDATE() - INTERVAL :d DAY) ORDER BY day DESC",
                       ['t' => $tenantId, 'd' => $days]);
    }

    private static function tenantRow(string $tenantId): array
    {
        try {
            return DB::first("SELECT branding, quotas, billing_plan, billing FROM tenants WHERE id=:t", ['t' => $tenantId]) ?? [];
        } catch (\Throwable $e) {
            return []; // unmigrated — defaults apply
        }
    }
}
