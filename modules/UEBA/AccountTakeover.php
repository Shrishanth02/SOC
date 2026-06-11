<?php
declare(strict_types=1);

namespace Spectranox\Modules\UEBA;

use Spectranox\Core\DB;

/**
 * Account-takeover (ATO) scoring for a user.
 *
 * Combines authentication context that, together, indicates a compromised
 * credential: impossible travel / new geography (from Task 1 login_history),
 * a failed→success login burst, and sign-ins from many distinct IPs in a
 * short window. Returns a 0–100 score with contributing factors.
 */
final class AccountTakeover
{
    private const WINDOW_HOURS = 72;

    /** @return array{score:float, factors:array<string,mixed>} */
    public static function scoreUser(string $tenantId, string $user): array
    {
        $score = 0.0;
        $factors = [];

        // --- Signals from login_history (Task 1), if present. ---
        try {
            $lh = DB::all(
                "SELECT outcome, geo_cc, risk_factors, occurred_at FROM login_history
                  WHERE tenant_id = :t AND username = :u AND occurred_at >= (NOW() - INTERVAL :h HOUR)
                  ORDER BY occurred_at ASC",
                ['t' => $tenantId, 'u' => $user, 'h' => self::WINDOW_HOURS]
            );
            $countries = [];
            foreach ($lh as $row) {
                if ($row['geo_cc']) $countries[$row['geo_cc']] = true;
                $rf = json_decode((string)($row['risk_factors'] ?? '{}'), true) ?: [];
                if (isset($rf['impossible_travel'])) { $score += 50; $factors['impossible_travel'] = $rf['impossible_travel']; }
                if (isset($rf['new_country']))       { $score += 15; $factors['new_country'] = $rf['new_country']; }
            }
            if (count($countries) > 2) { $score += 20; $factors['multi_country'] = count($countries); }
        } catch (\Throwable $e) { /* login_history absent — rely on event signals */ }

        // --- Failed→success burst + IP spread from events. ---
        $auth = DB::first(
            "SELECT SUM(outcome='failure') AS fails, SUM(outcome='success') AS oks, COUNT(DISTINCT src_ip) AS ips
               FROM events
              WHERE tenant_id = :t AND user_name = :u AND category = 'authentication'
                AND occurred_at >= (NOW() - INTERVAL :h HOUR)",
            ['t' => $tenantId, 'u' => $user, 'h' => self::WINDOW_HOURS]
        );
        $fails = (int)($auth['fails'] ?? 0); $oks = (int)($auth['oks'] ?? 0); $ips = (int)($auth['ips'] ?? 0);
        if ($fails >= 10 && $oks >= 1) { $score += 25; $factors['failed_then_success'] = ['fails' => $fails, 'success' => $oks]; }
        if ($ips >= 5)                 { $score += 15; $factors['many_source_ips'] = $ips; }

        return ['score' => round(min(100.0, $score), 2), 'factors' => $factors];
    }
}
