<?php
declare(strict_types=1);

namespace Spectranox\Core;

/**
 * Risk-based authentication.
 *
 * Scores a login attempt from contextual signals — new device, new country,
 * impossible travel, recent failure burst — and recommends an action:
 *   allow  : proceed normally
 *   step_up: require MFA even if not otherwise enforced
 *   deny   : block (very high confidence of compromise)
 *
 * Fails open (allow) when GeoIP is unavailable so offline installs are not
 * locked out; every degradation is recorded in the returned factors.
 */
final class RiskEngine
{
    /** Commercial-aircraft cruise speed ceiling used as the impossible-travel threshold. */
    private const MAX_PLAUSIBLE_KMH = 1000.0;

    /**
     * @return array{score:float, action:string, factors:array<string,mixed>, geo:array}
     */
    public static function assess(array $user, string $ip): array
    {
        $score = 0.0;
        $factors = [];

        $geo = self::geo($ip);
        $fingerprint = SessionManager::fingerprint();

        // ---- New device ----
        $seenDevice = DB::value(
            "SELECT COUNT(*) FROM login_history
              WHERE user_id = :u AND fingerprint = :f AND outcome = 'success'",
            ['u' => $user['id'], 'f' => $fingerprint]
        );
        if ((int)$seenDevice === 0) { $score += 25; $factors['new_device'] = true; }

        // ---- New country ----
        if ($geo['cc']) {
            $seenCountry = DB::value(
                "SELECT COUNT(*) FROM login_history
                  WHERE user_id = :u AND geo_cc = :c AND outcome = 'success'",
                ['u' => $user['id'], 'c' => $geo['cc']]
            );
            if ((int)$seenCountry === 0) {
                $score += 20; $factors['new_country'] = $geo['cc'];
            }
        } else {
            $factors['geo_unavailable'] = true;
        }

        // ---- Impossible travel ----
        $last = DB::first(
            "SELECT geo_lat, geo_lon, geo_cc, occurred_at FROM login_history
              WHERE user_id = :u AND outcome = 'success' AND geo_lat IS NOT NULL
              ORDER BY occurred_at DESC LIMIT 1",
            ['u' => $user['id']]
        );
        if ($last && $geo['lat'] !== null && (float)$last['geo_lat'] !== 0.0) {
            $km = self::haversineKm(
                (float)$last['geo_lat'], (float)$last['geo_lon'],
                (float)$geo['lat'], (float)$geo['lon']
            );
            $hours = max(0.0, (time() - strtotime((string)$last['occurred_at'])) / 3600.0);
            if ($hours > 0 && $km > 50) {
                $kmh = $km / max($hours, 0.05);
                if ($kmh > self::MAX_PLAUSIBLE_KMH) {
                    $score += 50;
                    $factors['impossible_travel'] = [
                        'km' => round($km), 'hours' => round($hours, 2), 'kmh' => round($kmh),
                        'from' => $last['geo_cc'], 'to' => $geo['cc'],
                    ];
                }
            }
        }

        // ---- Recent failed-login burst for this user ----
        $recentFails = DB::value(
            "SELECT COUNT(*) FROM login_history
              WHERE user_id = :u AND outcome = 'failure'
                AND occurred_at > (NOW() - INTERVAL 1 HOUR)",
            ['u' => $user['id']]
        );
        if ((int)$recentFails >= 5) { $score += 15; $factors['recent_failures'] = (int)$recentFails; }

        $score = min(100.0, $score);

        // ---- Decision ----
        $action = 'allow';
        if (isset($factors['impossible_travel']) || $score >= 80) {
            $action = 'deny';
        } elseif ($score >= 35) {
            $action = 'step_up';
        }

        // Per-user trusted-location bypass: admin has explicitly trusted this user
        // (e.g. a known remote/relocated analyst). Never hard-deny; the risk score
        // and factors are still recorded for audit/visibility.
        if (!empty($user['risk_bypass']) && $action === 'deny') {
            $action = 'allow';
            $factors['risk_bypass'] = true;
        }

        return ['score' => $score, 'action' => $action, 'factors' => $factors, 'geo' => $geo];
    }

    /** Record a login attempt outcome for history/forensics and future scoring. */
    public static function record(?array $user, string $username, string $outcome, array $assessment = []): void
    {
        $geo = $assessment['geo'] ?? self::geo($_SERVER['REMOTE_ADDR'] ?? '');
        try {
            DB::insert('login_history', [
                'id'           => null, // AUTO_INCREMENT — DB::insert ignores null id and uses lastInsertId
                'tenant_id'    => $user['tenant_id'] ?? Tenant::current(),
                'user_id'      => $user['id'] ?? null,
                'username'     => substr($username, 0, 190),
                'ip_address'   => $_SERVER['REMOTE_ADDR'] ?? null,
                'user_agent'   => substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 510),
                'fingerprint'  => SessionManager::fingerprint(),
                'geo_cc'       => $geo['cc'] ?: null,
                'geo_country'  => $geo['country'] ?: null,
                'geo_lat'      => $geo['lat'] ?: null,
                'geo_lon'      => $geo['lon'] ?: null,
                'risk_score'   => round((float)($assessment['score'] ?? 0), 2),
                'risk_factors' => json_encode($assessment['factors'] ?? [], JSON_UNESCAPED_SLASHES),
                'outcome'      => $outcome,
            ]);
        } catch (\Throwable $e) {
            Logger::error('login_history_write_failed', ['err' => $e->getMessage()]);
        }
    }

    private static function geo(string $ip): array
    {
        if ($ip === '') return ['country' => null, 'cc' => null, 'lat' => null, 'lon' => null];
        $g = Geo::lookup($ip, true);
        return [
            'country' => $g['country'] ?? null,
            'cc'      => ($g['cc'] ?? '') ?: null,
            'lat'     => isset($g['lat']) ? (float)$g['lat'] : null,
            'lon'     => isset($g['lon']) ? (float)$g['lon'] : null,
        ];
    }

    /** Great-circle distance in km. */
    public static function haversineKm(float $lat1, float $lon1, float $lat2, float $lon2): float
    {
        $r = 6371.0;
        $dLat = deg2rad($lat2 - $lat1);
        $dLon = deg2rad($lon2 - $lon1);
        $a = sin($dLat / 2) ** 2
           + cos(deg2rad($lat1)) * cos(deg2rad($lat2)) * sin($dLon / 2) ** 2;
        return $r * 2 * atan2(sqrt($a), sqrt(1 - $a));
    }
}
