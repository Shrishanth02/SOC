<?php
declare(strict_types=1);

namespace Spectranox\Modules\Response;

use Spectranox\Core\{DB, Logger, Audit, Ulid};

/**
 * IP blocker — webhook-based response action for shared hosting where
 * iptables / firewall-level blocking isn't available.
 *
 * Three layers of enforcement, applied in order:
 *
 *   1. Local block table (`blocklist`)  — used by all sensors. Sensors check
 *      this list on every request (cached client-side) and 403 instantly.
 *
 *   2. Cloudflare API  — if the tenant has a Cloudflare zone configured,
 *      we POST a firewall rule so the IP is blocked at the edge before it
 *      ever reaches the client server.
 *
 *   3. Webhook fanout  — generic POST to any URL the customer has registered
 *      (their own firewall, AWS WAF, custom panel, etc.).
 */
final class IPBlocker
{
    public static function block(string $tenantId, string $ip, string $reason = '', int $ttlMinutes = 1440, ?string $alertId = null): array
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return ['ok' => false, 'error' => 'invalid_ip'];
        }

        $id = Ulid::generate();
        $expires = $ttlMinutes > 0 ? date('Y-m-d H:i:s', time() + $ttlMinutes * 60) : null;

        // 1. Local block table — sensors check this every request
        DB::insert('blocklist', [
            'id'         => $id,
            'tenant_id'  => $tenantId,
            'kind'       => 'ip',
            'value'      => $ip,
            'reason'     => substr($reason, 0, 500),
            'source'     => 'spectranox.auto',
            'alert_id'   => $alertId,
            'expires_at' => $expires,
        ]);

        $results = ['local' => true];

        // 2. Cloudflare (if configured)
        $cfZone  = self::settingFor($tenantId, 'cloudflare_zone_id');
        $cfToken = self::settingFor($tenantId, 'cloudflare_api_token');
        if ($cfZone && $cfToken) {
            $results['cloudflare'] = self::pushCloudflare($cfZone, $cfToken, $ip, $reason);
        }

        // 3. Generic webhook
        $hook = self::settingFor($tenantId, 'block_webhook_url');
        if ($hook) {
            $results['webhook'] = self::pushWebhook($hook, $tenantId, $ip, $reason, $alertId);
        }

        Audit::log('response.ip_blocked', 'ip', $ip, 'success', [
            'tenant_id' => $tenantId,
            'reason'    => $reason,
            'ttl_min'   => $ttlMinutes,
            'alert_id'  => $alertId,
            'channels'  => array_keys(array_filter($results)),
        ]);

        return ['ok' => true, 'id' => $id, 'channels' => $results];
    }

    public static function unblock(string $tenantId, string $ip): bool
    {
        $n = DB::run(
            "UPDATE blocklist SET expires_at = NOW() WHERE tenant_id = :t AND kind = 'ip' AND value = :v AND (expires_at IS NULL OR expires_at > NOW())",
            ['t' => $tenantId, 'v' => $ip]
        )->rowCount();

        // Cloudflare cleanup is best-effort — most users will let rules expire naturally
        Audit::log('response.ip_unblocked', 'ip', $ip, 'success', ['tenant_id' => $tenantId, 'removed' => $n]);
        return $n > 0;
    }

    public static function isBlocked(string $tenantId, string $ip): bool
    {
        $row = DB::one(
            "SELECT id FROM blocklist
              WHERE tenant_id = :t AND kind = 'ip' AND value = :v
                AND (expires_at IS NULL OR expires_at > NOW())
              LIMIT 1",
            ['t' => $tenantId, 'v' => $ip]
        );
        return $row !== null;
    }

    public static function activeBlocks(string $tenantId, int $limit = 200): array
    {
        return DB::all(
            "SELECT id, value, reason, source, alert_id, expires_at, created_at
               FROM blocklist
              WHERE tenant_id = :t AND kind = 'ip'
                AND (expires_at IS NULL OR expires_at > NOW())
              ORDER BY created_at DESC
              LIMIT :l",
            ['t' => $tenantId, 'l' => $limit]
        );
    }

    // ───────────────────── Cloudflare ─────────────────────

    private static function pushCloudflare(string $zoneId, string $token, string $ip, string $reason): bool
    {
        $url = "https://api.cloudflare.com/client/v4/zones/{$zoneId}/firewall/access_rules/rules";
        $body = json_encode([
            'mode' => 'block',
            'configuration' => ['target' => 'ip', 'value' => $ip],
            'notes' => substr('Spectranox: ' . $reason, 0, 500),
        ]);

        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => $body,
            CURLOPT_HTTPHEADER     => [
                'Content-Type: application/json',
                'Authorization: Bearer ' . $token,
            ],
            CURLOPT_TIMEOUT        => 5,
            CURLOPT_SSL_VERIFYPEER => true,
        ]);
        $resp = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($resp === false || $code >= 400) {
            Logger::warn('cloudflare_block_failed', ['ip' => $ip, 'code' => $code, 'resp' => substr((string)$resp, 0, 200)]);
            return false;
        }
        return true;
    }

    // ───────────────────── Generic webhook ─────────────────────

    private static function pushWebhook(string $url, string $tenantId, string $ip, string $reason, ?string $alertId): bool
    {
        $body = json_encode([
            'event'      => 'ip.block',
            'tenant_id'  => $tenantId,
            'ip'         => $ip,
            'reason'     => $reason,
            'alert_id'   => $alertId,
            'timestamp'  => date('c'),
        ]);

        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => $body,
            CURLOPT_HTTPHEADER     => [
                'Content-Type: application/json',
                'X-Spectranox-Event: ip.block',
            ],
            CURLOPT_TIMEOUT        => 5,
            CURLOPT_SSL_VERIFYPEER => true,
        ]);
        $resp = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($resp === false || $code >= 400) {
            Logger::warn('block_webhook_failed', ['ip' => $ip, 'code' => $code]);
            return false;
        }
        return true;
    }

    // ───────────────────── Settings helper ─────────────────────

    private static function settingFor(string $tenantId, string $key): ?string
    {
        // Tenants table is assumed to have a JSON settings column; fall back to env
        $row = DB::one("SELECT settings FROM tenants WHERE id = :t", ['t' => $tenantId]);
        if ($row && !empty($row['settings'])) {
            $s = json_decode((string)$row['settings'], true);
            if (is_array($s) && isset($s[$key]) && $s[$key] !== '') return (string)$s[$key];
        }
        $envKey = strtoupper($key);
        $v = getenv($envKey);
        return $v !== false && $v !== '' ? $v : null;
    }
}
