<?php
declare(strict_types=1);

namespace Spectranox\Core;

/**
 * SSRF guard for outbound requests to user-controllable URLs (intel feed URLs,
 * webhooks, TAXII/MISP/OpenCTI endpoints). Blocks non-HTTP(S) schemes and any
 * host that resolves to a private, loopback, link-local, or cloud-metadata
 * address — the classic SSRF pivot into internal services / 169.254.169.254.
 *
 * `isPrivateIp` and `validate` are pure/deterministic where possible and
 * unit-tested; `guardedCurl` applies the check then performs the request with
 * redirects disabled (so a 30x can't bounce to an internal target).
 */
final class Ssrf
{
    /** Is an IP literal in a private/reserved/loopback/link-local range? */
    public static function isPrivateIp(string $ip): bool
    {
        if (!filter_var($ip, FILTER_VALIDATE_IP)) return true; // not an IP → treat as unsafe
        // Reject anything that is NOT a public, routable address.
        $public = filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE);
        if ($public === false) return true;
        // Explicit cloud-metadata + link-local guard (covered by NO_RES_RANGE, belt & braces).
        if (str_starts_with($ip, '169.254.')) return true;
        if (strtolower($ip) === '::1' || str_starts_with(strtolower($ip), 'fe80')) return true;
        return false;
    }

    /**
     * Validate a URL for outbound use.
     * @return array{ok:bool, reason?:string, host?:string, ips?:array}
     */
    public static function validate(string $url, array $allowedSchemes = ['http', 'https']): array
    {
        $parts = parse_url($url);
        if ($parts === false || empty($parts['host'])) return ['ok' => false, 'reason' => 'malformed_url'];
        $scheme = strtolower($parts['scheme'] ?? '');
        if (!in_array($scheme, $allowedSchemes, true)) return ['ok' => false, 'reason' => 'scheme_not_allowed'];

        $host = $parts['host'];
        // Literal IP host.
        if (filter_var($host, FILTER_VALIDATE_IP)) {
            return self::isPrivateIp($host)
                ? ['ok' => false, 'reason' => 'private_ip', 'host' => $host]
                : ['ok' => true, 'host' => $host, 'ips' => [$host]];
        }

        // Resolve hostname; every resolved address must be public.
        $ips = self::resolve($host);
        if (!$ips) return ['ok' => false, 'reason' => 'dns_resolution_failed', 'host' => $host];
        foreach ($ips as $ip) {
            if (self::isPrivateIp($ip)) return ['ok' => false, 'reason' => 'resolves_to_private', 'host' => $host, 'ips' => $ips];
        }
        return ['ok' => true, 'host' => $host, 'ips' => $ips];
    }

    /** Perform a guarded GET; returns body or null on block/failure. */
    public static function guardedCurl(string $url, array $opts = []): ?string
    {
        $v = self::validate($url);
        if (!$v['ok']) { Logger::warn('ssrf_blocked', ['url' => $url, 'reason' => $v['reason'] ?? '']); return null; }
        if (!function_exists('curl_init')) return null;
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => (int)($opts['timeout'] ?? 20),
            CURLOPT_CONNECTTIMEOUT => 6,
            CURLOPT_FOLLOWLOCATION => false, // never auto-follow → redirect SSRF defense
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_PROTOCOLS      => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_USERAGENT      => $opts['ua'] ?? 'Spectranox/1.0',
        ] + ($opts['curl'] ?? []));
        $body = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        return ($body === false || $code >= 400) ? null : (string)$body;
    }

    /** @return array<int,string> resolved A/AAAA addresses */
    private static function resolve(string $host): array
    {
        $ips = [];
        $a = @gethostbynamel($host);
        if (is_array($a)) $ips = $a;
        $records = @dns_get_record($host, DNS_AAAA);
        if (is_array($records)) foreach ($records as $rec) if (!empty($rec['ipv6'])) $ips[] = $rec['ipv6'];
        return array_values(array_unique($ips));
    }
}
