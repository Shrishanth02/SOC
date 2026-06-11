<?php
declare(strict_types=1);

namespace Spectranox\Modules\Intel;

use Spectranox\Core\{DB, Ulid, Logger};

/**
 * IOC enrichment + reputation aggregation.
 *
 * For a (kind,value) it queries the relevant providers (each self-guards on its
 * API key), caches each provider result (`intel_enrichment_cache`, TTL'd to
 * respect rate limits), aggregates a reputation map + malicious-verdict count,
 * computes a composite score (IocScoring), and — if a matching IOC row exists —
 * persists score/reputation/last_enriched_at.
 */
final class Enrichment
{
    private const CACHE_TTL = 21600; // 6h

    /**
     * @return array{value:string,kind:string,reputation:array,malicious_count:int,score:float,verdict:string}
     */
    public static function enrich(string $kind, string $value, ?string $tenantId = null): array
    {
        $reputation = [];
        $verdicts = [];

        foreach (self::providersFor($kind) as $provider) {
            $res = self::cached($kind, $value, $provider, fn() => self::callProvider($provider, $kind, $value));
            if ($res === null) continue;
            $reputation[$provider] = $res;
            $verdicts[] = !empty($res['malicious']);
        }

        // Base confidence from an existing IOC row (if any) or a neutral default.
        $ioc = DB::first(
            "SELECT id, confidence, hit_count, first_seen, created_at FROM iocs
              WHERE kind = :k AND value = :v AND (tenant_id IS NULL OR tenant_id = :t) LIMIT 1",
            ['k' => $kind, 'v' => $value, 't' => $tenantId]
        );
        $baseConf = (float)($ioc['confidence'] ?? 50);
        $hits = (int)($ioc['hit_count'] ?? 0);
        $ageDays = IocScoring::ageDays($ioc['first_seen'] ?? $ioc['created_at'] ?? null);

        $score = IocScoring::compositeScore($baseConf, $verdicts, $hits, $ageDays);
        $maliciousCount = count(array_filter($verdicts));
        $verdict = $maliciousCount > 0 ? 'malicious' : ($score >= 40 ? 'suspicious' : 'clean');

        if ($ioc) {
            DB::run(
                "UPDATE iocs SET score = :s, reputation = :r, last_enriched_at = NOW() WHERE id = :i",
                ['s' => $score, 'r' => json_encode($reputation, JSON_UNESCAPED_SLASHES), 'i' => $ioc['id']]
            );
        }

        return [
            'value' => $value, 'kind' => $kind, 'reputation' => $reputation,
            'malicious_count' => $maliciousCount, 'score' => $score, 'verdict' => $verdict,
        ];
    }

    /** @return array<int,string> provider keys relevant to a kind */
    public static function providersFor(string $kind): array
    {
        return match ($kind) {
            'ip'                  => ['abuseipdb', 'virustotal', 'otx', 'greynoise'],
            'sha256', 'sha1', 'md5' => ['virustotal', 'circl', 'otx'],
            'domain'              => ['virustotal', 'otx'],
            'url'                 => ['virustotal', 'otx'],
            default               => [],
        };
    }

    private static function callProvider(string $provider, string $kind, string $value): ?array
    {
        try {
            switch ($provider) {
                case 'abuseipdb':
                    $r = AbuseIPDB::lookup($value);
                    if (!is_array($r) || !empty($r['error'])) return null;
                    return ['malicious' => (($r['abuseConfidenceScore'] ?? 0) >= 25),
                            'score' => (int)($r['abuseConfidenceScore'] ?? 0), 'raw' => self::scalar($r)];
                case 'virustotal':
                    $r = $kind === 'ip' ? VirusTotal::ipReport($value)
                       : (in_array($kind, ['sha256','sha1','md5'], true) ? VirusTotal::fileReport($value)
                       : ($kind === 'url' ? VirusTotal::urlReport($value) : null));
                    if (!is_array($r) || !empty($r['error'])) return null;
                    return ['malicious' => (($r['malicious'] ?? 0) > 0),
                            'detections' => (int)($r['malicious'] ?? 0), 'raw' => self::scalar($r)];
                case 'otx':
                    $otxType = $kind === 'ip' ? 'IPv4' : ($kind === 'domain' ? 'domain' : ($kind === 'url' ? 'url' : 'file'));
                    $r = OTX::indicator($otxType, $value);
                    if (!is_array($r)) return null;
                    $pulses = (int)($r['pulse_info']['count'] ?? 0);
                    return ['malicious' => $pulses > 0, 'pulses' => $pulses];
                case 'greynoise':
                    $r = GreyNoise::lookup($value);
                    return $r === null ? null : $r;
                case 'circl':
                    $r = CIRCL::hashLookup($value);
                    return $r === null ? null : $r;
            }
        } catch (\Throwable $e) {
            Logger::warn('enrich_provider_failed', ['provider' => $provider, 'err' => $e->getMessage()]);
        }
        return null;
    }

    /** Cache a provider result with a TTL to respect rate limits. */
    private static function cached(string $kind, string $value, string $provider, callable $fetch): ?array
    {
        try {
            $row = DB::first(
                "SELECT result, fetched_at FROM intel_enrichment_cache WHERE kind=:k AND value=:v AND provider=:p",
                ['k' => $kind, 'v' => $value, 'p' => $provider]
            );
            if ($row && (time() - strtotime((string)$row['fetched_at'])) < self::CACHE_TTL) {
                return json_decode((string)$row['result'], true) ?: null;
            }
        } catch (\Throwable $e) { /* cache table absent → just fetch live */ }

        $res = $fetch();
        if ($res === null) return null;

        try {
            DB::run(
                "INSERT INTO intel_enrichment_cache (id, kind, value, provider, malicious, score, result, fetched_at)
                 VALUES (:id, :k, :v, :p, :m, :s, :r, NOW(3))
                 ON DUPLICATE KEY UPDATE malicious=:m2, score=:s2, result=:r2, fetched_at=NOW(3)",
                ['id' => Ulid::generate(), 'k' => $kind, 'v' => substr($value, 0, 512), 'p' => $provider,
                 'm' => !empty($res['malicious']) ? 1 : 0, 's' => $res['score'] ?? null,
                 'r' => json_encode($res, JSON_UNESCAPED_SLASHES),
                 'm2' => !empty($res['malicious']) ? 1 : 0, 's2' => $res['score'] ?? null,
                 'r2' => json_encode($res, JSON_UNESCAPED_SLASHES)]
            );
        } catch (\Throwable $e) { /* unmigrated — skip caching */ }
        return $res;
    }

    private static function scalar(array $r): array
    {
        $o = [];
        foreach ($r as $k => $v) if (is_scalar($v)) $o[(string)$k] = $v;
        return $o;
    }
}
