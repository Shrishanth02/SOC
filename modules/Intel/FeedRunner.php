<?php
declare(strict_types=1);

namespace Spectranox\Modules\Intel;

use Spectranox\Core\{DB, Logger};
use Spectranox\Modules\IOC\Matcher;

/**
 * Pulls remote threat-intel feeds and converts them to IOCs.
 * Supports plain text, csv, json. STIX2 supported in basic form.
 */
final class FeedRunner
{
    public static function runDue(): int
    {
        $feeds = DB::all("SELECT * FROM intel_feeds WHERE enabled=1 AND (last_run_at IS NULL OR last_run_at < (NOW() - INTERVAL refresh_minutes MINUTE))");
        $imported = 0;
        foreach ($feeds as $f) {
            try {
                $imported += self::runFeed($f);
                DB::update('intel_feeds', ['last_run_at' => date('Y-m-d H:i:s'), 'last_status' => 'ok'], ['id' => $f['id']]);
            } catch (\Throwable $e) {
                DB::update('intel_feeds', ['last_run_at' => date('Y-m-d H:i:s'), 'last_status' => substr($e->getMessage(), 0, 250)], ['id' => $f['id']]);
                Logger::error('feed_failed', ['id' => $f['id'], 'err' => $e->getMessage()]);
            }
        }
        return $imported;
    }

    public static function runFeed(array $feed): int
    {
        $format = $feed['format'] ?? '';
        // API-based connectors (Task 7) read provider config rather than a URL body.
        if (in_array($format, ['taxii', 'misp_api', 'opencti'], true)) {
            $config = self::config($feed);
            $iocs = match ($format) {
                'taxii'    => Taxii::poll($config),
                'misp_api' => MISP::pull($config),
                'opencti'  => OpenCTI::pull($config),
                default    => [],
            };
            return self::importIocs($feed, $iocs);
        }

        if (!$feed['url']) return 0;
        $body = self::fetch($feed['url']);
        if (!$body) return 0;

        $iocs = match ($format) {
            'csv'    => self::parseCsv($body),
            'plain'  => self::parsePlain($body),
            'json'   => self::parseJson($body),
            'stix2'  => Stix::extractIocs(json_decode($body, true) ?: []),
            'misp'   => self::parseMisp($body),
            'kev'    => self::parseKev($body),
            default  => [],
        };
        return self::importIocs($feed, $iocs);
    }

    /** Provider config for API connectors: feed.config merged with url default. */
    private static function config(array $feed): array
    {
        $cfg = json_decode((string)($feed['config'] ?? '{}'), true) ?: [];
        $cfg['url'] = $cfg['url'] ?? ($feed['url'] ?? '');
        return $cfg;
    }

    /** Persist a parsed IOC set for a feed; returns the import count. */
    private static function importIocs(array $feed, array $iocs): int
    {
        if (!$iocs) return 0;
        $tid = $feed['tenant_id'] ?? null;
        $count = 0;
        foreach ($iocs as $ioc) {
            try {
                if ($tid) Matcher::add($tid, $ioc + ['source' => $feed['provider'], 'scope' => 'tenant']);
                else      self::addGlobal($ioc + ['source' => $feed['provider']]);
                $count++;
            } catch (\Throwable) {}
        }
        DB::run("UPDATE intel_feeds SET ioc_count = ioc_count + :c WHERE id = :i", ['c' => $count, 'i' => $feed['id']]);
        return $count;
    }

    private static function addGlobal(array $ioc): void
    {
        DB::run("INSERT IGNORE INTO iocs (id, tenant_id, kind, value, source, confidence, severity, enabled)
                 VALUES (:id, NULL, :k, :v, :s, :c, :sev, 1)", [
            'id'  => \Spectranox\Core\Ulid::generate(),
            'k'   => $ioc['kind'],
            'v'   => $ioc['value'],
            's'   => $ioc['source'] ?? 'feed',
            'c'   => $ioc['confidence'] ?? 50,
            'sev' => $ioc['severity'] ?? 'MEDIUM',
        ]);
    }

    private static function fetch(string $url): ?string
    {
        // SSRF guard (Task 16): feed URLs are operator-supplied and could point
        // at internal services / cloud metadata. Validate + no redirects.
        return \Spectranox\Core\Ssrf::guardedCurl($url, ['timeout' => 30, 'ua' => 'Spectranox-IntelFeed/1.0']);
    }

    private static function parsePlain(string $body): array
    {
        $iocs = [];
        foreach (preg_split('/\r?\n/', $body) as $line) {
            $line = trim(preg_replace('/#.*/', '', $line));
            if ($line === '') continue;
            $kind = self::classify($line);
            if ($kind) $iocs[] = ['kind' => $kind, 'value' => $line, 'confidence' => 60, 'severity' => 'MEDIUM'];
        }
        return $iocs;
    }

    private static function parseCsv(string $body): array
    {
        $iocs = []; $lines = preg_split('/\r?\n/', $body);
        foreach ($lines as $i => $line) {
            if ($i === 0 && stripos($line, 'value') !== false) continue;
            $cols = str_getcsv($line);
            if (!$cols || !$cols[0]) continue;
            $val = trim($cols[0]);
            $kind = $cols[1] ?? self::classify($val);
            if ($kind) $iocs[] = ['kind' => $kind, 'value' => $val, 'confidence' => 60];
        }
        return $iocs;
    }

    private static function parseJson(string $body): array
    {
        $j = json_decode($body, true);
        if (!is_array($j)) return [];
        $iocs = [];
        foreach ($j as $item) {
            if (is_array($item) && isset($item['value'])) {
                $kind = $item['type'] ?? $item['kind'] ?? self::classify((string)$item['value']);
                if ($kind) $iocs[] = ['kind' => $kind, 'value' => $item['value'], 'confidence' => $item['confidence'] ?? 60];
            }
        }
        return $iocs;
    }

    private static function parseMisp(string $body): array
    {
        $j = json_decode($body, true);
        if (!is_array($j) || empty($j['response'])) return [];
        $iocs = [];
        foreach ($j['response'] as $attr) {
            $type = $attr['type'] ?? '';
            $kind = match ($type) {
                'ip-src','ip-dst' => 'ip',
                'domain' => 'domain',
                'url' => 'url',
                'md5' => 'md5',
                'sha1' => 'sha1',
                'sha256' => 'sha256',
                default => null,
            };
            if ($kind && !empty($attr['value'])) $iocs[] = ['kind' => $kind, 'value' => $attr['value'], 'confidence' => 75];
        }
        return $iocs;
    }

    /**
     * Parse the CISA Known Exploited Vulnerabilities (KEV) catalog JSON
     * ({vulnerabilities:[{cveID, knownRansomwareCampaignUse, ...}]}) into CVE
     * IOCs. These are confirmed exploited-in-the-wild, so confidence is high and
     * ransomware-linked entries are graded CRITICAL. Pure / testable.
     */
    public static function parseKev(string $body): array
    {
        $j = json_decode($body, true);
        if (!is_array($j) || empty($j['vulnerabilities']) || !is_array($j['vulnerabilities'])) return [];
        $iocs = [];
        foreach ($j['vulnerabilities'] as $v) {
            if (!is_array($v)) continue;
            $cve = strtoupper(trim((string)($v['cveID'] ?? '')));
            if (!preg_match('/^CVE-\d{4}-\d{4,}$/', $cve)) continue;
            $ransom = strcasecmp((string)($v['knownRansomwareCampaignUse'] ?? ''), 'known') === 0;
            $iocs[] = [
                'kind'       => 'cve',
                'value'      => $cve,
                'confidence' => 90,
                'severity'   => $ransom ? 'CRITICAL' : 'HIGH',
            ];
        }
        return $iocs;
    }

    private static function classify(string $v): ?string
    {
        if (filter_var($v, FILTER_VALIDATE_IP)) return 'ip';
        if (preg_match('/^[a-f0-9]{64}$/i', $v)) return 'sha256';
        if (preg_match('/^[a-f0-9]{40}$/i', $v)) return 'sha1';
        if (preg_match('/^[a-f0-9]{32}$/i', $v)) return 'md5';
        if (filter_var($v, FILTER_VALIDATE_URL)) return 'url';
        if (preg_match('/^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/', $v)) return 'domain';
        if (filter_var($v, FILTER_VALIDATE_EMAIL)) return 'email';
        return null;
    }
}
