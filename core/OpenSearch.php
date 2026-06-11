<?php
declare(strict_types=1);

namespace Spectranox\Core;

/**
 * Minimal OpenSearch / Elasticsearch HTTP client (curl).
 *
 * Optional component: when `SEARCH_DRIVER` != `opensearch` or no host is
 * configured, `enabled()` returns false and the platform transparently uses
 * the MySQL `events` table. This keeps single-node installs working while
 * letting larger deployments offload event/log/telemetry storage to an
 * OpenSearch cluster. **Requires VPS/Container Infrastructure** at runtime.
 *
 * Source of truth for config/users/cases stays MySQL; OpenSearch holds the
 * high-volume time-series (events, logs, telemetry, alerts mirror).
 */
final class OpenSearch
{
    public static function enabled(): bool
    {
        return env('SEARCH_DRIVER', 'mysql') === 'opensearch' && env('OPENSEARCH_HOST', '') !== '';
    }

    public static function indexPrefix(): string
    {
        return rtrim((string)env('OPENSEARCH_INDEX_PREFIX', 'spectranox'), '-');
    }

    private static function base(): string
    {
        $host = rtrim((string)env('OPENSEARCH_HOST', 'https://127.0.0.1:9200'), '/');
        if (!preg_match('#^https?://#', $host)) $host = 'https://' . $host;
        return $host;
    }

    /**
     * Low-level request. Returns [status, decodedBody] or [0, ['error'=>...]]
     * on transport failure. Never throws — callers fall back to MySQL.
     */
    public static function request(string $method, string $path, ?array $body = null): array
    {
        if (!function_exists('curl_init')) return [0, ['error' => 'curl_unavailable']];
        $ch = curl_init(self::base() . '/' . ltrim($path, '/'));
        $headers = ['Content-Type: application/json'];
        $opts = [
            CURLOPT_CUSTOMREQUEST  => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => (int)env('OPENSEARCH_TIMEOUT', '8'),
            CURLOPT_CONNECTTIMEOUT => 4,
            CURLOPT_SSL_VERIFYPEER => env('OPENSEARCH_VERIFY_TLS', 'true') === 'true',
            CURLOPT_SSL_VERIFYHOST => env('OPENSEARCH_VERIFY_TLS', 'true') === 'true' ? 2 : 0,
        ];
        $user = (string)env('OPENSEARCH_USER', '');
        $pass = (string)env('OPENSEARCH_PASS', '');
        if ($user !== '') { $opts[CURLOPT_USERPWD] = "$user:$pass"; }
        if ($body !== null) { $opts[CURLOPT_POSTFIELDS] = json_encode($body); }
        $opts[CURLOPT_HTTPHEADER] = $headers;
        curl_setopt_array($ch, $opts);

        $resp = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $err  = curl_error($ch);
        curl_close($ch);
        if ($resp === false) { Logger::warn('opensearch_transport', ['err' => $err]); return [0, ['error' => $err]]; }
        return [$code, json_decode((string)$resp, true) ?: []];
    }

    /** Index a single document. Returns true on 2xx. */
    public static function index(string $index, array $doc, ?string $id = null): bool
    {
        $path = $index . '/_doc' . ($id !== null ? '/' . rawurlencode($id) : '');
        [$code] = self::request($id !== null ? 'PUT' : 'POST', $path, $doc);
        return $code >= 200 && $code < 300;
    }

    /**
     * Bulk index documents (NDJSON). @param array<int,array> $docs
     * @return array{ok:int, errors:int}
     */
    public static function bulk(string $index, array $docs): array
    {
        if (!$docs) return ['ok' => 0, 'errors' => 0];
        $nd = '';
        foreach ($docs as $d) {
            $nd .= json_encode(['index' => ['_index' => $index]]) . "\n";
            $nd .= json_encode($d) . "\n";
        }
        $ch = curl_init(self::base() . '/_bulk');
        $opts = [
            CURLOPT_CUSTOMREQUEST => 'POST', CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 20, CURLOPT_POSTFIELDS => $nd,
            CURLOPT_HTTPHEADER => ['Content-Type: application/x-ndjson'],
            CURLOPT_SSL_VERIFYPEER => env('OPENSEARCH_VERIFY_TLS', 'true') === 'true',
        ];
        if (($u = (string)env('OPENSEARCH_USER', '')) !== '') $opts[CURLOPT_USERPWD] = "$u:" . env('OPENSEARCH_PASS', '');
        curl_setopt_array($ch, $opts);
        $resp = curl_exec($ch); curl_close($ch);
        $j = json_decode((string)$resp, true) ?: [];
        $errors = 0;
        foreach (($j['items'] ?? []) as $it) { if (($it['index']['status'] ?? 200) >= 300) $errors++; }
        return ['ok' => count($docs) - $errors, 'errors' => $errors];
    }

    /** Execute a search query body against an index pattern. */
    public static function search(string $indexPattern, array $query): array
    {
        [$code, $body] = self::request('POST', $indexPattern . '/_search', $query);
        if ($code < 200 || $code >= 300) return ['hits' => [], 'total' => 0, 'error' => $body['error'] ?? "http_$code"];
        $hits = $body['hits']['hits'] ?? [];
        return [
            'total' => $body['hits']['total']['value'] ?? count($hits),
            'hits'  => array_map(fn($h) => $h['_source'] ?? [], $hits),
        ];
    }
}
