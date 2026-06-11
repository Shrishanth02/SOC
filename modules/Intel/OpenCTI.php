<?php
declare(strict_types=1);

namespace Spectranox\Modules\Intel;

use Spectranox\Core\Logger;

/**
 * OpenCTI GraphQL client. Pulls indicators and maps their STIX patterns to
 * IOCs (reusing the shared STIX parser). Config (per feed): url (OpenCTI base),
 * apikey, first (page size).
 */
final class OpenCTI
{
    /** @return array<int,array> IOCs */
    public static function pull(array $config): array
    {
        $base = rtrim((string)($config['url'] ?? ''), '/');
        $key  = (string)($config['apikey'] ?? '');
        if ($base === '' || $key === '') return [];

        $first = (int)($config['first'] ?? 200);
        $gql = [
            'query' => 'query Indicators($first:Int){ indicators(first:$first, orderBy: created_at, orderMode: desc){ edges{ node{ pattern pattern_type x_opencti_score confidence name indicator_types } } } }',
            'variables' => ['first' => $first],
        ];

        $ch = curl_init("$base/graphql");
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 30, CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => json_encode($gql),
            CURLOPT_SSL_VERIFYPEER => ($config['verify_tls'] ?? true),
            CURLOPT_HTTPHEADER => [
                'Authorization: Bearer ' . $key, 'Content-Type: application/json',
            ],
        ]);
        $body = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($body === false || $code !== 200) { Logger::warn('opencti_failed', ['code' => $code]); return []; }

        $j = json_decode((string)$body, true);
        $edges = $j['data']['indicators']['edges'] ?? [];
        $iocs = [];
        foreach ($edges as $edge) {
            $node = $edge['node'] ?? [];
            if (($node['pattern_type'] ?? 'stix') !== 'stix') continue;
            $confidence = (int)($node['x_opencti_score'] ?? $node['confidence'] ?? 75);
            foreach (Stix::parsePattern((string)($node['pattern'] ?? '')) as [$kind, $value]) {
                $iocs[] = [
                    'kind' => $kind, 'value' => $value,
                    'confidence' => max(1, min(100, $confidence)), 'severity' => 'HIGH',
                    'context' => $node['name'] ?? null,
                    'tags' => array_values((array)($node['indicator_types'] ?? [])),
                ];
            }
        }
        return $iocs;
    }
}
