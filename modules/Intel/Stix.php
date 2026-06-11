<?php
declare(strict_types=1);

namespace Spectranox\Modules\Intel;

/**
 * STIX 2.x indicator parser. Extracts IOCs from STIX bundles / object lists by
 * parsing `indicator` objects' STIX patterns. Pure (no I/O) so it is shared by
 * the file feed runner and the TAXII client, and is unit-testable.
 */
final class Stix
{
    /**
     * @param array $bundle a STIX bundle (`objects`) or a list of STIX objects
     * @return array<int,array{kind:string,value:string,confidence:int,severity:string,context:?string,tags:array}>
     */
    public static function extractIocs(array $bundle): array
    {
        $objects = $bundle['objects'] ?? (array_is_list($bundle) ? $bundle : []);
        $iocs = [];
        foreach ($objects as $o) {
            if (!is_array($o) || ($o['type'] ?? '') !== 'indicator') continue;
            $confidence = isset($o['confidence']) ? (int)$o['confidence'] : 75;
            $labels = $o['labels'] ?? $o['indicator_types'] ?? [];
            $severity = self::severityFromLabels((array)$labels);
            foreach (self::parsePattern((string)($o['pattern'] ?? '')) as [$kind, $value]) {
                $iocs[] = [
                    'kind' => $kind, 'value' => $value,
                    'confidence' => max(1, min(100, $confidence)),
                    'severity' => $severity,
                    'context' => $o['name'] ?? ($o['description'] ?? null),
                    'tags' => array_values((array)$labels),
                ];
            }
        }
        return $iocs;
    }

    /**
     * Parse a STIX pattern into [kind,value] pairs. Handles the common
     * comparison expressions and ANDs/ORs (e.g.
     *   [ipv4-addr:value = '1.2.3.4']
     *   [domain-name:value = 'evil.com' OR url:value = 'http://x']
     *   [file:hashes.'SHA-256' = 'abcd...']
     * @return array<int,array{0:string,1:string}>
     */
    public static function parsePattern(string $pattern): array
    {
        $out = [];
        if ($pattern === '') return $out;
        // Match <objectpath> = '<value>' comparisons.
        if (preg_match_all("/([a-z0-9_\-]+:[a-z0-9_.'\\-]+)\s*=\s*'([^']+)'/i", $pattern, $m, PREG_SET_ORDER)) {
            foreach ($m as $pair) {
                $kind = self::kindFromPath(strtolower($pair[1]));
                if ($kind !== null) $out[] = [$kind, $pair[2]];
            }
        }
        return $out;
    }

    private static function kindFromPath(string $path): ?string
    {
        if (str_starts_with($path, 'ipv4-addr:value') || str_starts_with($path, 'ipv6-addr:value')) return 'ip';
        if (str_starts_with($path, 'domain-name:value')) return 'domain';
        if (str_starts_with($path, 'url:value')) return 'url';
        if (str_starts_with($path, 'email-addr:value')) return 'email';
        if (str_contains($path, "hashes.'sha-256'") || str_contains($path, 'hashes.sha256')) return 'sha256';
        if (str_contains($path, "hashes.'sha-1'") || str_contains($path, 'hashes.sha1')) return 'sha1';
        if (str_contains($path, "hashes.'md5'") || str_contains($path, 'hashes.md5')) return 'md5';
        if (str_starts_with($path, 'file:name')) return 'filename';
        return null;
    }

    private static function severityFromLabels(array $labels): string
    {
        $joined = strtolower(implode(' ', array_map('strval', $labels)));
        if (str_contains($joined, 'malicious') || str_contains($joined, 'malware')) return 'HIGH';
        if (str_contains($joined, 'anomalous') || str_contains($joined, 'suspicious')) return 'MEDIUM';
        return 'MEDIUM';
    }
}
