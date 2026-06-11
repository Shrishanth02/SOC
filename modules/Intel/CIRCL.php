<?php
declare(strict_types=1);

namespace Spectranox\Modules\Intel;

use Spectranox\Core\Logger;

/**
 * CIRCL hashlookup — checks file hashes against CIRCL's database of known
 * files (NSRL + others). A hash that is "known" (present) is typically benign
 * software; absence is not malicious on its own but removes a benign signal.
 * No API key required.
 */
final class CIRCL
{
    /** @return array|null { known, source, filename } for md5/sha1/sha256 */
    public static function hashLookup(string $hash): ?array
    {
        $hash = strtolower(trim($hash));
        $algo = match (true) {
            (bool)preg_match('/^[a-f0-9]{32}$/', $hash) => 'md5',
            (bool)preg_match('/^[a-f0-9]{40}$/', $hash) => 'sha1',
            (bool)preg_match('/^[a-f0-9]{64}$/', $hash) => 'sha256',
            default => null,
        };
        if ($algo === null) return null;

        $url = "https://hashlookup.circl.lu/lookup/$algo/$hash";
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 8,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_HTTPHEADER => ['Accept: application/json'],
            CURLOPT_USERAGENT => 'Spectranox-Intel/1.0',
        ]);
        $body = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($code === 404) return ['known' => false, 'source' => 'CIRCL hashlookup', 'filename' => null];
        if ($body === false || $code !== 200) { Logger::warn('circl_failed', ['code' => $code]); return null; }

        $j = json_decode((string)$body, true);
        if (!is_array($j)) return null;
        return [
            'known'    => true,
            'source'   => $j['source'] ?? 'CIRCL hashlookup',
            'filename' => $j['FileName'] ?? ($j['filename'] ?? null),
            // A known-benign file is a *negative* malicious signal.
            'malicious' => false,
        ];
    }
}
