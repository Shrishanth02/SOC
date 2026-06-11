<?php
declare(strict_types=1);

namespace Spectranox\Core;

/**
 * Secret detection. Scans text for hardcoded credentials (API keys, private
 * keys, tokens, password literals). Pure and unit-tested; used by the CLI
 * `security_scan` to gate commits/CI and by ad-hoc review.
 */
final class SecretScanner
{
    /** name => regex (case-sensitive unless noted) */
    private const PATTERNS = [
        'aws_access_key_id'  => '/\bAKIA[0-9A-Z]{16}\b/',
        'aws_secret_key'     => '/\baws_secret_access_key\s*[=:]\s*["\']?[A-Za-z0-9\/+]{40}["\']?/i',
        'private_key_block'  => '/-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/',
        'slack_token'        => '/\bxox[baprs]-[0-9A-Za-z-]{10,}\b/',
        'google_api_key'     => '/\bAIza[0-9A-Za-z\-_]{35}\b/',
        'github_token'       => '/\bgh[pousr]_[0-9A-Za-z]{36,}\b/',
        'jwt'                => '/\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b/',
        'generic_secret'     => '/\b(?:api[_-]?key|secret|token|passwd|password)\s*[=:]\s*["\'][^"\'\s]{12,}["\']/i',
    ];

    /** Placeholder values that are not real secrets (reduce false positives). */
    private const ALLOW = ['changeme', 'example', 'your-', 'xxxx', 'placeholder', 'redacted', 'dummy', 'test', '<', '${'];

    /**
     * Scan content; returns findings with the matched type and 1-based line.
     * @return array<int,array{type:string,line:int,match:string}>
     */
    public static function scan(string $content): array
    {
        $lines = preg_split('/\r?\n/', $content);
        $findings = [];
        foreach ($lines as $i => $line) {
            foreach (self::PATTERNS as $type => $re) {
                if (preg_match($re, $line, $m)) {
                    $hit = $m[0];
                    if (self::looksLikePlaceholder($line)) continue;
                    $findings[] = ['type' => $type, 'line' => $i + 1, 'match' => self::mask($hit)];
                }
            }
        }
        return $findings;
    }

    public static function looksLikePlaceholder(string $line): bool
    {
        $l = strtolower($line);
        foreach (self::ALLOW as $a) if (str_contains($l, $a)) return true;
        return false;
    }

    /** Mask the middle of a detected secret so the report itself isn't a leak. */
    private static function mask(string $s): string
    {
        $len = strlen($s);
        if ($len <= 12) return substr($s, 0, 3) . str_repeat('*', max(0, $len - 3));
        return substr($s, 0, 6) . '…' . substr($s, -4);
    }
}
