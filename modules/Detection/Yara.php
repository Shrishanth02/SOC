<?php
declare(strict_types=1);

namespace Spectranox\Modules\Detection;

/**
 * YARA-lite engine (Task 1, Detection Engine 3.0) — pure PHP, no libyara, so it
 * runs on shared hosting. Supports the practical subset of YARA used for
 * content detection:
 *
 *   strings:
 *     $a = "literal"            (text, modifiers: nocase ascii wide)
 *     $b = /regex/              (PCRE)
 *     $c = { 4D 5A 90 ?? }      (hex, with ?? wildcards)
 *   condition:
 *     any of them | all of them | N of them
 *     boolean combinations of $refs with and / or / not / parentheses
 *     (N of ($a,$b,...)) and grouped sets
 *
 * It does NOT implement offsets, file size, modules, or @/!/# operators — those
 * need a real binary scanner. For SOC content detection (webshells, malware
 * strings, LOLBin patterns, encoded payloads) this covers the high-value cases.
 */
final class Yara
{
    /** Parse a YARA rule into ['name','strings'=>[id=>spec],'condition']. */
    public static function parse(string $ruleText): array
    {
        $name = '';
        if (preg_match('/\brule\s+([A-Za-z_]\w*)/', $ruleText, $m)) $name = $m[1];

        $strings = [];
        if (preg_match('/strings\s*:(.*?)condition\s*:/is', $ruleText, $sm)) {
            $block = $sm[1];
            // Each "$id = value" runs until the next "$id =" or end of block —
            // works whether strings are newline-separated or on one line.
            if (preg_match_all('/(\$[A-Za-z0-9_]+)\s*=\s*(.+?)(?=\s+\$[A-Za-z0-9_]+\s*=|\s*\z)/s', $block, $mm, PREG_SET_ORDER)) {
                foreach ($mm as $row) {
                    $id  = trim($row[1]);
                    $def = trim($row[2]);
                    $strings[$id] = self::parseString($def);
                }
            }
        }

        $condition = 'any of them';
        if (preg_match('/condition\s*:(.*?)\}/is', $ruleText, $cm)) {
            $condition = trim(preg_replace('/\s+/', ' ', $cm[1]));
        }
        return ['name' => $name, 'strings' => $strings, 'condition' => $condition];
    }

    /** Parse one string definition into a matchable spec. */
    private static function parseString(string $def): array
    {
        $def = trim($def);
        // Regex string:  /pattern/inlineflags  [trailing keywords like nocase]
        if (preg_match('~^/(.*)/([a-z]*)\s*(.*)$~s', $def, $m)) {
            $mods = str_split($m[2] ?: '');
            foreach (preg_split('/\s+/', strtolower(trim((string)($m[3] ?? '')))) as $kw) {
                if (in_array($kw, ['nocase', 'i'], true)) $mods[] = 'i';
                elseif ($kw === 'wide') $mods[] = 'wide';
            }
            return ['type' => 'regex', 'pattern' => $m[1], 'mods' => array_values(array_unique($mods))];
        }
        // Hex string:  { 4D 5A ?? 90 }
        if (preg_match('/^\{(.+)\}/s', $def, $m)) {
            $hex = strtolower(preg_replace('/\s+/', '', $m[1]));
            $re = '';
            for ($i = 0; $i < strlen($hex); $i += 2) {
                $byte = substr($hex, $i, 2);
                $re .= ($byte === '??') ? '.' : '\x' . $byte;
            }
            return ['type' => 'hex', 'pattern' => $re, 'mods' => []];
        }
        // Text string:  "literal" modifiers
        $mods = [];
        if (preg_match('/^"(.*)"\s*(.*)$/s', $def, $m)) {
            $lit  = stripcslashes($m[1]);
            $mods = array_values(array_filter(array_map('trim', explode(' ', strtolower($m[2])))));
            return ['type' => 'text', 'pattern' => $lit, 'mods' => $mods];
        }
        return ['type' => 'text', 'pattern' => $def, 'mods' => []];
    }

    /** Which string ids match the haystack. */
    public static function matchedStrings(array $parsed, string $hay): array
    {
        $hit = [];
        foreach ($parsed['strings'] as $id => $s) {
            if (self::oneMatches($s, $hay)) $hit[] = $id;
        }
        return $hit;
    }

    private static function oneMatches(array $s, string $hay): bool
    {
        $mods = $s['mods'] ?? [];
        if ($s['type'] === 'text') {
            $needle = $s['pattern'];
            if (in_array('wide', $mods, true)) { // crude wide: also try interleaved nulls
                $wide = '';
                foreach (str_split($needle) as $ch) $wide .= $ch . "\0";
                if (strpos($hay, $wide) !== false) return true;
            }
            if (in_array('nocase', $mods, true)) return stripos($hay, $needle) !== false;
            return strpos($hay, $needle) !== false;
        }
        if ($s['type'] === 'regex') {
            $flags = 's' . (in_array('i', $mods, true) || in_array('nocase', $mods, true) ? 'i' : '');
            return @preg_match('~' . str_replace('~', '\~', $s['pattern']) . '~' . $flags, $hay) === 1;
        }
        if ($s['type'] === 'hex') {
            return @preg_match('~' . $s['pattern'] . '~s', $hay) === 1;
        }
        return false;
    }

    /** Evaluate the rule's condition given the set of matched string ids. */
    public static function evaluate(array $parsed, array $matched): bool
    {
        $cond = strtolower(trim($parsed['condition']));
        $allIds = array_keys($parsed['strings']);
        $matched = array_map('strtolower', $matched);
        $allIds  = array_map('strtolower', $allIds);
        $nTotal  = count($allIds);
        $nHit    = count(array_intersect($allIds, $matched));

        // Quantifier shortcuts.
        if ($cond === 'any of them')  return $nHit >= 1;
        if ($cond === 'all of them')  return $nTotal > 0 && $nHit === $nTotal;
        if (preg_match('/^(\d+)\s+of\s+them$/', $cond, $m)) return $nHit >= (int)$m[1];

        // "N of ($a,$b,...)" group quantifier.
        $cond = preg_replace_callback('/(\d+|any|all)\s+of\s*\(([^)]*)\)/', function ($m) use ($matched) {
            $ids = array_filter(array_map('trim', explode(',', strtolower($m[2]))));
            $hit = count(array_intersect($ids, $matched));
            $need = $m[1] === 'any' ? 1 : ($m[1] === 'all' ? count($ids) : (int)$m[1]);
            return $hit >= $need ? '1' : '0';
        }, $cond);

        // Replace $ids with 1/0, then evaluate the boolean expression safely.
        $cond = preg_replace_callback('/\$[a-z0-9_]+/', fn($m) => in_array($m[0], $matched, true) ? '1' : '0', $cond);
        return self::boolEval($cond);
    }

    /**
     * Tiny safe boolean evaluator: supports 1/0/true/false, and, or, not,
     * parentheses. Recursive-descent with by-reference closures (correct
     * precedence: or < and < not < atom). Never uses eval().
     */
    private static function boolEval(string $expr): bool
    {
        $expr = strtolower($expr);
        $tokens = preg_split('/\s+|(\(|\))/', $expr, -1, PREG_SPLIT_NO_EMPTY | PREG_SPLIT_DELIM_CAPTURE);
        $tokens = array_values(array_filter($tokens, fn($t) => trim($t) !== ''));
        $i = 0;

        $parseOr = null; $parseAnd = null; $parseUnary = null; $parseAtom = null;

        $parseAtom = function () use (&$i, &$tokens, &$parseOr) {
            $t = $tokens[$i] ?? null; $i++;
            if ($t === '(') { $v = $parseOr(); if (($tokens[$i] ?? '') === ')') $i++; return $v; }
            return ($t === '1' || $t === 'true');           // unknown -> false (fail closed)
        };
        $parseUnary = function () use (&$i, &$tokens, &$parseUnary, &$parseAtom) {
            if (($tokens[$i] ?? '') === 'not') { $i++; return !$parseUnary(); }
            return $parseAtom();
        };
        $parseAnd = function () use (&$i, &$tokens, &$parseUnary) {
            $v = $parseUnary();
            while (($tokens[$i] ?? '') === 'and') { $i++; $r = $parseUnary(); $v = $v && $r; }
            return $v;
        };
        $parseOr = function () use (&$i, &$tokens, &$parseAnd) {
            $v = $parseAnd();
            while (($tokens[$i] ?? '') === 'or') { $i++; $r = $parseAnd(); $v = $v || $r; }
            return $v;
        };
        try { return (bool)$parseOr(); } catch (\Throwable $e) { return false; }
    }

    /** Full match: returns true if the rule fires against the haystack. */
    public static function fires(array $parsed, string $hay): bool
    {
        if (!$parsed['strings']) return false;
        $matched = self::matchedStrings($parsed, $hay);
        if (!$matched) return false;
        return self::evaluate($parsed, $matched);
    }

    /** Extract meta key="value" pairs from a rule's meta: block. */
    public static function metaOf(string $ruleText): array
    {
        $meta = [];
        if (preg_match('/meta\s*:(.*?)strings\s*:/is', $ruleText, $m)
            && preg_match_all('/([a-z_]+)\s*=\s*"([^"]*)"/i', $m[1], $mm, PREG_SET_ORDER)) {
            foreach ($mm as $kv) $meta[strtolower($kv[1])] = $kv[2];
        }
        return $meta;
    }

    /** Split a .yar file into individual rule blocks (brace-depth aware → hex strings are safe). */
    public static function splitRules(string $text): array
    {
        $rules = []; $len = strlen($text); $i = 0;
        while (preg_match('/\brule\s+[A-Za-z_]\w*[^{]*\{/', $text, $m, PREG_OFFSET_CAPTURE, $i)) {
            $start = $m[0][1];
            $j = $start + strlen($m[0][0]) - 1;   // at the opening brace
            $depth = 0;
            for (; $j < $len; $j++) {
                if ($text[$j] === '{') $depth++;
                elseif ($text[$j] === '}') { $depth--; if ($depth === 0) { $j++; break; } }
            }
            $rules[] = substr($text, $start, $j - $start);
            $i = $j;
        }
        return $rules;
    }

    /** Import .yar files from a directory into the yara_rules table (idempotent by name). */
    public static function importDir(string $dir, ?string $tenantId = null): int
    {
        if (!is_dir($dir)) return 0;
        $n = 0;
        foreach (glob($dir . '/*.yar') as $file) {
            foreach (self::splitRules((string) file_get_contents($file)) as $ruleText) {
                $parsed = self::parse($ruleText);
                if ($parsed['name'] === '' || empty($parsed['strings'])) continue;
                $meta = self::metaOf($ruleText);
                $sev = strtoupper($meta['severity'] ?? 'HIGH');
                if (!in_array($sev, ['INFO','LOW','MEDIUM','HIGH','CRITICAL'], true)) $sev = 'HIGH';
                $exists = \Spectranox\Core\DB::value(
                    "SELECT id FROM yara_rules WHERE name = :n AND (tenant_id <=> :t)",
                    ['n' => $parsed['name'], 't' => $tenantId]
                );
                $row = [
                    'name'            => $parsed['name'],
                    'description'     => $meta['description'] ?? null,
                    'rule_text'       => $ruleText,
                    'severity'        => $sev,
                    'mitre_technique' => $meta['mitre'] ?? null,
                    'category'        => $meta['category'] ?? null,
                ];
                if ($exists) {
                    \Spectranox\Core\DB::update('yara_rules', $row + ['updated_at' => date('Y-m-d H:i:s')], ['id' => $exists]);
                } else {
                    \Spectranox\Core\DB::insert('yara_rules', $row + [
                        'id' => \Spectranox\Core\Ulid::generate(),
                        'tenant_id' => $tenantId, 'author' => 'Spectranox', 'source' => 'builtin', 'status' => 'production',
                    ]);
                }
                $n++;
            }
        }
        return $n;
    }
}
