<?php
declare(strict_types=1);

namespace Spectranox\Core;

/**
 * Lightweight Sigma-compatible rule parser + evaluator.
 *
 * Supports a useful subset of the official Sigma spec:
 *   - logsource (category, product, service) filter
 *   - detection blocks with selection groups
 *   - condition: any of <id>, all of <id>, <id> and/or <id>, not <id>, *
 *   - field modifiers: |contains, |startswith, |endswith, |re, |i, |all
 *   - lists and dicts under selection blocks
 *   - * wildcards in string values
 *
 * Rules are loaded from YAML files (we ship a minimal YAML parser to
 * avoid external deps).
 */
final class Sigma
{
    public static function parseYaml(string $yaml): array
    {
        return MiniYaml::parse($yaml);
    }

    /** Compile a Sigma rule to an evaluator function. */
    public static function compile(array $rule): callable
    {
        $detection = $rule['detection'] ?? [];
        $condition = (string)($detection['condition'] ?? '*');
        unset($detection['condition'], $detection['timeframe']);

        $selectors = [];
        foreach ($detection as $id => $body) {
            $selectors[$id] = self::buildSelector($body);
        }

        return function (array $event) use ($selectors, $condition): bool {
            $matched = [];
            foreach ($selectors as $id => $fn) $matched[$id] = $fn($event);
            return self::evalCondition($condition, $matched);
        };
    }

    public static function logsourceMatches(array $rule, array $event): bool
    {
        $ls = $rule['logsource'] ?? [];
        if (!$ls) return true;
        foreach (['category', 'product', 'service'] as $k) {
            if (!empty($ls[$k]) && strtolower((string)($event[$k] ?? '')) !== strtolower((string)$ls[$k])) {
                return false;
            }
        }
        return true;
    }

    private static function buildSelector(mixed $body): callable
    {
        if (is_array($body) && array_is_list($body)) {
            // list of dicts / strings — match if any item matches
            $sub = array_map([self::class, 'buildSelector'], $body);
            return function (array $e) use ($sub): bool {
                foreach ($sub as $fn) if ($fn($e)) return true;
                return false;
            };
        }
        if (!is_array($body)) {
            $needle = (string)$body;
            return fn(array $e) => self::haystackContains($e, $needle);
        }
        // dict of field => value(s), all must match
        return function (array $e) use ($body): bool {
            foreach ($body as $field => $val) {
                if (!self::fieldMatches($e, $field, $val)) return false;
            }
            return true;
        };
    }

    private static function haystackContains(array $event, string $needle): bool
    {
        // Don't escape slashes — otherwise needles containing "/" (paths, URLs,
        // CIDRs like 0.0.0.0/0, GCP roles like roles/owner) never match.
        $hay = json_encode($event, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        return $hay !== false && stripos($hay, $needle) !== false;
    }

    private static function fieldMatches(array $event, string $field, mixed $val): bool
    {
        $modifiers = [];
        if (str_contains($field, '|')) {
            $parts = explode('|', $field);
            $field = array_shift($parts);
            $modifiers = $parts;
        }
        $values = (array)$val;

        $candidates = [];
        $candidates[] = self::extractField($event, $field);
        if (isset($event['raw']) && is_array($event['raw'])) {
            $candidates[] = self::extractField($event['raw'], $field);
        }
        if (isset($event['raw']) && is_string($event['raw'])) {
            $decoded = json_decode($event['raw'], true);
            if (is_array($decoded)) $candidates[] = self::extractField($decoded, $field);
        }
        $candidates = array_filter($candidates, fn($v) => $v !== null);

        $hits = 0;
        foreach ($values as $v) {
            foreach ($candidates as $c) {
                if (self::valueMatches((string)$c, (string)$v, $modifiers)) { $hits++; break; }
            }
        }
        if (in_array('all', $modifiers, true)) return $hits === count($values);
        return $hits > 0;
    }

    private static function extractField(array $event, string $field): mixed
    {
        if (array_key_exists($field, $event)) return $event[$field];
        // dotted paths
        $parts = explode('.', $field);
        $cur = $event;
        foreach ($parts as $p) {
            if (!is_array($cur) || !array_key_exists($p, $cur)) return null;
            $cur = $cur[$p];
        }
        return $cur;
    }

    private static function valueMatches(string $haystack, string $needle, array $modifiers): bool
    {
        $ci = in_array('i', $modifiers, true) || true;  // case-insensitive default
        $h = $ci ? mb_strtolower($haystack) : $haystack;
        $n = $ci ? mb_strtolower($needle)  : $needle;

        if (in_array('re', $modifiers, true)) {
            return @preg_match('#' . $needle . '#i', $haystack) === 1;
        }
        if (in_array('startswith', $modifiers, true)) return str_starts_with($h, $n);
        if (in_array('endswith', $modifiers, true))   return str_ends_with($h, $n);
        if (in_array('contains', $modifiers, true))   return str_contains($h, $n);

        // wildcard support
        if (str_contains($n, '*')) {
            $pattern = '/^' . str_replace('\*', '.*', preg_quote($n, '/')) . '$/i';
            return (bool)preg_match($pattern, $h);
        }
        return $h === $n;
    }

    private static function evalCondition(string $condition, array $matched): bool
    {
        $cond = trim($condition);
        if ($cond === '' || $cond === '*') return (bool)array_sum(array_map('intval', $matched));

        // Quantified selection: "<N|any|all> of <them|selection*>".
        // N is the minimum number of matching selections (Sigma standard;
        // "1 of them" == "any of them"). Covers any/all/numeric in one path.
        if (preg_match('/^(\d+|any|all) of (\w+\*?|them)$/i', $cond, $m)) {
            $quant = strtolower($m[1]);
            $key   = $m[2];
            if ($key === 'them') {
                $flags = array_values($matched);
            } else {
                $prefix = rtrim($key, '*');
                $flags = [];
                foreach ($matched as $k => $v) if (str_starts_with($k, $prefix)) $flags[] = $v;
            }
            $trueCount = count(array_filter($flags));
            if ($quant === 'all') return $flags !== [] && $trueCount === count($flags);
            if ($quant === 'any') return $trueCount >= 1;
            return $trueCount >= max(1, (int)$quant);
        }

        // Tokenize a boolean expression of identifiers + and/or/not + parens,
        // then evaluate without eval() via recursive-descent.
        $raw = preg_split('/(\s+|\(|\))/', $cond, -1, PREG_SPLIT_NO_EMPTY | PREG_SPLIT_DELIM_CAPTURE);
        $tokens = [];
        foreach ($raw as $t) {
            $t = trim($t);
            if ($t === '') continue;
            $lc = strtolower($t);
            if ($lc === 'and')      $tokens[] = ['op', '&&'];
            elseif ($lc === 'or')   $tokens[] = ['op', '||'];
            elseif ($lc === 'not')  $tokens[] = ['op', '!'];
            elseif ($t === '(')     $tokens[] = ['lp', '('];
            elseif ($t === ')')     $tokens[] = ['rp', ')'];
            else                    $tokens[] = ['val', !empty($matched[$t])];
        }
        if (!$tokens) return false;
        $pos = 0;
        try {
            $result = self::parseOr($tokens, $pos);
            if ($pos !== count($tokens)) return false; // trailing garbage
            return (bool)$result;
        } catch (\Throwable $e) {
            return false;
        }
    }

    /** expr := orExpr ; orExpr := andExpr ('||' andExpr)* */
    private static function parseOr(array $tokens, int &$pos): bool
    {
        $left = self::parseAnd($tokens, $pos);
        while ($pos < count($tokens) && $tokens[$pos] === ['op', '||']) {
            $pos++;
            $right = self::parseAnd($tokens, $pos);
            $left = $left || $right;
        }
        return $left;
    }

    /** andExpr := notExpr ('&&' notExpr)* */
    private static function parseAnd(array $tokens, int &$pos): bool
    {
        $left = self::parseNot($tokens, $pos);
        while ($pos < count($tokens) && $tokens[$pos] === ['op', '&&']) {
            $pos++;
            $right = self::parseNot($tokens, $pos);
            $left = $left && $right;
        }
        return $left;
    }

    /** notExpr := '!' notExpr | atom */
    private static function parseNot(array $tokens, int &$pos): bool
    {
        if ($pos < count($tokens) && $tokens[$pos] === ['op', '!']) {
            $pos++;
            return !self::parseNot($tokens, $pos);
        }
        return self::parseAtom($tokens, $pos);
    }

    /** atom := boolean | '(' orExpr ')' */
    private static function parseAtom(array $tokens, int &$pos): bool
    {
        if ($pos >= count($tokens)) throw new \RuntimeException('unexpected_eof');
        $tok = $tokens[$pos];
        if ($tok[0] === 'lp') {
            $pos++;
            $v = self::parseOr($tokens, $pos);
            if ($pos >= count($tokens) || $tokens[$pos][0] !== 'rp') {
                throw new \RuntimeException('expected_rparen');
            }
            $pos++;
            return $v;
        }
        if ($tok[0] === 'val') { $pos++; return (bool)$tok[1]; }
        throw new \RuntimeException('unexpected_token');
    }
}

/** Minimal YAML parser — supports the structures Sigma rules need. */
final class MiniYaml
{
    public static function parse(string $yaml): array
    {
        $lines = preg_split('/\r?\n/', $yaml);
        $i = 0;
        return self::parseBlock($lines, $i, 0);
    }

    private static function parseBlock(array &$lines, int &$i, int $indent): array
    {
        $out = [];
        $isList = null;
        while ($i < count($lines)) {
            $raw = $lines[$i];
            if (trim($raw) === '' || str_starts_with(ltrim($raw), '#')) { $i++; continue; }
            $cur = strlen($raw) - strlen(ltrim($raw, ' '));
            if ($cur < $indent) return $out;
            if ($cur > $indent) { $i++; continue; }

            $line = trim($raw);

            if (str_starts_with($line, '- ')) {
                $isList = true;
                $val = substr($line, 2);
                if ($val === '') {
                    $i++;
                    $out[] = self::parseBlock($lines, $i, $indent + 2);
                } elseif (str_contains($val, ':') && !str_starts_with($val, '"')) {
                    // inline dict element start
                    [$k, $v] = self::splitKv($val);
                    $i++;
                    if ($v === '') {
                        $sub = self::parseBlock($lines, $i, $indent + 2);
                        $out[] = [$k => $sub];
                    } else {
                        $sub = [$k => self::scalar($v)];
                        while ($i < count($lines)) {
                            $next = $lines[$i];
                            if (trim($next) === '') { $i++; continue; }
                            $ni = strlen($next) - strlen(ltrim($next, ' '));
                            if ($ni <= $indent) break;
                            [$nk, $nv] = self::splitKv(trim($next));
                            $sub[$nk] = ($nv === '') ? self::parseBlock($lines, $iAfter = (function () use (&$i) { return ++$i; })(), $indent + 2) : self::scalar($nv);
                            $i++;
                        }
                        $out[] = $sub;
                    }
                } else {
                    $out[] = self::scalar($val);
                    $i++;
                }
                continue;
            }

            // key: value
            [$k, $v] = self::splitKv($line);
            $i++;
            if ($v === '') {
                // peek for nested
                $j = $i;
                while ($j < count($lines) && trim($lines[$j]) === '') $j++;
                if ($j < count($lines) && (strlen($lines[$j]) - strlen(ltrim($lines[$j], ' '))) > $indent) {
                    $out[$k] = self::parseBlock($lines, $i, $indent + 2);
                } else {
                    $out[$k] = null;
                }
            } else {
                $out[$k] = self::scalar($v);
            }
        }
        return $out;
    }

    private static function splitKv(string $line): array
    {
        $pos = strpos($line, ':');
        if ($pos === false) return [$line, ''];
        return [trim(substr($line, 0, $pos)), trim(substr($line, $pos + 1))];
    }

    private static function scalar(string $v): mixed
    {
        $v = trim($v);
        if ($v === '' || $v === '~' || strtolower($v) === 'null') return null;
        if (strtolower($v) === 'true')  return true;
        if (strtolower($v) === 'false') return false;
        if (preg_match('/^-?\d+$/', $v))   return (int)$v;
        if (preg_match('/^-?\d+\.\d+$/', $v)) return (float)$v;
        if (str_starts_with($v, '"') && str_ends_with($v, '"')) return stripcslashes(substr($v, 1, -1));
        if (str_starts_with($v, "'") && str_ends_with($v, "'")) return substr($v, 1, -1);
        if (str_starts_with($v, '[') && str_ends_with($v, ']')) {
            $inner = substr($v, 1, -1);
            $items = $inner === '' ? [] : array_map('trim', preg_split('/,(?![^\[\]]*\])/', $inner));
            return array_map([self::class, 'scalar'], $items);
        }
        return $v;
    }
}
