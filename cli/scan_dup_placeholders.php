<?php
/**
 * Static scanner: detects SQL strings with duplicate :name placeholders,
 * which PDO refuses when ATTR_EMULATE_PREPARES=false.
 */
declare(strict_types=1);

$root = dirname(__DIR__);
$bad  = [];

$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, RecursiveDirectoryIterator::SKIP_DOTS));
foreach ($it as $f) {
    if (!preg_match('/\.php$/', $f->getFilename())) continue;
    $p = $f->getPathname();
    if (str_contains($p, DIRECTORY_SEPARATOR . 'storage' . DIRECTORY_SEPARATOR)) continue;
    if (str_contains($p, DIRECTORY_SEPARATOR . 'cli' . DIRECTORY_SEPARATOR . 'scan_dup_placeholders.php')) continue;

    $code = file_get_contents($p);
    if ($code === false) continue;

    // Match double-quoted strings (no escapes — sufficient for our SQL strings).
    if (!preg_match_all('/"([^"\\\\]*)"/s', $code, $matches)) continue;

    foreach ($matches[1] as $str) {
        if (strlen($str) < 30) continue;
        if (!preg_match('/\b(SELECT|INSERT|UPDATE|DELETE|REPLACE)\s/i', $str)) continue;

        // Real placeholders: `:name` not preceded by another `:` or word char
        if (!preg_match_all('/(?<![:\w]):([a-z_][a-z0-9_]{0,40})\b/i', $str, $pm)) continue;

        $counts = array_count_values($pm[1]);
        $dups   = array_filter($counts, fn($c) => $c > 1);
        if ($dups) {
            $snippet = preg_replace('/\s+/', ' ', substr($str, 0, 100));
            $bad[] = sprintf("%s\n    dup: %s\n    sql: %s...\n",
                str_replace($root, '.', $p),
                json_encode($dups, JSON_UNESCAPED_SLASHES),
                $snippet
            );
        }
    }
}

if (!$bad) {
    echo "CLEAN: no duplicate placeholders.\n";
    exit(0);
}
echo "FOUND " . count($bad) . " duplicate-placeholder bugs:\n\n";
echo implode("\n", array_unique($bad));
exit(1);
