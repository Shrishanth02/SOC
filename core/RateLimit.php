<?php
declare(strict_types=1);

namespace Spectranox\Core;

/**
 * Token-bucket-ish rate limiter backed by MySQL (always available).
 * For higher throughput, swap the storage to Redis (driver in env).
 */
final class RateLimit
{
    /**
     * @return array{allowed:bool, remaining:int, reset_in:int}
     */
    public static function hit(string $bucket, int $max, int $windowSeconds): array
    {
        $key = substr(hash('sha256', $bucket), 0, 64);
        $now = time();
        $windowEnd = $now + $windowSeconds;

        // Each placeholder must be unique with emulation off (PDO::ATTR_EMULATE_PREPARES=false).
        DB::run("INSERT INTO rate_limits (bucket_key, hits, window_end)
                 VALUES (:k, 1, :we1)
                 ON DUPLICATE KEY UPDATE
                    hits       = IF(window_end < :now1, 1, hits + 1),
                    window_end = IF(window_end < :now2, :we2, window_end)",
            ['k' => $key, 'we1' => $windowEnd, 'we2' => $windowEnd, 'now1' => $now, 'now2' => $now]);

        $row = DB::first("SELECT hits, window_end FROM rate_limits WHERE bucket_key = :k", ['k' => $key]);
        $hits = (int)$row['hits'];
        $resetIn = max(0, (int)$row['window_end'] - $now);

        return [
            'allowed'   => $hits <= $max,
            'remaining' => max(0, $max - $hits),
            'reset_in'  => $resetIn,
        ];
    }

    public static function gc(): void
    {
        DB::run("DELETE FROM rate_limits WHERE window_end < :t", ['t' => time() - 3600]);
    }
}
