<?php
declare(strict_types=1);

namespace Spectranox\Modules\Intel;

use Spectranox\Core\DB;

/**
 * IOC aging maintenance (worker job). Recomputes each enabled IOC's score from
 * its (decaying) confidence, stored provider reputation, and local hit count,
 * then retires indicators whose score falls below the threshold or whose
 * `expires_at` has passed. Keeps the IOC set fresh without manual curation.
 */
final class Aging
{
    /** @return array{scored:int, retired:int} */
    public static function run(int $limit = 5000): array
    {
        $rows = DB::all(
            "SELECT id, confidence, hit_count, first_seen, created_at, reputation, expires_at, enabled
               FROM iocs WHERE enabled = 1 ORDER BY last_enriched_at IS NULL DESC, id DESC LIMIT :l",
            ['l' => $limit]
        );
        $scored = 0; $retired = 0;
        foreach ($rows as $r) {
            $verdicts = self::verdictsFromReputation($r['reputation'] ?? null);
            $ageDays = IocScoring::ageDays($r['first_seen'] ?? $r['created_at'] ?? null);
            $score = IocScoring::compositeScore((float)$r['confidence'], $verdicts, (int)$r['hit_count'], $ageDays);

            $expired = !empty($r['expires_at']) && strtotime((string)$r['expires_at']) < time();
            $retire = $expired || IocScoring::shouldRetire($score);

            DB::run(
                "UPDATE iocs SET score = :s, aged = :a, enabled = :e WHERE id = :i",
                ['s' => $score, 'a' => $retire ? 1 : 0, 'e' => $retire ? 0 : 1, 'i' => $r['id']]
            );
            $scored++;
            if ($retire) $retired++;
        }
        return ['scored' => $scored, 'retired' => $retired];
    }

    /** @return array<int,bool> */
    private static function verdictsFromReputation($json): array
    {
        $rep = json_decode((string)($json ?? '{}'), true) ?: [];
        $out = [];
        foreach ($rep as $providerResult) {
            if (is_array($providerResult)) $out[] = !empty($providerResult['malicious']);
        }
        return $out;
    }
}
