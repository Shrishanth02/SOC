<?php
declare(strict_types=1);

namespace Spectranox\Modules\Detection;

use Spectranox\Core\{DB, Ulid, Audit};

/**
 * Kill-chain / ATT&CK-chain correlation + attack-story generation.
 *
 * Where `Correlation` matches multi-stage patterns over raw *events*, this
 * engine correlates *alerts* that share an entity into ordered ATT&CK chains
 * (e.g. Credential Access → Lateral Movement → Persistence) and emits a
 * human-readable "attack story" into `attack_chains`. The story is the
 * real-time narrative a SOC analyst reads instead of N disconnected alerts.
 */
final class KillChain
{
    /** ATT&CK tactics in kill-chain order (index = phase). */
    public const TACTIC_ORDER = [
        'Reconnaissance' => 0, 'Resource Development' => 1, 'Initial Access' => 2,
        'Execution' => 3, 'Persistence' => 4, 'Privilege Escalation' => 5,
        'Defense Evasion' => 6, 'Credential Access' => 7, 'Discovery' => 8,
        'Lateral Movement' => 9, 'Collection' => 10, 'Command and Control' => 11,
        'Exfiltration' => 12, 'Impact' => 13,
    ];

    /** Named chain templates (ordered tactic sequences). */
    public const PATTERNS = [
        ['name' => 'Phishing → Execution → C2',
         'tactics' => ['Initial Access', 'Execution', 'Command and Control'], 'severity' => 'CRITICAL'],
        ['name' => 'Credential Access → Lateral Movement → Persistence',
         'tactics' => ['Credential Access', 'Lateral Movement', 'Persistence'], 'severity' => 'CRITICAL'],
        ['name' => 'Initial Access → Privilege Escalation → Impact',
         'tactics' => ['Initial Access', 'Privilege Escalation', 'Impact'], 'severity' => 'CRITICAL'],
        ['name' => 'Discovery → Collection → Exfiltration',
         'tactics' => ['Discovery', 'Collection', 'Exfiltration'], 'severity' => 'HIGH'],
        ['name' => 'Execution → Defense Evasion → Persistence',
         'tactics' => ['Execution', 'Defense Evasion', 'Persistence'], 'severity' => 'HIGH'],
    ];

    private const WINDOW_HOURS = 48;

    /**
     * Is $needle an ordered subsequence of $haystack? (pure, testable)
     * @param array<int,string> $haystack time-ordered tactic sequence
     * @param array<int,string> $needle   pattern tactic sequence
     */
    public static function isOrderedSubsequence(array $haystack, array $needle): bool
    {
        $i = 0;
        foreach ($haystack as $t) {
            if ($i < count($needle) && $t === $needle[$i]) $i++;
        }
        return $i === count($needle);
    }

    /**
     * Detect chains for a tenant and upsert attack stories.
     * @return int number of chains created/updated
     */
    public static function detect(string $tenantId): int
    {
        // Gather recent, tactic-tagged alerts.
        $alerts = DB::all(
            "SELECT id, title, severity, mitre_tactic, mitre_technique, entities, first_seen, last_seen
               FROM alerts
              WHERE tenant_id = :t AND mitre_tactic IS NOT NULL AND mitre_tactic <> ''
                AND last_seen >= (NOW() - INTERVAL :h HOUR)
              ORDER BY last_seen ASC",
            ['t' => $tenantId, 'h' => self::WINDOW_HOURS]
        );
        if (count($alerts) < 2) return 0;

        // Bucket alerts by pivot entity (host, then user, then ip).
        $pivots = []; // "type|value" => [alerts...]
        foreach ($alerts as $a) {
            $ents = json_decode((string)($a['entities'] ?? '{}'), true) ?: [];
            foreach (['hosts' => 'host', 'users' => 'user', 'ips' => 'ip'] as $key => $type) {
                foreach (($ents[$key] ?? []) as $val) {
                    if ($val === '' || $val === null) continue;
                    $pivots["$type|$val"][] = $a;
                }
            }
        }

        $count = 0;
        foreach ($pivots as $pivot => $pivotAlerts) {
            if (count($pivotAlerts) < 2) continue;
            [$pType, $pValue] = explode('|', $pivot, 2);

            // Deduplicate by tactic keeping earliest occurrence order.
            usort($pivotAlerts, fn($x, $y) => strtotime((string)$x['last_seen']) <=> strtotime((string)$y['last_seen']));
            $tacticSeq = [];
            foreach ($pivotAlerts as $a) $tacticSeq[] = (string)$a['mitre_tactic'];

            foreach (self::PATTERNS as $pat) {
                if (!self::isOrderedSubsequence($tacticSeq, $pat['tactics'])) continue;
                self::upsertChain($tenantId, $pat, $pType, $pValue, $pivotAlerts);
                $count++;
            }
        }
        return $count;
    }

    private static function upsertChain(string $tenantId, array $pat, string $pType, string $pValue, array $alerts): void
    {
        // Keep alerts whose tactics are part of the matched pattern, in order.
        $relevant = array_values(array_filter($alerts, fn($a) => in_array($a['mitre_tactic'], $pat['tactics'], true)));
        $alertIds   = array_values(array_unique(array_map(fn($a) => $a['id'], $relevant)));
        $tactics    = array_values(array_unique(array_map(fn($a) => $a['mitre_tactic'], $relevant)));
        $techniques = array_values(array_unique(array_filter(array_map(fn($a) => $a['mitre_technique'], $relevant))));
        $firstSeen  = $relevant[0]['first_seen'] ?? date('Y-m-d H:i:s');
        $lastSeen   = end($relevant)['last_seen'] ?? date('Y-m-d H:i:s');
        $story      = self::buildStory($pat, $pType, $pValue, $relevant);
        $score      = min(100.0, 50.0 + count($relevant) * 8.0);

        $existing = DB::first(
            "SELECT id FROM attack_chains WHERE tenant_id = :t AND name = :n AND pivot_type = :pt AND pivot_value = :pv",
            ['t' => $tenantId, 'n' => $pat['name'], 'pt' => $pType, 'pv' => $pValue]
        );

        $data = [
            'tenant_id'   => $tenantId,
            'name'        => $pat['name'],
            'severity'    => $pat['severity'],
            'pivot_type'  => $pType,
            'pivot_value' => $pValue,
            'tactics'     => json_encode($tactics),
            'techniques'  => json_encode($techniques),
            'alert_ids'   => json_encode($alertIds),
            'story'       => $story,
            'score'       => round($score, 2),
            'stage_count' => count($tactics),
            'last_seen'   => $lastSeen,
        ];

        if ($existing) {
            DB::update('attack_chains', $data, ['id' => $existing['id']]);
        } else {
            $data['id'] = Ulid::generate();
            $data['first_seen'] = $firstSeen;
            DB::insert('attack_chains', $data);
            Audit::log('correlation.attack_chain', 'attack_chain', $data['id'], 'success',
                       ['name' => $pat['name'], 'pivot' => "$pType:$pValue"]);
        }
    }

    private static function buildStory(array $pat, string $pType, string $pValue, array $alerts): string
    {
        $lines = ["Attack chain \"{$pat['name']}\" observed on $pType $pValue:"];
        $n = 1;
        foreach ($alerts as $a) {
            $when = substr((string)$a['last_seen'], 0, 19);
            $lines[] = sprintf('  %d. [%s] %s — %s%s', $n++, $a['mitre_tactic'], $a['title'], $when,
                $a['mitre_technique'] ? " ({$a['mitre_technique']})" : '');
        }
        return implode("\n", $lines);
    }
}
