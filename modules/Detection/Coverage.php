<?php
declare(strict_types=1);

namespace Spectranox\Modules\Detection;

use Spectranox\Core\DB;

/**
 * MITRE ATT&CK detection-coverage analysis.
 *
 * Aggregates production (and optionally shadow) detection rules by the ATT&CK
 * tactics/techniques they map to, producing the coverage matrix that tells a
 * SOC where it can and cannot see. Distinct from the *observed* technique
 * matrix (`api/v1/attack_matrix.php`), which counts what has actually fired.
 */
final class Coverage
{
    /** Canonical ATT&CK Enterprise tactic order. */
    public const TACTICS = [
        'Reconnaissance', 'Resource Development', 'Initial Access', 'Execution',
        'Persistence', 'Privilege Escalation', 'Defense Evasion', 'Credential Access',
        'Discovery', 'Lateral Movement', 'Collection', 'Command and Control',
        'Exfiltration', 'Impact',
    ];

    /**
     * Build the coverage matrix for a tenant.
     * @param array<int,string> $statuses rule statuses to count (default production)
     * @return array{columns:array, summary:array}
     */
    public static function matrix(string $tenantId, array $statuses = ['production']): array
    {
        $place = [];
        $params = ['t' => $tenantId];
        foreach ($statuses as $i => $s) { $place[] = ":st$i"; $params["st$i"] = $s; }
        $inClause = $place ? implode(',', $place) : "'production'";

        $rows = DB::all(
            "SELECT id, title, severity, status, mitre_tactics, mitre_techniques
               FROM detections
              WHERE (tenant_id IS NULL OR tenant_id = :t)
                AND status IN ($inClause)",
            $params
        );

        // technique -> [ {id,title,severity} ], and tactic -> set(techniques)
        $byTactic = [];
        $coveredTechniques = [];
        foreach ($rows as $r) {
            $tactics = self::tactics($r['mitre_tactics']);
            $techs   = self::techniques($r['mitre_techniques']);
            if (!$tactics && $techs) $tactics = ['Uncategorized'];
            foreach ($tactics as $tac) {
                foreach ($techs as $tech) {
                    $byTactic[$tac][$tech] ??= [];
                    $byTactic[$tac][$tech][] = ['id' => $r['id'], 'title' => $r['title'], 'severity' => $r['severity']];
                    $coveredTechniques[$tech] = true;
                }
                if (!$techs) { $byTactic[$tac]['_norule'] ??= []; }
            }
        }

        $columns = [];
        $maxTechniques = 1;
        $emit = function (string $tac) use ($byTactic, &$maxTechniques) {
            $techs = [];
            foreach (($byTactic[$tac] ?? []) as $tech => $rules) {
                if ($tech === '_norule') continue;
                $techs[] = ['technique' => $tech, 'rule_count' => count($rules), 'rules' => $rules];
            }
            usort($techs, fn($a, $b) => $b['rule_count'] <=> $a['rule_count']);
            $maxTechniques = max($maxTechniques, count($techs));
            return ['tactic' => $tac, 'covered' => count($techs), 'techniques' => $techs];
        };

        $seen = [];
        foreach (self::TACTICS as $tac) { $columns[] = $emit($tac); $seen[$tac] = true; }
        foreach ($byTactic as $tac => $_) { if (!isset($seen[$tac])) $columns[] = $emit($tac); }

        $tacticsCovered = count(array_filter($columns, fn($c) => $c['covered'] > 0));
        $summary = [
            'rules'             => count($rows),
            'techniques_covered'=> count($coveredTechniques),
            'tactics_covered'   => $tacticsCovered,
            'tactics_total'     => count(self::TACTICS),
            'max_techniques'    => $maxTechniques,
        ];

        return ['columns' => $columns, 'summary' => $summary];
    }

    private static function tactics(?string $json): array
    {
        $arr = json_decode((string)($json ?? '[]'), true) ?: [];
        return array_values(array_filter(array_map(fn($t) => self::normalizeTactic((string)$t), (array)$arr)));
    }

    private static function techniques(?string $json): array
    {
        $arr = json_decode((string)($json ?? '[]'), true) ?: [];
        return array_values(array_filter(array_map(fn($t) => strtoupper(trim((string)$t)), (array)$arr)));
    }

    /** Map common Sigma tactic tags (snake_case) to canonical tactic names. */
    private static function normalizeTactic(string $t): string
    {
        $t = trim($t);
        if ($t === '') return '';
        $map = [
            'reconnaissance' => 'Reconnaissance', 'resource_development' => 'Resource Development',
            'initial_access' => 'Initial Access', 'execution' => 'Execution',
            'persistence' => 'Persistence', 'privilege_escalation' => 'Privilege Escalation',
            'defense_evasion' => 'Defense Evasion', 'credential_access' => 'Credential Access',
            'discovery' => 'Discovery', 'lateral_movement' => 'Lateral Movement',
            'collection' => 'Collection', 'command_and_control' => 'Command and Control',
            'exfiltration' => 'Exfiltration', 'impact' => 'Impact',
        ];
        $key = strtolower(str_replace([' ', '-'], '_', $t));
        return $map[$key] ?? $t;
    }
}
