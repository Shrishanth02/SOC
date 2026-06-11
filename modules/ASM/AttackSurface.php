<?php
declare(strict_types=1);

namespace Spectranox\Modules\ASM;

use Spectranox\Core\DB;

/**
 * Attack-surface graph. Renders the externally reachable footprint as a node/
 * edge graph: the organization at the centre, external-facing assets around it,
 * and their open ports / known vulnerabilities as leaf nodes — the picture an
 * analyst uses to see "what can the internet touch, and how risky is it".
 */
final class AttackSurface
{
    public static function graph(string $tenantId): array
    {
        $org = (string)(DB::value("SELECT name FROM tenants WHERE id=:t", ['t' => $tenantId]) ?? 'Organization');
        $nodes = [['id' => 'org', 'label' => $org, 'kind' => 'org']];
        $edges = [];

        $assets = DB::all(
            "SELECT id, hostname, ip_primary, exposure_score, open_ports
               FROM assets WHERE tenant_id=:t AND external_facing=1
              ORDER BY exposure_score DESC LIMIT 100",
            ['t' => $tenantId]
        );
        foreach ($assets as $a) {
            $aid = 'asset_' . substr($a['id'], 0, 12);
            $nodes[] = [
                'id' => $aid, 'kind' => 'asset',
                'label' => $a['hostname'] ?: $a['ip_primary'],
                'exposure' => (float)($a['exposure_score'] ?? 0),
            ];
            $edges[] = ['from' => 'org', 'to' => $aid];

            foreach (json_decode((string)($a['open_ports'] ?? '[]'), true) ?: [] as $port) {
                $pid = $aid . '_p' . $port;
                $nodes[] = ['id' => $pid, 'kind' => 'port', 'label' => (string)$port];
                $edges[] = ['from' => $aid, 'to' => $pid];
            }
            foreach (DB::all("SELECT cve, severity FROM vulnerabilities WHERE asset_id=:a AND status='open' ORDER BY FIELD(severity,'CRITICAL','HIGH','MEDIUM','LOW') LIMIT 10", ['a' => $a['id']]) as $v) {
                $vid = $aid . '_v' . substr(md5(($v['cve'] ?? '') . $v['severity']), 0, 8);
                $nodes[] = ['id' => $vid, 'kind' => 'vuln', 'label' => $v['cve'] ?: $v['severity'], 'severity' => $v['severity']];
                $edges[] = ['from' => $aid, 'to' => $vid];
            }
        }

        return [
            'nodes' => $nodes, 'edges' => $edges,
            'summary' => [
                'external_assets' => count($assets),
                'vuln_summary'    => VulnManager::summary($tenantId),
                'top_exposure'    => $assets[0]['exposure_score'] ?? 0,
            ],
        ];
    }
}
