<?php
declare(strict_types=1);

namespace Spectranox\Modules\Detection;

use Spectranox\Core\{DB, Ulid, Audit};

/**
 * Campaign detection.
 *
 * Clusters recent alerts that share infrastructure indicators (IPs, domains,
 * file hashes) into campaigns — the connective tissue that turns scattered
 * alerts into "the same adversary operation". Uses union-find over shared
 * indicators; a cluster only becomes a campaign once it crosses minimum
 * breadth thresholds (enough alerts AND enough shared indicators) to avoid
 * promoting coincidental overlaps.
 */
final class CampaignDetector
{
    private const WINDOW_HOURS = 336; // 14 days
    private const MIN_ALERTS = 3;
    private const MIN_INDICATORS = 2;
    private const INDICATOR_KEYS = ['ips', 'domains', 'hashes'];

    /**
     * Pure clustering: given alerts each as ['id'=>, 'indicators'=>[...]],
     * union alerts that share any indicator. Returns clusters as arrays of
     * alert ids. (Testable without a database.)
     * @param array<int,array{id:string,indicators:array<int,string>}> $alerts
     * @return array<int,array<int,string>>
     */
    public static function cluster(array $alerts): array
    {
        $parent = [];
        $find = function (string $x) use (&$parent, &$find): string {
            $parent[$x] ??= $x;
            if ($parent[$x] !== $x) $parent[$x] = $find($parent[$x]);
            return $parent[$x];
        };
        $union = function (string $a, string $b) use (&$parent, $find): void {
            $ra = $find($a); $rb = $find($b);
            if ($ra !== $rb) $parent[$ra] = $rb;
        };

        // Map each indicator to the first alert that owns it, then union.
        $indicatorOwner = [];
        foreach ($alerts as $a) {
            $aid = 'a:' . $a['id'];
            $find($aid);
            foreach ($a['indicators'] as $ind) {
                $ikey = 'i:' . $ind;
                if (isset($indicatorOwner[$ikey])) $union($aid, $indicatorOwner[$ikey]);
                else $indicatorOwner[$ikey] = $aid;
                $union($aid, $ikey);
            }
        }

        $clusters = [];
        foreach ($alerts as $a) {
            $root = $find('a:' . $a['id']);
            $clusters[$root][] = $a['id'];
        }
        return array_values(array_map('array_values', $clusters));
    }

    /** Detect campaigns for a tenant and upsert them. Returns campaigns touched. */
    public static function detect(string $tenantId): int
    {
        $rows = DB::all(
            "SELECT id, title, severity, entities, first_seen, last_seen
               FROM alerts
              WHERE tenant_id = :t AND last_seen >= (NOW() - INTERVAL :h HOUR)
              ORDER BY last_seen DESC LIMIT 5000",
            ['t' => $tenantId, 'h' => self::WINDOW_HOURS]
        );
        if (count($rows) < self::MIN_ALERTS) return 0;

        $byId = [];
        $alerts = [];
        foreach ($rows as $r) {
            $ents = json_decode((string)($r['entities'] ?? '{}'), true) ?: [];
            $inds = [];
            foreach (self::INDICATOR_KEYS as $k) foreach (($ents[$k] ?? []) as $v) if ($v !== '') $inds[] = (string)$v;
            $inds = array_values(array_unique($inds));
            if (!$inds) continue;
            $byId[$r['id']] = $r + ['_indicators' => $inds];
            $alerts[] = ['id' => $r['id'], 'indicators' => $inds];
        }
        if (count($alerts) < self::MIN_ALERTS) return 0;

        $count = 0;
        foreach (self::cluster($alerts) as $clusterIdx => $alertIds) {
            if (count($alertIds) < self::MIN_ALERTS) continue;

            // Gather shared indicators + severity + time span for the cluster.
            $indicators = [];
            $sevRank = 0; $sevName = 'LOW';
            $first = null; $last = null;
            foreach ($alertIds as $aid) {
                $a = $byId[$aid] ?? null; if (!$a) continue;
                foreach ($a['_indicators'] as $ind) $indicators[$ind] = ($indicators[$ind] ?? 0) + 1;
                $r = self::sevRank($a['severity']); if ($r > $sevRank) { $sevRank = $r; $sevName = strtoupper((string)$a['severity']); }
                $first = $first === null ? $a['first_seen'] : min($first, $a['first_seen']);
                $last  = $last === null ? $a['last_seen']  : max($last, $a['last_seen']);
            }
            // Only indicators shared by >= 2 alerts are "campaign infrastructure".
            $shared = array_keys(array_filter($indicators, fn($c) => $c >= 2));
            if (count($shared) < self::MIN_INDICATORS) continue;

            self::upsertCampaign($tenantId, $clusterIdx, $alertIds, $shared, $sevName, (string)$first, (string)$last);
            $count++;
        }
        return $count;
    }

    private static function upsertCampaign(string $tenantId, int $idx, array $alertIds, array $indicators, string $severity, string $first, string $last): void
    {
        // Stable name from the dominant indicator set hash so re-runs update,
        // not duplicate.
        sort($indicators);
        $sig = substr(hash('sha256', implode(',', $indicators)), 0, 10);
        $name = 'Campaign ' . strtoupper($sig);

        $existing = DB::first("SELECT id FROM campaigns WHERE tenant_id = :t AND name = :n", ['t' => $tenantId, 'n' => $name]);
        $data = [
            'tenant_id'    => $tenantId,
            'name'         => $name,
            'description'  => sprintf('%d correlated alerts sharing %d infrastructure indicators.', count($alertIds), count($indicators)),
            'severity'     => $severity,
            'indicators'   => json_encode(array_values($indicators)),
            'entity_count' => count($indicators),
            'alert_count'  => count($alertIds),
            'status'       => 'active',
            'last_seen'    => $last,
        ];
        if ($existing) {
            $cid = $existing['id'];
            DB::update('campaigns', $data, ['id' => $cid]);
        } else {
            $data['id'] = Ulid::generate();
            $data['first_seen'] = $first;
            DB::insert('campaigns', $data);
            $cid = $data['id'];
            Audit::log('correlation.campaign', 'campaign', $cid, 'success', ['indicators' => count($indicators)]);
        }

        // Refresh membership.
        DB::run("DELETE FROM campaign_members WHERE campaign_id = :c", ['c' => $cid]);
        foreach ($alertIds as $aid) {
            DB::run("INSERT IGNORE INTO campaign_members (campaign_id, ref_type, ref_value) VALUES (:c, 'alert', :v)",
                    ['c' => $cid, 'v' => $aid]);
        }
        foreach ($indicators as $ind) {
            DB::run("INSERT IGNORE INTO campaign_members (campaign_id, ref_type, ref_value) VALUES (:c, 'entity', :v)",
                    ['c' => $cid, 'v' => substr($ind, 0, 255)]);
        }
    }

    private static function sevRank(string $s): int
    {
        return ['INFO' => 0, 'LOW' => 1, 'MEDIUM' => 2, 'HIGH' => 3, 'CRITICAL' => 4][strtoupper($s)] ?? 1;
    }
}
