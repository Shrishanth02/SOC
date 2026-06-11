<?php
declare(strict_types=1);

namespace Spectranox\Modules\Detection;

use Spectranox\Core\{DB, Ulid, Audit};

/**
 * Threat-actor tracking.
 *
 * Threat actors are operator/intel-defined profiles (no fabricated IOCs):
 * each carries known ATT&CK techniques and known indicators. This tracker
 * matches recent alerts against those profiles and records sightings, and can
 * attribute a campaign to an actor when their indicators overlap.
 *
 * Actors are created via the API or seeded from threat-intel feeds; this class
 * never invents indicators.
 */
final class ThreatActorTracker
{
    private const WINDOW_HOURS = 168;

    public static function create(?string $tenantId, array $d): string
    {
        $id = Ulid::generate();
        DB::insert('threat_actors', [
            'id'             => $id,
            'tenant_id'      => $tenantId,
            'name'           => substr((string)($d['name'] ?? 'Unknown Actor'), 0, 160),
            'aliases'        => json_encode($d['aliases'] ?? []),
            'description'    => $d['description'] ?? null,
            'motivation'     => $d['motivation'] ?? null,
            'sophistication' => $d['sophistication'] ?? null,
            'techniques'     => json_encode($d['techniques'] ?? []),
            'indicators'     => json_encode($d['indicators'] ?? []),
        ]);
        Audit::log('threat_actor.created', 'threat_actor', $id, 'success', ['name' => $d['name'] ?? '']);
        return $id;
    }

    /** @return array<int,array> actors visible to a tenant (own + global). */
    public static function list(?string $tenantId): array
    {
        return DB::all(
            "SELECT id, tenant_id, name, aliases, motivation, sophistication, techniques, indicators, created_at
               FROM threat_actors WHERE tenant_id IS NULL OR tenant_id = :t ORDER BY name",
            ['t' => $tenantId]
        );
    }

    /**
     * Match recent alerts against actor profiles and record sightings.
     * Matches on shared ATT&CK technique OR shared indicator. Returns count.
     */
    public static function track(string $tenantId): int
    {
        $actors = self::list($tenantId);
        if (!$actors) return 0;

        $alerts = DB::all(
            "SELECT id, mitre_technique, entities FROM alerts
              WHERE tenant_id = :t AND last_seen >= (NOW() - INTERVAL :h HOUR)
              ORDER BY last_seen DESC LIMIT 5000",
            ['t' => $tenantId, 'h' => self::WINDOW_HOURS]
        );
        if (!$alerts) return 0;

        $sightings = 0;
        foreach ($actors as $actor) {
            $techniques = array_map('strtoupper', json_decode((string)($actor['techniques'] ?? '[]'), true) ?: []);
            $indicators = json_decode((string)($actor['indicators'] ?? '[]'), true) ?: [];
            $indSet = array_flip(array_map('strval', $indicators));

            foreach ($alerts as $a) {
                $matchedKind = null; $matchedVal = null;
                $tech = strtoupper((string)($a['mitre_technique'] ?? ''));
                if ($tech !== '' && in_array($tech, $techniques, true)) { $matchedKind = 'technique'; $matchedVal = $tech; }
                if (!$matchedKind && $indSet) {
                    $ents = json_decode((string)($a['entities'] ?? '{}'), true) ?: [];
                    foreach (['ips' => 'ip', 'domains' => 'domain', 'hashes' => 'hash'] as $k => $kind) {
                        foreach (($ents[$k] ?? []) as $v) {
                            if (isset($indSet[(string)$v])) { $matchedKind = $kind; $matchedVal = (string)$v; break 2; }
                        }
                    }
                }
                if (!$matchedKind) continue;

                // Dedup: one sighting per (actor, indicator, alert).
                $dup = DB::value(
                    "SELECT COUNT(*) FROM actor_sightings WHERE actor_id = :a AND indicator = :i AND alert_id = :al",
                    ['a' => $actor['id'], 'i' => $matchedVal, 'al' => $a['id']]
                );
                if ((int)$dup > 0) continue;

                DB::insert('actor_sightings', [
                    'id'        => null,
                    'actor_id'  => $actor['id'],
                    'tenant_id' => $tenantId,
                    'indicator' => substr((string)$matchedVal, 0, 255),
                    'kind'      => $matchedKind,
                    'alert_id'  => $a['id'],
                ]);
                $sightings++;
            }
        }
        return $sightings;
    }

    /** Sightings for an actor (most recent first). */
    public static function sightings(string $actorId, string $tenantId, int $limit = 200): array
    {
        return DB::all(
            "SELECT indicator, kind, alert_id, observed_at FROM actor_sightings
              WHERE actor_id = :a AND tenant_id = :t ORDER BY observed_at DESC LIMIT :l",
            ['a' => $actorId, 't' => $tenantId, 'l' => $limit]
        );
    }
}
