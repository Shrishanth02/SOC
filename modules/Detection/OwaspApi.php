<?php
declare(strict_types=1);

namespace Spectranox\Modules\Detection;

use Spectranox\Core\DB;

/**
 * OWASP API Security Top 10 (2023) coverage mapping (Task 3). Maps the platform's
 * detections, web-sensor actions and MITRE techniques to the API1–API10 categories
 * and computes a live coverage matrix. Pure analytics over existing data — no new
 * ingestion, no duplication of the detection engine. Complements (does not replace)
 * Detection\Owasp (web Top 10): the API list is about API-design flaws, so classic
 * injection (sqli/xss/cmd) is intentionally NOT an API category and classifies to null.
 */
final class OwaspApi
{
    /**
     * Canonical API1–API10 definitions. Each maps to:
     *  - techniques: MITRE technique ids that indicate this category (specific; the
     *                broad T1190 is used only where it is genuinely the signal — API7).
     *  - actions:    web-sensor action prefixes that indicate this category.
     *  - hunt:       a KQL-style hunt query (deep-linked into Threat Hunting).
     */
    public const CATEGORIES = [
        'API1' => [
            'name' => 'Broken Object Level Authorization (BOLA)',
            // No clean MITRE mapping — the BOLA-enumeration sensor signal + title are the
            // authoritative indicators; generic T1190 web-exploit rules do NOT cover BOLA.
            'techniques' => [],
            'actions' => ['api.bola_enum', 'api.bola'],
            'hunt' => 'action:api.bola* OR title:idor OR title:bola',
        ],
        'API2' => [
            'name' => 'Broken Authentication',
            'techniques' => ['T1110', 'T1110.001', 'T1110.003', 'T1110.004', 'T1078', 'T1552'],
            'actions' => ['auth.', 'api.jwt'],
            'hunt' => 'action:auth.brute* OR action:auth.cred* OR action:auth.jwt* OR action:api.jwt* OR mitre_technique:T1110*',
        ],
        'API3' => [
            'name' => 'Broken Object Property Level Authorization',
            'techniques' => ['T1068'],
            'actions' => ['api.mass_assignment', 'abuse.proto_pollute'],
            'hunt' => 'action:api.mass_assignment OR action:abuse.proto_pollute OR title:"mass assignment"',
        ],
        'API4' => [
            'name' => 'Unrestricted Resource Consumption',
            'techniques' => ['T1499', 'T1498'],
            'actions' => ['abuse.dos', 'api.graphql_batch'],
            'hunt' => 'action:abuse.dos* OR action:api.graphql_batch OR mitre_technique:T1499*',
        ],
        'API5' => [
            'name' => 'Broken Function Level Authorization',
            'techniques' => ['T1083'],
            'actions' => ['recon.admin_panel', 'recon.dev_panel'],
            'hunt' => 'action:recon.admin_panel OR action:recon.dev_panel OR title:"function level"',
        ],
        'API6' => [
            'name' => 'Unrestricted Access to Sensitive Business Flows',
            'techniques' => [],
            'actions' => ['bot.', 'abuse.host_alt'],
            'hunt' => 'action:bot.* OR title:"business flow" OR title:automation',
        ],
        'API7' => [
            'name' => 'Server-Side Request Forgery (SSRF)',
            'techniques' => ['T1190'],
            'actions' => ['ssrf.'],
            'hunt' => 'action:ssrf*',
        ],
        'API8' => [
            'name' => 'Security Misconfiguration',
            'techniques' => ['T1592'],
            'actions' => ['recon.config_file', 'recon.dotgit', 'recon.backup_file', 'recon.aws_keys', 'header.', 'xxe.', 'cve.'],
            'hunt' => 'action:recon.config* OR action:recon.dotgit OR action:header* OR action:xxe* OR action:cve*',
        ],
        'API9' => [
            'name' => 'Improper Inventory Management',
            'techniques' => [],
            'actions' => ['api.graphql_introspection'],
            'hunt' => 'action:api.graphql_introspection OR title:"shadow api" OR title:deprecated OR title:introspection',
        ],
        'API10' => [
            'name' => 'Unsafe Consumption of APIs',
            'techniques' => ['T1195'],
            'actions' => ['deser.', 'code.serialized'],
            'hunt' => 'action:deser* OR action:code.serialized OR title:"unsafe consumption"',
        ],
    ];

    /** Title keyword → API id (disambiguates ambiguous techniques like T1190). */
    private const TITLE_HINTS = [
        'API1' => ['idor', 'bola', 'broken object level', 'object level authorization', 'object reference'],
        'API7' => ['ssrf', 'server-side request'],
        'API3' => ['mass assignment', 'excessive data exposure', 'property level', 'prototype pollution'],
        'API4' => ['rate limit', 'resource consumption', 'denial of service', 'flooding', 'graphql batch'],
        'API5' => ['function level', 'forced browsing', 'admin function', 'privilege escalation'],
        'API9' => ['shadow api', 'deprecated api', 'improper inventory', 'introspection', 'api version', 'undocumented'],
        'API10' => ['unsafe consumption', 'third-party api', 'upstream api', 'deserial'],
        'API2' => ['jwt', 'brute', 'credential stuffing', 'broken authentication', 'oauth token', 'default cred'],
        'API6' => ['business flow', 'automation abuse', 'scalping', 'scraping bot'],
        'API8' => ['misconfig', 'security header', 'verbose error', 'cors', 'debug endpoint'],
    ];

    /** Action-prefix evaluation order (most specific first). */
    private const ACTION_ORDER = ['API1', 'API7', 'API3', 'API4', 'API9', 'API2', 'API5', 'API8', 'API10', 'API6'];

    /** Classify a single event/alert row to an API id (or null). */
    public static function classify(array $row): ?string
    {
        $action = strtolower((string)($row['action'] ?? ''));
        $title  = strtolower((string)($row['title'] ?? ''));
        $tech   = strtoupper((string)($row['mitre_technique'] ?? ''));

        // 1) Action prefix wins (most specific).
        foreach (self::ACTION_ORDER as $id) {
            foreach (self::CATEGORIES[$id]['actions'] as $pfx) {
                if ($pfx !== '' && str_starts_with($action, $pfx)) return $id;
            }
        }
        // 2) Title keywords disambiguate alerts whose only signal is a broad technique.
        if ($title !== '') {
            foreach (self::TITLE_HINTS as $id => $kws) {
                foreach ($kws as $kw) if (str_contains($title, $kw)) return $id;
            }
        }
        // 3) Fall back to MITRE technique (exact, then base technique).
        if ($tech !== '') {
            $base = explode('.', $tech)[0];
            foreach (self::CATEGORIES as $id => $c) {
                foreach ($c['techniques'] as $t) {
                    if ($t === $tech || $t === $base) return $id;
                }
            }
        }
        return null;
    }

    /**
     * Live coverage matrix for a tenant. For each API category:
     *   detections (production rules that map to it), alerts_30d, events_30d,
     *   covered (has ≥1 production detection), status.
     */
    public static function coverage(string $tenantId): array
    {
        $dets = DB::all(
            "SELECT mitre_techniques, sigma_id, category FROM detections
              WHERE status='production' AND (tenant_id IS NULL OR tenant_id = :t)",
            ['t' => $tenantId]
        );
        $alerts = DB::all(
            "SELECT title, mitre_technique, COUNT(*) c FROM alerts
              WHERE tenant_id = :t AND created_at >= NOW() - INTERVAL 30 DAY
              GROUP BY title, mitre_technique",
            ['t' => $tenantId]
        );
        $events = DB::all(
            "SELECT action, mitre_technique, COUNT(*) c FROM events
              WHERE tenant_id = :t AND occurred_at >= NOW() - INTERVAL 30 DAY
              GROUP BY action, mitre_technique",
            ['t' => $tenantId]
        );

        $out = [];
        $totalCovered = 0;
        foreach (self::CATEGORIES as $id => $c) {
            $detCount = 0;
            if ($c['techniques']) {
                foreach ($dets as $d) {
                    $techs = json_decode((string)($d['mitre_techniques'] ?? '[]'), true) ?: [];
                    foreach ($techs as $t) {
                        $t = strtoupper((string)$t);
                        if (in_array($t, $c['techniques'], true) || in_array(explode('.', $t)[0], $c['techniques'], true)) { $detCount++; break; }
                    }
                }
            }
            $alertCount = 0;
            foreach ($alerts as $a) {
                if (self::classify(['title' => $a['title'], 'mitre_technique' => $a['mitre_technique']]) === $id) $alertCount += (int)$a['c'];
            }
            $eventCount = 0;
            foreach ($events as $e) {
                if (self::classify(['action' => $e['action'], 'mitre_technique' => $e['mitre_technique']]) === $id) $eventCount += (int)$e['c'];
            }
            $covered = $detCount > 0;
            if ($covered) $totalCovered++;
            $out[] = [
                'id' => $id,
                'name' => $c['name'],
                'detections' => $detCount,
                'alerts_30d' => $alertCount,
                'events_30d' => $eventCount,
                'covered' => $covered,
                'status' => $covered ? ($alertCount > 0 ? 'active' : 'covered') : ($alertCount > 0 ? 'active_gap' : 'gap'),
                'techniques' => $c['techniques'],
                'hunt' => $c['hunt'],
            ];
        }

        return [
            'time' => date('c'),
            'covered' => $totalCovered,
            'total' => count(self::CATEGORIES),
            'coverage_pct' => (int)round($totalCovered / count(self::CATEGORIES) * 100),
            'categories' => $out,
        ];
    }
}
