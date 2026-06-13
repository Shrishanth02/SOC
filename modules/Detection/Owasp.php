<?php
declare(strict_types=1);

namespace Spectranox\Modules\Detection;

use Spectranox\Core\DB;

/**
 * OWASP Top 10 (2021) coverage mapping (Task 2). Maps the platform's detections,
 * sensor actions, and MITRE techniques to OWASP categories, and computes a live
 * coverage matrix (detections that cover each category + recent alert/event
 * activity). Pure analytics over existing data — no new ingestion, no duplication
 * of the detection engine. Mirrors the structure of Detection\Coverage (ATT&CK).
 */
final class Owasp
{
    /**
     * Canonical A01–A10 definitions. Each maps to:
     *  - techniques: MITRE technique ids that indicate this category
     *  - actions:    web-sensor action prefixes that indicate this category
     *  - hunt:       a KQL-style hunt query (deep-linked into Threat Hunting)
     */
    public const CATEGORIES = [
        'A01' => [
            'name' => 'Broken Access Control',
            'techniques' => ['T1190', 'T1083', 'T1548', 'T1134'],
            'actions' => ['path.', 'recon.admin_panel', 'recon.dev_panel', 'redirect.'],
            'hunt' => 'category:web AND (action:path* OR action:recon.admin* OR action:redirect*)',
        ],
        'A02' => [
            'name' => 'Cryptographic Failures',
            'techniques' => ['T1552', 'T1040', 'T1557'],
            'actions' => ['auth.jwt_none', 'recon.aws_keys'],
            'hunt' => 'action:auth.jwt_none OR action:recon.aws_keys OR http_url:*token* ',
        ],
        'A03' => [
            'name' => 'Injection',
            'techniques' => ['T1190', 'T1059', 'T1059.007'],
            'actions' => ['sqli.', 'nosql.', 'ldap.', 'xpath.', 'cmd.', 'code.', 'xss.', 'ssti.'],
            'hunt' => 'category:web AND (action:sqli* OR action:xss* OR action:cmd* OR action:ldap* OR action:ssti* OR action:nosql*)',
        ],
        'A04' => [
            'name' => 'Insecure Design',
            'techniques' => ['T1499', 'T1498'],
            'actions' => ['abuse.', 'auth.cred_stuffing'],
            'hunt' => 'action:abuse* OR action:auth.cred_stuffing* OR action:abuse.dos*',
        ],
        'A05' => [
            'name' => 'Security Misconfiguration',
            'techniques' => ['T1592', 'T1190', 'T1083'],
            'actions' => ['recon.config_file', 'recon.dotgit', 'recon.backup_file', 'header.', 'xxe.'],
            'hunt' => 'action:recon.config* OR action:recon.dotgit OR action:recon.backup* OR action:header* OR action:xxe*',
        ],
        'A06' => [
            'name' => 'Vulnerable & Outdated Components',
            'techniques' => ['T1190'],
            'actions' => ['cve.', 'deser.'],
            'hunt' => 'action:cve* OR action:deser*',
        ],
        'A07' => [
            'name' => 'Identification & Authentication Failures',
            'techniques' => ['T1110', 'T1110.001', 'T1110.003', 'T1110.004', 'T1078'],
            'actions' => ['auth.brute_force', 'auth.cred_stuffing', 'auth.default_creds', 'recon.wp_xmlrpc'],
            'hunt' => 'action:auth.brute* OR action:auth.cred* OR action:auth.default* OR mitre_technique:T1110*',
        ],
        'A08' => [
            'name' => 'Software & Data Integrity Failures',
            'techniques' => ['T1190', 'T1505.003', 'T1195'],
            'actions' => ['deser.', 'upload.', 'recon.shell_paths'],
            'hunt' => 'action:deser* OR action:upload* OR action:recon.shell*',
        ],
        'A09' => [
            'name' => 'Security Logging & Monitoring Failures',
            'techniques' => ['T1562', 'T1562.008', 'T1070', 'T1070.001'],
            'actions' => ['bot.', 'recon.'],
            'hunt' => 'mitre_technique:T1562* OR mitre_technique:T1070* OR action:bot.suspicious*',
        ],
        'A10' => [
            'name' => 'Server-Side Request Forgery (SSRF)',
            'techniques' => ['T1190'],
            'actions' => ['ssrf.'],
            'hunt' => 'action:ssrf*',
        ],
    ];

    /** Title keyword → OWASP id (disambiguates ambiguous techniques like T1190). */
    private const TITLE_HINTS = [
        'A10' => ['ssrf', 'server-side request'],
        'A03' => ['sql injection', 'sqli', 'injection', 'xss', 'cross-site script', 'command', 'ldap', 'xpath', 'template', 'ssti', 'nosql', 'code exec'],
        'A07' => ['brute', 'credential stuffing', 'password spray', 'default cred', 'authentication attack', 'login'],
        'A08' => ['deserial', 'upload', 'webshell', 'web shell'],
        'A06' => ['cve', 'log4', 'spring4', 'shellshock', 'proxyshell', 'struts', 'confluence', 'vulnerable component'],
        'A05' => ['misconfig', 'traversal', '.git', 'config file', 'backup file', 'xxe', 'directory listing', 'admin panel'],
        'A01' => ['access control', 'idor', 'forced brows', 'privilege', 'path traversal'],
        'A09' => ['scanner', 'reconnaissance', 'suspicious bot', 'log tamper', 'recon'],
    ];

    /** Classify a single event/alert row to an OWASP id (or null). */
    public static function classify(array $row): ?string
    {
        $action = strtolower((string)($row['action'] ?? ''));
        $title  = strtolower((string)($row['title'] ?? ''));
        $tech   = strtoupper((string)($row['mitre_technique'] ?? ''));

        // 1) Action prefix wins (most specific). SSRF before Injection so ssrf.*
        // isn't swallowed by a generic T1190 mapping.
        foreach (['A10','A03','A07','A05','A08','A06','A01','A04','A02','A09'] as $id) {
            foreach (self::CATEGORIES[$id]['actions'] as $pfx) {
                if ($pfx !== '' && str_starts_with($action, $pfx)) return $id;
            }
        }
        // 2) Title keywords disambiguate alerts whose only signal is a broad
        // technique (e.g. T1190 covers Injection / Access-Control / SSRF).
        if ($title !== '') {
            foreach (self::TITLE_HINTS as $id => $kws) {
                foreach ($kws as $kw) if (str_contains($title, $kw)) return $id;
            }
        }
        // 3) Fall back to MITRE technique (exact, then base technique).
        $base = explode('.', $tech)[0];
        foreach (self::CATEGORIES as $id => $c) {
            foreach ($c['techniques'] as $t) {
                if ($t === $tech || $t === $base) return $id;
            }
        }
        return null;
    }

    /**
     * Live coverage matrix for a tenant. For each OWASP category:
     *   detections (production rules that map to it), alerts_30d, events_30d,
     *   covered (has ≥1 production detection), status.
     */
    public static function coverage(string $tenantId): array
    {
        // Pull production detection techniques once.
        $dets = DB::all(
            "SELECT mitre_techniques, sigma_id, category FROM detections
              WHERE status='production' AND (tenant_id IS NULL OR tenant_id = :t)",
            ['t' => $tenantId]
        );

        // Alert + event activity per technique/action over 30 days (one pass each).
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
            foreach ($dets as $d) {
                $techs = json_decode((string)($d['mitre_techniques'] ?? '[]'), true) ?: [];
                foreach ($techs as $t) {
                    $t = strtoupper((string)$t);
                    if (in_array($t, $c['techniques'], true) || in_array(explode('.', $t)[0], $c['techniques'], true)) { $detCount++; break; }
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
                'status' => $covered ? ($alertCount > 0 ? 'active' : 'covered') : 'gap',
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
