<?php
declare(strict_types=1);

namespace Spectranox\Modules\Detection;

use Spectranox\Core\{DB, Sigma, Ulid, Logger, Audit};
use Spectranox\Modules\Alerts\Manager as AlertManager;
use Spectranox\Modules\IOC\Matcher as IocMatcher;
use Spectranox\Modules\Playbooks\Engine as PlaybookEngine;
use Spectranox\Modules\UEBA\Anomaly as UebaAnomaly;
use Spectranox\Modules\Detection\PerformanceScorer;
use Spectranox\Modules\Detection\DependencyManager;

/**
 * Core detection pipeline.
 * For every newly-ingested event, run:
 *   1. IOC matching
 *   2. Sigma rule evaluation
 *   3. UEBA anomaly scoring
 *   4. Alert generation (deduplicated)
 *   5. Auto-playbook trigger
 */
final class Engine
{
    private array $compiledRules = [];
    private array $yaraRules = [];

    public function __construct()
    {
        $this->loadRules();
        $this->loadYara();
    }

    /** Load production YARA rules (content-detection layer). Guarded for unmigrated installs. */
    private function loadYara(): void
    {
        try {
            $rows = DB::all("SELECT id, tenant_id, name, severity, mitre_technique, rule_text FROM yara_rules WHERE status='production'");
        } catch (\Throwable $e) { return; } // no yara_rules table yet
        foreach ($rows as $r) {
            try {
                $parsed = Yara::parse((string)$r['rule_text']);
                if (!empty($parsed['strings'])) $this->yaraRules[] = ['meta' => $r, 'parsed' => $parsed];
            } catch (\Throwable $e) {
                Logger::warn('yara_compile_failed', ['id' => $r['id'], 'err' => $e->getMessage()]);
            }
        }
    }

    /** Build the content haystack a YARA rule scans for one event. */
    private static function yaraHaystack(array $e): string
    {
        $parts = [];
        foreach (['command_line','process_name','parent_process','file_path','http_url','user_agent','message','raw'] as $f) {
            if (!empty($e[$f])) $parts[] = (string)$e[$f];
        }
        return implode("\n", $parts);
    }

    private function loadRules(): void
    {
        // Prefer the Task 2 columns; fall back for installs without migration 0002.
        try {
            $rules = DB::all("SELECT id, tenant_id, sigma_id, title, severity, status, depends_on, mitre_tactics, mitre_techniques, rule_yaml
                              FROM detections WHERE status IN ('production','shadow')");
        } catch (\Throwable $e) {
            $rules = DB::all("SELECT id, tenant_id, sigma_id, title, severity, status, mitre_tactics, mitre_techniques, rule_yaml
                              FROM detections WHERE status IN ('production','shadow')");
        }
        foreach ($rules as $r) {
            try {
                $parsed = Sigma::parseYaml($r['rule_yaml']);
                $this->compiledRules[] = [
                    'meta'     => $r,
                    'parsed'   => $parsed,
                    'matcher'  => Sigma::compile($parsed),
                ];
            } catch (\Throwable $e) {
                Logger::warn('rule_compile_failed', ['id' => $r['id'], 'err' => $e->getMessage()]);
            }
        }
    }

    public function processEvent(array $event): array
    {
        $alerts = [];

        // 1) IOC match
        $iocHits = IocMatcher::match($event);
        foreach ($iocHits as $ioc) {
            $alerts[] = AlertManager::createOrCorrelate([
                'tenant_id'   => $event['tenant_id'],
                'title'       => "IOC match: {$ioc['kind']} {$ioc['value']}",
                'description' => $ioc['context'] ?? 'Known IOC observed in event stream',
                'severity'    => $ioc['severity'],
                'risk_score'  => 60 + ($ioc['confidence'] / 5),
                'confidence'  => $ioc['confidence'],
                'entities'    => self::entitiesFromEvent($event),
                'mitre_tactic'    => $event['mitre_tactic'] ?? null,
                'mitre_technique' => $event['mitre_technique'] ?? null,
                'event_ids'   => [$event['id'] ?? null],
                'source_type' => 'ioc',
                'source_ref'  => $ioc['id'],
            ]);
        }

        // 2) Sigma rules
        foreach ($this->compiledRules as $rule) {
            $r = $rule['meta'];
            if ($r['tenant_id'] !== null && $r['tenant_id'] !== $event['tenant_id']) continue;
            if (!Sigma::logsourceMatches($rule['parsed'], $event)) continue;

            try {
                $t0 = hrtime(true);
                $matched = ($rule['matcher'])($event);
                $elapsedUs = (hrtime(true) - $t0) / 1000.0;

                // Sample evaluation cost for performance scoring (~1 in 20).
                if (random_int(1, 20) === 1) {
                    try { PerformanceScorer::recordEval($r['id'], $elapsedUs); } catch (\Throwable $e) {}
                }

                if ($matched) {
                    $isShadow = ($r['status'] ?? 'production') === 'shadow';

                    // Dependency gate (production only): a dependent rule fires
                    // only when its prerequisites recently fired for an
                    // overlapping entity. Guarded for unmigrated installs.
                    if (!$isShadow && !empty($r['depends_on'])) {
                        try {
                            if (!DependencyManager::prerequisitesSatisfied($r, $event)) {
                                continue;
                            }
                        } catch (\Throwable $e) { /* fail open: allow the alert */ }
                    }

                    if ($isShadow) {
                        // Simulation mode: record a would-fire, do NOT alert.
                        try {
                            DB::insert('detection_simulations', [
                                'detection_id' => $r['id'],
                                'tenant_id'    => $event['tenant_id'],
                                'event_id'     => $event['id'] ?? null,
                                'severity'     => $r['severity'],
                                'entities'     => json_encode(self::entitiesFromEvent($event)),
                            ]);
                        } catch (\Throwable $e) {
                            Logger::warn('simulation_write_failed', ['rule' => $r['id'], 'err' => $e->getMessage()]);
                        }
                        DB::run("UPDATE detections SET hit_count = hit_count + 1, last_hit_at = NOW() WHERE id = :i", ['i' => $r['id']]);
                        continue;
                    }

                    $tac = json_decode((string)($r['mitre_tactics'] ?? '[]'), true) ?: [];
                    $tec = json_decode((string)($r['mitre_techniques'] ?? '[]'), true) ?: [];
                    $alerts[] = AlertManager::createOrCorrelate([
                        'tenant_id'   => $event['tenant_id'],
                        'detection_id'=> $r['id'],
                        'title'       => $r['title'],
                        'description' => $rule['parsed']['description'] ?? '',
                        'severity'    => $r['severity'],
                        'risk_score'  => Scoring::baseFor($r['severity']),
                        'confidence'  => 70,
                        'entities'    => self::entitiesFromEvent($event),
                        'mitre_tactic'    => $tac[0] ?? ($event['mitre_tactic'] ?? null),
                        'mitre_technique' => $tec[0] ?? ($event['mitre_technique'] ?? null),
                        'event_ids'   => [$event['id'] ?? null],
                        'source_type' => 'sigma',
                        'source_ref'  => $r['id'],
                    ]);
                    DB::run("UPDATE detections SET hit_count = hit_count + 1, last_hit_at = NOW() WHERE id = :i", ['i' => $r['id']]);
                }
            } catch (\Throwable $e) {
                Logger::warn('rule_eval_failed', ['rule' => $r['id'], 'err' => $e->getMessage()]);
            }
        }

        // 2b) YARA content detection (cheap regex/string scan over event content)
        if ($this->yaraRules) {
            $hay = self::yaraHaystack($event);
            if ($hay !== '') {
                foreach ($this->yaraRules as $yr) {
                    $r = $yr['meta'];
                    if ($r['tenant_id'] !== null && $r['tenant_id'] !== $event['tenant_id']) continue;
                    try {
                        if (Yara::fires($yr['parsed'], $hay)) {
                            $alerts[] = AlertManager::createOrCorrelate([
                                'tenant_id'   => $event['tenant_id'],
                                'title'       => 'YARA: ' . $r['name'],
                                'description' => 'YARA content rule matched event payload.',
                                'severity'    => $r['severity'] ?? 'HIGH',
                                'risk_score'  => Scoring::baseFor($r['severity'] ?? 'HIGH'),
                                'confidence'  => 75,
                                'entities'    => self::entitiesFromEvent($event),
                                'mitre_technique' => $r['mitre_technique'] ?? ($event['mitre_technique'] ?? null),
                                'event_ids'   => [$event['id'] ?? null],
                                'source_type' => 'yara',
                                'source_ref'  => $r['id'],
                            ]);
                            DB::run("UPDATE yara_rules SET hit_count = hit_count + 1, last_hit_at = NOW() WHERE id = :i", ['i' => $r['id']]);
                        }
                    } catch (\Throwable $e) {
                        Logger::warn('yara_eval_failed', ['rule' => $r['id'], 'err' => $e->getMessage()]);
                    }
                }
            }
        }

        // 3) UEBA anomaly
        $anom = UebaAnomaly::score($event);
        if ($anom && $anom['z'] >= 3.0) {
            $alerts[] = AlertManager::createOrCorrelate([
                'tenant_id'   => $event['tenant_id'],
                'title'       => "UEBA anomaly: {$anom['feature']} (z={$anom['z']})",
                'description' => "Entity {$anom['entity_type']}={$anom['entity_key']} exceeded baseline.",
                'severity'    => $anom['z'] >= 5 ? 'HIGH' : 'MEDIUM',
                'risk_score'  => min(95, 30 + $anom['z'] * 10),
                'confidence'  => 60,
                'entities'    => self::entitiesFromEvent($event),
                'event_ids'   => [$event['id'] ?? null],
                'source_type' => 'ueba',
            ]);
        }

        // 4) Auto-trigger playbooks ONLY for genuinely new alerts. A dedup hit
        //    (same attacker re-attacking) must not re-fire the auto-case playbook —
        //    that was the cause of case flooding (one case per event). Incident-level
        //    grouping of new per-attacker alerts happens in Cases\Manager::openIncidentCase.
        foreach (array_filter($alerts) as $alert) {
            if (!empty($alert['_new'])) {
                PlaybookEngine::triggerForAlert($alert);
            }
        }

        return array_filter($alerts);
    }

    public static function entitiesFromEvent(array $event): array
    {
        $e = ['ips' => [], 'users' => [], 'hosts' => [], 'hashes' => [], 'domains' => [], 'urls' => []];
        if (!empty($event['src_ip']))   $e['ips'][]   = $event['src_ip'];
        if (!empty($event['dst_ip']))   $e['ips'][]   = $event['dst_ip'];
        if (!empty($event['user_name'])) $e['users'][]= $event['user_name'];
        if (!empty($event['host_name'])) $e['hosts'][]= $event['host_name'];
        if (!empty($event['file_hash_sha256'])) $e['hashes'][] = $event['file_hash_sha256'];
        if (!empty($event['http_url'])) {
            $e['urls'][] = $event['http_url'];
            $h = parse_url($event['http_url'], PHP_URL_HOST);
            if ($h) $e['domains'][] = $h;
        }
        foreach ($e as $k => $v) $e[$k] = array_values(array_unique($v));
        return $e;
    }
}
