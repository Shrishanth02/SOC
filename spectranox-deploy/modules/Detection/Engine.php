<?php
declare(strict_types=1);

namespace Spectranox\Modules\Detection;

use Spectranox\Core\{DB, Sigma, Ulid, Logger, Audit};
use Spectranox\Modules\Alerts\Manager as AlertManager;
use Spectranox\Modules\IOC\Matcher as IocMatcher;
use Spectranox\Modules\Playbooks\Engine as PlaybookEngine;
use Spectranox\Modules\UEBA\Anomaly as UebaAnomaly;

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

    public function __construct()
    {
        $this->loadRules();
    }

    private function loadRules(): void
    {
        $rules = DB::all("SELECT id, tenant_id, sigma_id, title, severity, mitre_tactics, mitre_techniques, rule_yaml
                          FROM detections WHERE status IN ('production','shadow')");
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
                if (($rule['matcher'])($event)) {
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

        // 4) Auto-trigger playbooks for new alerts
        foreach (array_filter($alerts) as $alert) {
            PlaybookEngine::triggerForAlert($alert);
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
