<?php
declare(strict_types=1);

namespace Spectranox\Modules\Alerts;

use Spectranox\Core\{DB, Ulid, Audit, Logger, Crypto};

/**
 * Alert lifecycle.
 *
 * ENTITY-AWARE deduplication (enterprise model — Sentinel/Splunk ES/Elastic/Cortex):
 * an alert is bumped (hit_count++ / last_seen / entity-union) only when the SAME
 * primary attacker entity (src_ip → user → host) re-attacks under the SAME
 * detection/title within the window. A DIFFERENT attacker → a DISTINCT alert, so
 * N attackers surface as N tracked alerts (none hidden inside hit_count).
 * Entity-less detections fall back to title-scope so they still dedupe.
 * Incident-level grouping of these per-attacker alerts is done at the case layer
 * (Cases\Manager::openIncidentCase) — one incident, many alerts, many attackers.
 */
final class Manager
{
    public const DEDUP_WINDOW_SECONDS = 3600;
    /** Entity arrays unioned across merged events (bounded to keep the row small). */
    private const ENTITY_KEYS = ['ips', 'users', 'hosts', 'hashes', 'domains', 'urls'];
    private const ENTITY_CAP   = 50;

    public static function createOrCorrelate(array $data): array
    {
        $tenantId = $data['tenant_id'];
        $primary  = self::primaryEntity($data['entities'] ?? []);

        // Entity-aware match: same tenant + title + this exact attacker entity present
        // in the alert's stored entities (JSON_SEARCH), within the dedup window.
        if ($primary !== '') {
            $existing = DB::first(
                "SELECT * FROM alerts
                  WHERE tenant_id = :t
                    AND title = :title
                    AND status NOT IN ('closed','false_positive')
                    AND last_seen > (NOW() - INTERVAL :w SECOND)
                    AND JSON_SEARCH(entities, 'one', :p) IS NOT NULL
                  ORDER BY last_seen DESC LIMIT 1",
                ['t' => $tenantId, 'title' => $data['title'], 'w' => self::DEDUP_WINDOW_SECONDS, 'p' => $primary]
            );
        } else {
            // Entity-less detection (e.g. DoS with no captured IP): title-scope dedup.
            $existing = DB::first(
                "SELECT * FROM alerts
                  WHERE tenant_id = :t
                    AND title = :title
                    AND status NOT IN ('closed','false_positive')
                    AND last_seen > (NOW() - INTERVAL :w SECOND)
                  ORDER BY last_seen DESC LIMIT 1",
                ['t' => $tenantId, 'title' => $data['title'], 'w' => self::DEDUP_WINDOW_SECONDS]
            );
        }

        if ($existing) {
            $newCount = (int)$existing['hit_count'] + 1;
            $eventIds = json_decode((string)$existing['event_ids'], true) ?: [];
            $eventIds = array_unique(array_merge($eventIds, $data['event_ids'] ?? []));
            $eventIds = array_slice($eventIds, -200);
            // Preserve ALL observed context: union the new event's entities into the
            // alert (same attacker hitting multiple URLs/users stays fully visible).
            $mergedEntities = self::mergeEntities(
                json_decode((string)$existing['entities'], true) ?: [],
                $data['entities'] ?? []
            );
            DB::update('alerts', [
                'hit_count'  => $newCount,
                'last_seen'  => date('Y-m-d H:i:s.v'),
                'risk_score' => max((float)$existing['risk_score'], (float)$data['risk_score']),
                'event_ids'  => json_encode($eventIds),
                'entities'   => json_encode($mergedEntities),
            ], ['id' => $existing['id']]);
            $existing['hit_count'] = $newCount;
            $existing['entities']  = json_encode($mergedEntities);
            $existing['_new']      = false;

            // Re-notify on dedup hits so the email pipeline picks up the
            // continued attack. Inbox::record handles its own burst-suppression
            // and will reset email_sent_at so the worker re-sends.
            try {
                \Spectranox\Modules\Notifications\Service::dispatch($existing);
            } catch (\Throwable $e) {
                Logger::warn('notify_dispatch_dedup_failed', ['alert' => $existing['id'], 'err' => $e->getMessage()]);
            }

            return $existing;
        }

        $forensicData = null;
        if (!empty($data['triggering_event'])) {
            $ev = $data['triggering_event'];
            $rawPayload = null;
            $requestDetails = null;
            $responseDetails = null;
            $detectionContext = [
                'rule_name' => $data['title'] ?? 'Generic Alert',
                'rule_version' => 1,
                'detection_logic' => '',
                'match_reason' => $ev['message'] ?? 'Rule match detected',
                'correlation_reason' => $data['description'] ?? '',
            ];
            
            if (!empty($data['detection_id'])) {
                $det = DB::first("SELECT title, version, rule_yaml FROM detections WHERE id = :id", ['id' => $data['detection_id']]);
                if ($det) {
                    $detectionContext['rule_name'] = $det['title'];
                    $detectionContext['rule_version'] = $det['version'] ?? 1;
                    $detectionContext['detection_logic'] = $det['rule_yaml'];
                }
            }
            
            $rawEvent = [];
            if (!empty($ev['raw'])) {
                $rawEvent = is_string($ev['raw']) ? (json_decode($ev['raw'], true) ?: []) : $ev['raw'];
            }
            
            $method = $ev['http_method'] ?? ($rawEvent['http_method'] ?? null);
            $url = $ev['http_url'] ?? ($rawEvent['http_url'] ?? null);
            
            if ($method || $url) {
                $requestDetails = [
                    'method' => $method,
                    'url' => $url,
                    'uri' => $url ? parse_url($url, PHP_URL_PATH) : null,
                    'query_string' => $rawEvent['request']['query'] ?? ($url ? parse_url($url, PHP_URL_QUERY) : null),
                    'body' => $rawEvent['request']['body'] ?? '',
                    'cookies' => $rawEvent['request']['cookies'] ?? [],
                    'headers' => $rawEvent['request']['headers'] ?? [],
                    'user_agent' => $ev['user_agent'] ?? ($rawEvent['user_agent'] ?? null),
                    'referer' => $rawEvent['request']['referer'] ?? null,
                ];
                
                $responseDetails = [
                    'response_code' => $rawEvent['response']['code'] ?? ($ev['http_status'] ?? null),
                    'response_size' => $rawEvent['response']['length'] ?? 0,
                    'blocked_allowed' => ($rawEvent['response']['waf_result'] ?? '') === 'blocked' ? 'blocked' : 'allowed',
                    'waf_result' => $rawEvent['response']['waf_result'] ?? 'allowed',
                    'success_indicators' => $ev['outcome'] ?? null,
                ];
                
                if (!empty($rawEvent['findings'])) {
                    $rawPayload = [];
                    foreach ($rawEvent['findings'] as $ruleId => $find) {
                        $rawPayload[] = [
                            'rule_id' => $ruleId,
                            'category' => $find['category'] ?? 'general',
                            'matched_where' => $find['where'] ?? 'unknown',
                            'weight' => $find['weight'] ?? 0,
                        ];
                    }
                }
            } else {
                $requestDetails = [
                    'command_line' => $ev['command_line'] ?? null,
                    'process_name' => $ev['process_name'] ?? null,
                    'parent_process' => $ev['parent_process'] ?? null,
                    'file_path' => $ev['file_path'] ?? null,
                ];
            }
            
            $forensicData = [
                'payload' => $rawPayload,
                'request' => $requestDetails,
                'response' => $responseDetails,
                'detection' => $detectionContext,
            ];
        }

        $id = Ulid::generate();
        $now = date('Y-m-d H:i:s.v');
        $insert = [
            'id'              => $id,
            'tenant_id'       => $tenantId,
            'detection_id'    => $data['detection_id'] ?? null,
            'title'           => substr($data['title'], 0, 255),
            'description'     => $data['description'] ?? null,
            'severity'        => $data['severity'] ?? 'MEDIUM',
            'status'          => 'new',
            'risk_score'      => $data['risk_score'] ?? 0,
            'confidence'      => $data['confidence'] ?? 50,
            'entities'        => json_encode($data['entities'] ?? []),
            'mitre_tactic'    => $data['mitre_tactic'] ?? null,
            'mitre_technique' => $data['mitre_technique'] ?? null,
            'event_ids'       => json_encode($data['event_ids'] ?? []),
            'first_seen'      => $now,
            'last_seen'       => $now,
            'hit_count'       => 1,
            'forensic_data'   => $forensicData ? json_encode($forensicData) : null,
        ];
        DB::insert('alerts', $insert);
        Audit::log('alert.created', 'alert', $id, 'success', ['title' => $insert['title'], 'severity' => $insert['severity']]);
        self::logStatusTransition($tenantId, $id, '', 'new', null, 'Alert created');
        $insert['id']   = $id;
        $insert['_new'] = true;   // signals callers (Detection\Engine) to fire alert playbooks once

        // SOC notification dispatch (dashboard in-app feed + fatigue protection;
        // email/case handled downstream/async). Guarded so notification faults can
        // never block or slow alert creation. One cheap indexed INSERT/UPDATE.
        try {
            \Spectranox\Modules\Notifications\Service::dispatch($insert);
        } catch (\Throwable $e) {
            Logger::warn('notify_dispatch_failed', ['alert' => $id, 'err' => $e->getMessage()]);
        }

        return $insert;
    }

    /** Primary attacker entity for dedup scoping: first src_ip → user → host. */
    private static function primaryEntity(array $e): string
    {
        return (string)(($e['ips'][0] ?? '') ?: ($e['users'][0] ?? '') ?: ($e['hosts'][0] ?? ''));
    }

    /** Union two entity bags (ips/users/hosts/…), de-duplicated and bounded. */
    private static function mergeEntities(array $a, array $b): array
    {
        foreach (self::ENTITY_KEYS as $k) {
            $merged = array_merge(
                is_array($a[$k] ?? null) ? $a[$k] : [],
                is_array($b[$k] ?? null) ? $b[$k] : []
            );
            $merged = array_values(array_unique(array_filter($merged, static fn($v) => $v !== '' && $v !== null)));
            $a[$k] = array_slice($merged, 0, self::ENTITY_CAP);
        }
        return $a;
    }

    public static function list(string $tenantId, array $filters = []): array
    {
        $w = ['tenant_id = :t'];
        $p = ['t' => $tenantId];

        if (!empty($filters['status']))    { $w[] = "status = :st"; $p['st'] = $filters['status']; }
        if (!empty($filters['severity']))  { $w[] = "severity = :sv"; $p['sv'] = $filters['severity']; }
        if (!empty($filters['assignee'])) { $w[] = "assignee_id = :a"; $p['a'] = $filters['assignee']; }
        if (!empty($filters['q'])) {
            $w[] = "(title LIKE :q OR description LIKE :q)";
            $p['q'] = '%' . $filters['q'] . '%';
        }
        $limit  = max(1, min(500, (int)($filters['limit'] ?? 50)));
        $offset = max(0, (int)($filters['offset'] ?? 0));

        return DB::all("SELECT id, title, severity, status, risk_score, confidence, entities,
                               mitre_tactic, mitre_technique, hit_count, first_seen, last_seen, created_at
                        FROM alerts WHERE " . implode(' AND ', $w) . "
                        ORDER BY created_at DESC LIMIT $limit OFFSET $offset", $p);
    }

    public static function find(string $tenantId, string $id): ?array
    {
        $alert = DB::first("SELECT * FROM alerts WHERE id = :i AND tenant_id = :t", ['i' => $id, 't' => $tenantId]);
        if (!$alert) return null;
        
        $eventIds = json_decode((string)($alert['event_ids'] ?? '[]'), true) ?: [];
        $events = [];
        if (!empty($eventIds)) {
            $placeholders = implode(',', array_map(fn($idx) => ':e' . $idx, array_keys($eventIds)));
            $params = ['t' => $tenantId];
            foreach ($eventIds as $idx => $eid) {
                $params['e' . $idx] = $eid;
            }
            $events = DB::all("SELECT * FROM events WHERE tenant_id = :t AND id IN ($placeholders) ORDER BY occurred_at DESC", $params);
        }
        $alert['events'] = $events;
        return $alert;
    }

    public static function update(string $tenantId, string $id, array $changes): bool
    {
        $allowed = ['status', 'assignee_id', 'notes', 'severity', 'risk_score'];
        $clean = array_intersect_key($changes, array_flip($allowed));

        // Get the current status from database
        $current = DB::first("SELECT status FROM alerts WHERE id = :i AND tenant_id = :t", ['i' => $id, 't' => $tenantId]);
        $oldStatus = $current ? $current['status'] : 'new';

        // Guard the enum columns so an out-of-enum value can never silently
        // truncate / abort the write (MySQL error 1265). Legacy clients that
        // posted status='ack' are mapped to the equivalent 'acknowledged' state.
        if (array_key_exists('status', $clean)) {
            $valid   = ['new', 'acknowledged', 'investigating', 'escalated', 'suppressed', 'resolved', 'closed', 'false_positive'];
            $aliases = [
                'open' => 'new',
                'triaged' => 'acknowledged',
                'in_progress' => 'investigating',
                'ack' => 'acknowledged',
                'acknowledged' => 'acknowledged'
            ];
            $s = (string)$clean['status'];
            $s = $aliases[$s] ?? $s;
            if (in_array($s, $valid, true)) $clean['status'] = $s;
            else unset($clean['status']);              // drop unknown rather than truncate
        }
        if (array_key_exists('severity', $clean)) {
            $validSev = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
            if (!in_array((string)$clean['severity'], $validSev, true)) unset($clean['severity']);
        }

        if (!$clean) return false;
        $n = DB::update('alerts', $clean, ['id' => $id, 'tenant_id' => $tenantId]);
        if ($n) {
            Audit::log('alert.updated', 'alert', $id, 'success', $clean);
            if (isset($clean['status']) && $clean['status'] !== $oldStatus) {
                $reason = $changes['reason'] ?? 'Status updated via API';
                self::logStatusTransition($tenantId, $id, $oldStatus, $clean['status'], null, $reason);
            }
        }
        return $n > 0;
    }

    /**
     * Acknowledge an alert: stamp acknowledged_at/by and transition status to acknowledged.
     * Idempotent — only the first ack writes. Stops the SLA escalation clock.
     */
    public static function acknowledge(string $tenantId, string $id, ?string $userId): bool
    {
        $current = DB::first("SELECT status, acknowledged_at FROM alerts WHERE id = :i AND tenant_id = :t", ['i' => $id, 't' => $tenantId]);
        if (!$current || $current['acknowledged_at'] !== null) return false;
        
        $oldStatus = $current['status'];
        $newStatus = ($oldStatus === 'new' || $oldStatus === 'open') ? 'acknowledged' : $oldStatus;

        $stmt = DB::run(
            "UPDATE alerts
                SET acknowledged_at = NOW(3),
                    acknowledged_by = :u,
                    status = :newStatus,
                    updated_at = NOW()
              WHERE id = :i AND tenant_id = :t AND acknowledged_at IS NULL",
            ['u' => $userId, 'i' => $id, 't' => $tenantId, 'newStatus' => $newStatus]
        );
        $n = $stmt->rowCount();
        if ($n > 0) {
            Audit::log('alert.acknowledged', 'alert', $id, 'success', ['by' => $userId]);
            if ($newStatus !== $oldStatus) {
                self::logStatusTransition($tenantId, $id, $oldStatus, $newStatus, $userId, 'Alert acknowledged');
            }
        }
        return $n > 0;
    }

    public static function close(string $tenantId, string $id, string $reason, ?string $userId): bool
    {
        $current = DB::first("SELECT status FROM alerts WHERE id = :i AND tenant_id = :t", ['i' => $id, 't' => $tenantId]);
        $oldStatus = $current ? $current['status'] : 'new';

        $n = DB::update('alerts', [
            'status'        => 'closed',
            'closed_at'     => date('Y-m-d H:i:s'),
            'closed_by'     => $userId,
            'closed_reason' => substr($reason, 0, 255),
        ], ['id' => $id, 'tenant_id' => $tenantId]);
        if ($n) {
            Audit::log('alert.closed', 'alert', $id, 'success', ['reason' => $reason]);
            if ($oldStatus !== 'closed') {
                self::logStatusTransition($tenantId, $id, $oldStatus, 'closed', $userId, 'Alert closed: ' . $reason);
            }
        }
        return $n > 0;
    }

    public static function history(string $tenantId, string $id): array
    {
        return DB::all(
            "SELECT h.*, u.email as changed_by_email, u.display_name as changed_by_name
             FROM alert_status_history h
             LEFT JOIN users u ON u.id = h.changed_by
             WHERE h.alert_id = :aid AND h.tenant_id = :tid
             ORDER BY h.changed_at ASC, h.id ASC",
            ['aid' => $id, 'tid' => $tenantId]
        );
    }

    public static function verifyHistoryChain(string $tenantId, string $alertId): array
    {
        $rows = DB::all(
            "SELECT * FROM alert_status_history WHERE alert_id = :aid AND tenant_id = :tid ORDER BY changed_at ASC, id ASC",
            ['aid' => $alertId, 'tid' => $tenantId]
        );
        $prev = '';
        $broken = [];
        foreach ($rows as $r) {
            $rec = [
                'id' => $r['id'],
                'alert_id' => $r['alert_id'],
                'tenant_id' => $r['tenant_id'],
                'old_status' => $r['old_status'],
                'new_status' => $r['new_status'],
                'changed_by' => $r['changed_by'],
                'reason' => $r['reason'],
            ];
            $payload = json_encode($rec, JSON_UNESCAPED_SLASHES);
            $expected = Crypto::hmac($prev . $payload);
            if (!hash_equals($expected, (string)$r['signature'])) {
                $broken[] = $r['id'];
            }
            $prev = $r['signature'];
        }
        return ['verified' => count($rows) - count($broken), 'broken' => $broken];
    }

    private static function logStatusTransition(
        string $tenantId,
        string $alertId,
        string $oldStatus,
        string $newStatus,
        ?string $changedBy = null,
        ?string $reason = null
    ): void {
        if ($changedBy === null && class_exists('Spectranox\Core\Auth')) {
            $changedBy = \Spectranox\Core\Auth::user()['id'] ?? (\Spectranox\Core\Auth::apiKey()['id'] ?? null);
        }

        $prevSig = DB::value(
            "SELECT signature FROM alert_status_history WHERE alert_id = :aid AND tenant_id = :tid ORDER BY changed_at DESC, id DESC LIMIT 1",
            ['aid' => $alertId, 'tid' => $tenantId]
        ) ?? '';

        $id = Ulid::generate();
        $record = [
            'id' => $id,
            'alert_id' => $alertId,
            'tenant_id' => $tenantId,
            'old_status' => $oldStatus,
            'new_status' => $newStatus,
            'changed_by' => $changedBy,
            'reason' => $reason,
        ];

        $payload = json_encode($record, JSON_UNESCAPED_SLASHES);
        $signature = Crypto::hmac($prevSig . $payload);
        $record['signature'] = $signature;

        DB::insert('alert_status_history', $record);
    }

    public static function counts(string $tenantId): array
    {
        $row = DB::first(
            "SELECT
               SUM(CASE WHEN status IN ('open', 'new') THEN 1 ELSE 0 END) AS open,
               SUM(CASE WHEN status IN ('triaged', 'in_progress', 'acknowledged', 'investigating', 'escalated') THEN 1 ELSE 0 END) AS active,
               SUM(CASE WHEN severity='CRITICAL' AND status NOT IN ('closed','false_positive') THEN 1 ELSE 0 END) AS critical,
               SUM(CASE WHEN severity='HIGH' AND status NOT IN ('closed','false_positive') THEN 1 ELSE 0 END) AS high,
               SUM(CASE WHEN created_at >= (NOW() - INTERVAL 24 HOUR) THEN 1 ELSE 0 END) AS last_24h
             FROM alerts WHERE tenant_id = :t",
            ['t' => $tenantId]
        );
        return array_map(fn($v) => (int)($v ?? 0), $row ?? []);
    }
}
