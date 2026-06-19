<?php
declare(strict_types=1);

namespace Spectranox\Modules\Notifications;

use Spectranox\Core\{DB, Ulid, Mail, Webhook, Logger};

/**
 * Severity-based notification router.
 *
 * Wires the previously-unused notification_channels + notifications_queue tables
 * into the alert pipeline. For every NEW alert it looks up the routing matrix for
 * the alert severity, finds ENABLED channels of each required type for the tenant,
 * dispatches synchronously via Mail / Webhook, and records every delivery attempt
 * in notifications_queue (the delivery ledger).
 *
 * Routing matrix is stored in system_settings key "notify.routing"; a safe default
 * is used if it is absent. Channel "case" is intentionally NOT handled here — case
 * creation is owned by playbooks (auto-triage for CRITICAL, high_alert_autocase for
 * HIGH) so the two never double-create a case. "dashboard" is a no-op (the alert is
 * already visible in the queue). "digest" enqueues a queued row for the worker.
 *
 * Design note: notifications_queue.channel_id is NOT NULL and status is an enum of
 * (queued, sending, sent, failed), so a ledger row is only written when a real
 * channel exists. When a required channel type has no enabled channel, the routing
 * decision is returned/logged but no synthetic row is created.
 */
final class Router
{
    private const SETTING_KEY = 'notify.routing';

    /**
     * Default severity → channel matrix (enterprise spec; Sentinel/Splunk-style).
     * 'dashboard' (in-app) + 'browser' are always delivered by the Inbox feed/bell and
     * are listed here for completeness; 'case' is handled by playbooks; 'email',
     * 'teams', 'slack', 'digest' are outbound and delivered by this Router.
     * Seeded into system_settings by cli/notify_setup.php; override there per-tenant.
     */
    private const DEFAULT_MATRIX = [
        'CRITICAL' => ['dashboard', 'browser', 'email', 'case', 'teams', 'slack'],
        'HIGH'     => ['dashboard', 'browser', 'email', 'case', 'teams'],
        'MEDIUM'   => ['dashboard', 'browser', 'digest'],
        'LOW'      => ['dashboard'],
        'INFO'     => ['dashboard'],
    ];

    /** Channel types this router can actually deliver to (others are handled elsewhere). */
    private const DELIVERY_TYPES = ['email', 'slack', 'teams', 'webhook', 'discord'];

    /**
     * Route a new alert. Returns a per-channel plan/result (never throws to caller
     * concerns — callers should still wrap in try/catch as defence in depth).
     *
     * @param array $alert  Alert row (id, tenant_id, severity, title, entities, ...).
     */
    public static function route(array $alert): array
    {
        $sev = strtoupper((string)($alert['severity'] ?? 'MEDIUM'));
        $tenantId = (string)($alert['tenant_id'] ?? '');
        $matrix = self::matrix();
        $channels = $matrix[$sev] ?? [];

        $result = ['severity' => $sev, 'routed' => $channels, 'outcomes' => []];
        if (!$tenantId || !$channels) return $result;

        [$subject, $textBody, $htmlBody] = self::compose($alert, $sev);

        foreach ($channels as $type) {
            if ($type === 'case' || $type === 'dashboard' || $type === 'browser') {
                // case -> playbooks; dashboard/browser -> delivered by the Inbox feed + bell.
                $result['outcomes'][$type] = $type === 'case' ? 'handled_by_playbook' : 'in_app_visible';
                continue;
            }
            if ($type === 'digest') {
                $result['outcomes']['digest'] = self::enqueueDigest($tenantId, $alert, $subject);
                continue;
            }
            if (!in_array($type, self::DELIVERY_TYPES, true)) {
                $result['outcomes'][$type] = 'unknown_channel_type';
                continue;
            }
            $rows = self::channelsFor($tenantId, $type);
            if (!$rows) { $result['outcomes'][$type] = 'no_enabled_channel'; continue; }
            $per = [];
            foreach ($rows as $ch) {
                $per[] = self::deliver($ch, $alert, $subject, $textBody, $htmlBody);
            }
            $result['outcomes'][$type] = $per;
        }
        return $result;
    }

    /**
     * Notify on a case SLA breach, reusing the same severity routing as alerts.
     * Idempotency is enforced by the caller (worker) via the ledger meta marker
     * "alert_id":"sla:<caseId>" that route() records on each delivery row.
     */
    public static function notifySlaBreach(array $case): array
    {
        $alertLike = [
            'id'        => 'sla:' . ($case['id'] ?? ''),
            'tenant_id' => $case['tenant_id'] ?? '',
            'severity'  => strtoupper((string)($case['severity'] ?? 'MEDIUM')),
            'title'     => 'SLA BREACH — case #' . ($case['number'] ?? '?') . ': ' . ($case['title'] ?? ''),
            'risk_score' => '',
            'mitre_technique' => '',
            'entities'  => '[]',
        ];
        return self::route($alertLike);
    }

    /** Routing matrix from system_settings (JSON), falling back to the default. */
    public static function matrix(): array
    {
        try {
            $v = DB::value("SELECT v FROM system_settings WHERE k = :k", ['k' => self::SETTING_KEY]);
            if ($v) {
                $m = json_decode((string)$v, true);
                if (is_array($m) && $m) return array_change_key_case($m, CASE_UPPER);
            }
        } catch (\Throwable $e) { /* fall through to default */ }
        return self::DEFAULT_MATRIX;
    }

    /** Enabled channels of a given type for the tenant (plus global tenant rows). */
    public static function channelsFor(string $tenantId, string $type): array
    {
        return DB::all(
            "SELECT id, type, name, config FROM notification_channels
              WHERE type = :ty AND enabled = 1 AND (tenant_id = :t OR tenant_id = '')
              ORDER BY tenant_id DESC",
            ['ty' => $type, 't' => $tenantId]
        );
    }

    /** Deliver to one channel and write a notifications_queue ledger row. */
    private static function deliver(array $channel, array $alert, string $subject, string $text, string $html): array
    {
        $cfg = json_decode((string)($channel['config'] ?? ''), true) ?: [];
        $type = (string)$channel['type'];
        $ok = false; $err = null;

        try {
            switch ($type) {
                case 'email':
                    $to = trim((string)($cfg['to'] ?? ''));
                    if ($to === '') { $err = 'channel_missing_recipient'; break; }
                    $ok = Mail::send($to, $subject, $html, $text);
                    if (!$ok) $err = 'mail_send_failed_or_unconfigured';
                    break;
                case 'slack':
                    $url = trim((string)($cfg['webhook'] ?? ''));
                    if ($url === '') { $err = 'channel_missing_webhook'; break; }
                    $r = Webhook::slack($url, $text);
                    $ok = (bool)($r['ok'] ?? false); $err = $ok ? null : ($r['error'] ?? 'slack_failed');
                    break;
                case 'teams':
                    $url = trim((string)($cfg['webhook'] ?? ''));
                    if ($url === '') { $err = 'channel_missing_webhook'; break; }
                    $r = Webhook::teams($url, $subject, $text, self::color($alert));
                    $ok = (bool)($r['ok'] ?? false); $err = $ok ? null : ($r['error'] ?? 'teams_failed');
                    break;
                case 'discord':
                case 'webhook':
                    $url = trim((string)($cfg['url'] ?? $cfg['webhook'] ?? ''));
                    if ($url === '') { $err = 'channel_missing_url'; break; }
                    $r = Webhook::post($url, ['subject' => $subject, 'text' => $text, 'alert' => self::slim($alert)]);
                    $ok = (bool)($r['ok'] ?? false); $err = $ok ? null : ($r['error'] ?? 'webhook_failed');
                    break;
                default:
                    $err = 'unsupported_type';
            }
        } catch (\Throwable $e) {
            $ok = false; $err = 'exception:' . $e->getMessage();
        }

        self::ledger($channel['id'], (string)$alert['tenant_id'], $subject, $text, [
            'alert_id' => $alert['id'] ?? null,
            'severity' => $alert['severity'] ?? null,
            'type'     => $type,
        ], $ok ? 'sent' : 'failed', $err);

        return ['channel' => $channel['name'] ?? $type, 'status' => $ok ? 'sent' : 'failed', 'error' => $err];
    }

    /** MEDIUM digest: queue a row for the worker to batch (needs an email channel). */
    private static function enqueueDigest(string $tenantId, array $alert, string $subject): string
    {
        $email = self::channelsFor($tenantId, 'email');
        if (!$email) return 'no_email_channel_for_digest';
        self::ledger($email[0]['id'], $tenantId, '[DIGEST] ' . $subject, (string)($alert['title'] ?? ''), [
            'alert_id' => $alert['id'] ?? null,
            'severity' => $alert['severity'] ?? null,
            'kind'     => 'digest',
        ], 'queued', null);
        return 'queued_for_digest';
    }

    /**
     * Flush queued digest rows into a single summary email per tenant.
     * Intended to be called periodically by the worker. Returns rows flushed.
     */
    public static function flushDigest(?string $tenantId = null): int
    {
        $w = "status = 'queued' AND meta LIKE '%\"kind\":\"digest\"%'";
        $p = [];
        if ($tenantId) { $w .= " AND tenant_id = :t"; $p['t'] = $tenantId; }
        $rows = DB::all("SELECT * FROM notifications_queue WHERE $w ORDER BY tenant_id, created_at LIMIT 500", $p);
        if (!$rows) return 0;

        $byTenant = [];
        foreach ($rows as $r) $byTenant[$r['tenant_id']][] = $r;

        $flushed = 0;
        foreach ($byTenant as $tid => $items) {
            $email = self::channelsFor((string)$tid, 'email');
            if (!$email) continue;
            $cfg = json_decode((string)$email[0]['config'], true) ?: [];
            $to = trim((string)($cfg['to'] ?? ''));
            $lines = array_map(fn($i) => '• ' . $i['body'], $items);
            $html = '<h3>Spectranox alert digest</h3><p>' . count($items) . ' MEDIUM alert(s):</p><ul><li>'
                  . implode('</li><li>', array_map('htmlspecialchars', array_map(fn($i) => (string)$i['body'], $items))) . '</li></ul>';
            $sent = $to !== '' ? Mail::send($to, 'Spectranox alert digest (' . count($items) . ')', $html, implode("\n", $lines)) : false;
            $status = $sent ? 'sent' : 'failed';
            $err = $sent ? null : 'digest_email_unconfigured';
            foreach ($items as $i) {
                DB::update('notifications_queue',
                    ['status' => $status, 'sent_at' => $sent ? date('Y-m-d H:i:s') : null, 'last_error' => $err, 'attempts' => ((int)$i['attempts']) + 1],
                    ['id' => $i['id']]);
                $flushed++;
            }
        }
        return $flushed;
    }

    /**
     * Deliver NEW HIGH/CRITICAL dashboard notifications to outbound channels
     * (Slack/Teams/webhook/email-channel) via the severity matrix. Idempotent via
     * notifications.routed_at. Called by the worker; the worker gates this on the
     * existence of ≥1 enabled channel, so it is a pure no-op when unconfigured.
     * Per-channel HTTP delivery already retries 3× with backoff (core\Webhook).
     */
    public static function flushChannels(int $limit = 50): int
    {
        $limit = max(1, min(200, $limit));
        $rows = DB::all(
            "SELECT id, tenant_id, alert_id, severity, title, body FROM notifications
              WHERE routed_at IS NULL AND severity IN ('HIGH','CRITICAL')
                AND created_at > (NOW() - INTERVAL 1 DAY)
              ORDER BY created_at ASC LIMIT $limit"
        );
        $routed = 0;
        foreach ($rows as $n) {
            // Reconstruct alert context for the router (full row if still present).
            $alert = !empty($n['alert_id']) ? DB::first("SELECT * FROM alerts WHERE id = :i", ['i' => $n['alert_id']]) : null;
            if (!$alert) {
                $alert = ['id' => ($n['alert_id'] ?: $n['id']), 'tenant_id' => $n['tenant_id'],
                          'severity' => $n['severity'], 'title' => $n['title'], 'description' => $n['body'], 'entities' => '{}'];
            }
            try { self::route($alert); }
            catch (\Throwable $e) { Logger::warn('channel_route_failed', ['id' => $n['id'], 'err' => $e->getMessage()]); }
            // Mark handled (per-channel retries are internal to Webhook; ledger records outcomes).
            DB::update('notifications', ['routed_at' => date('Y-m-d H:i:s')], ['id' => $n['id']]);
            $routed++;
        }
        return $routed;
    }

    private static function ledger(string $channelId, string $tenantId, string $subject, string $body, array $meta, string $status, ?string $err): void
    {
        try {
            DB::insert('notifications_queue', [
                'id'         => Ulid::generate(),
                'tenant_id'  => $tenantId,
                'channel_id' => $channelId,
                'subject'    => substr($subject, 0, 255),
                'body'       => $body,
                'meta'       => json_encode($meta, JSON_UNESCAPED_SLASHES),
                'status'     => $status,
                'attempts'   => $status === 'queued' ? 0 : 1,
                'last_error' => $err,
                'sent_at'    => $status === 'sent' ? date('Y-m-d H:i:s') : null,
            ]);
        } catch (\Throwable $e) {
            Logger::warn('notify_ledger_failed', ['err' => $e->getMessage()]);
        }
    }

    /** Build subject + text + html bodies from an alert. */
    private static function compose(array $alert, string $sev): array
    {
        $title = (string)($alert['title'] ?? 'Security alert');
        $ents = $alert['entities'] ?? [];
        if (is_string($ents)) $ents = json_decode($ents, true) ?: [];
        $ip = $ents['ips'][0] ?? '';
        $risk = $alert['risk_score'] ?? '';
        $tech = $alert['mitre_technique'] ?? '';
        $id = $alert['id'] ?? '';
        $subject = "[$sev] $title";
        $text = "Spectranox $sev alert\n"
              . "Title: $title\n"
              . ($ip ? "Source: $ip\n" : '')
              . ($tech ? "MITRE: $tech\n" : '')
              . ($risk !== '' ? "Risk: $risk\n" : '')
              . "Alert ID: $id\n"
              . "Time: " . date('c');
        $html = '<h3>Spectranox ' . htmlspecialchars($sev) . ' alert</h3>'
              . '<p><b>' . htmlspecialchars($title) . '</b></p><ul>'
              . ($ip ? '<li>Source: ' . htmlspecialchars($ip) . '</li>' : '')
              . ($tech ? '<li>MITRE: ' . htmlspecialchars((string)$tech) . '</li>' : '')
              . ($risk !== '' ? '<li>Risk: ' . htmlspecialchars((string)$risk) . '</li>' : '')
              . '<li>Alert ID: ' . htmlspecialchars((string)$id) . '</li>'
              . '<li>Time: ' . date('c') . '</li></ul>';
        return [$subject, $text, $html];
    }

    private static function color(array $alert): string
    {
        return match (strtoupper((string)($alert['severity'] ?? ''))) {
            'CRITICAL' => 'C00000', 'HIGH' => 'C55A11', 'MEDIUM' => 'BF8F00', 'LOW' => '538135', default => '2E75B6',
        };
    }

    private static function slim(array $alert): array
    {
        return [
            'id' => $alert['id'] ?? null,
            'severity' => $alert['severity'] ?? null,
            'title' => $alert['title'] ?? null,
            'mitre_technique' => $alert['mitre_technique'] ?? null,
        ];
    }
}
