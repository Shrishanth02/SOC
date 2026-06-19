<?php
declare(strict_types=1);

namespace Spectranox\Modules\Notifications;

use Spectranox\Core\{DB, Ulid, Mail, Logger};

/**
 * In-app SOC notification feed ("Dashboard notifications") + per-user preferences.
 *
 * Alert-fatigue protection is enforced HERE, not in the alert pipeline:
 *   - Dedup/burst suppression: alerts sharing a dedup key (tenant + severity +
 *     detection/title) within COOLDOWN_SECONDS collapse into ONE notification whose
 *     `cnt` increments. The underlying alert records are never altered.
 *   - INFO severity never raises a notification (heartbeats etc. stay silent).
 *
 * Security: notification text is stored raw and rendered with HTML-escaping at the
 * edge (Alpine x-text in the UI; htmlspecialchars in e-mail). All reads/writes are
 * tenant-scoped. No notification content is ever interpolated into HTML server-side
 * except through htmlspecialchars().
 */
final class Inbox
{
    /** Burst-suppression / cooldown window (seconds) per dedup key. */
    public const COOLDOWN_SECONDS = 300;

    private const PREF_DEFAULTS = ['sound_critical' => 1, 'sound_high' => 0, 'browser' => 0, 'email' => 0];

    /**
     * Record an in-app notification for a NEW alert (called from the guarded
     * AlertManager hook). Returns ['created'=>bool,'suppressed'=>bool,'id'=>?string].
     * Cheap: one indexed SELECT + one INSERT/UPDATE. Never throws to the caller path.
     */
    public static function record(array $alert): array
    {
        $sev = strtoupper((string)($alert['severity'] ?? 'MEDIUM'));
        // Dashboard channel covers LOW..CRITICAL; INFO never notifies.
        if (!in_array($sev, ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'], true)) {
            return ['created' => false, 'suppressed' => false, 'id' => null];
        }
        $tid = (string)($alert['tenant_id'] ?? '');
        if ($tid === '') return ['created' => false, 'suppressed' => false, 'id' => null];

        $title = mb_substr((string)($alert['title'] ?? 'Security alert'), 0, 255);
        $body  = self::body($alert);
        $dedup = hash('sha256', $tid . '|' . $sev . '|' . (string)($alert['detection_id'] ?? $alert['title'] ?? ''));

        $existing = DB::first(
            "SELECT id, cnt FROM notifications
              WHERE tenant_id = :t AND dedup_key = :d
                AND created_at > (NOW() - INTERVAL :w SECOND)
              ORDER BY created_at DESC LIMIT 1",
            ['t' => $tid, 'd' => $dedup, 'w' => self::COOLDOWN_SECONDS]
        );
        if ($existing) {
            DB::update('notifications',
                ['cnt' => ((int)$existing['cnt']) + 1, 'last_seen_at' => date('Y-m-d H:i:s')],
                ['id' => $existing['id']]);
            return ['created' => false, 'suppressed' => true, 'id' => $existing['id']];
        }

        $id = Ulid::generate();
        DB::insert('notifications', [
            'id'           => $id,
            'tenant_id'    => $tid,
            'alert_id'     => $alert['id'] ?? null,
            'severity'     => $sev,
            'title'        => $title,
            'body'         => $body,
            'dedup_key'    => $dedup,
            'cnt'          => 1,
            'status'       => 'unread',
            'created_at'   => date('Y-m-d H:i:s'),
            'last_seen_at' => date('Y-m-d H:i:s'),
        ]);
        return ['created' => true, 'suppressed' => false, 'id' => $id];
    }

    /** Compact human summary line for a notification (plain text; escaped at render). */
    public static function body(array $a): string
    {
        $ents = $a['entities'] ?? [];
        if (is_string($ents)) $ents = json_decode($ents, true) ?: [];
        $ip   = $ents['ips'][0] ?? ($ents['users'][0] ?? ($ents['hosts'][0] ?? ''));
        $tech = (string)($a['mitre_technique'] ?? '');
        $bits = [];
        if ($ip)   $bits[] = 'src ' . $ip;
        if ($tech) $bits[] = $tech;
        return mb_substr(implode('  ·  ', $bits), 0, 1000);
    }

    /**
     * Feed: unread first, then most recent. $tenantId === null = fleet view
     * (super_admin operator console) with the client name attached to each row;
     * otherwise strictly tenant-scoped (enforced for analysts).
     */
    public static function feed(?string $tenantId, int $limit = 50): array
    {
        $limit = max(1, min(100, $limit));
        if ($tenantId === null) {
            return DB::all(
                "SELECT n.id, n.tenant_id, t.name AS client, n.alert_id, n.severity, n.title, n.body, n.cnt,
                        n.status, n.acknowledged_at, n.created_at, n.last_seen_at
                   FROM notifications n LEFT JOIN tenants t ON t.id = n.tenant_id
                  ORDER BY (n.status = 'unread') DESC, n.created_at DESC LIMIT $limit"
            );
        }
        return DB::all(
            "SELECT id, alert_id, severity, title, body, cnt, status, acknowledged_at, created_at, last_seen_at
               FROM notifications WHERE tenant_id = :t
              ORDER BY (status = 'unread') DESC, created_at DESC LIMIT $limit",
            ['t' => $tenantId]
        );
    }

    public static function unreadCount(?string $tenantId): int
    {
        if ($tenantId === null) {
            return (int)DB::value("SELECT COUNT(*) FROM notifications WHERE status = 'unread'");
        }
        return (int)DB::value("SELECT COUNT(*) FROM notifications WHERE tenant_id = :t AND status = 'unread'", ['t' => $tenantId]);
    }

    public static function acknowledge(?string $tenantId, string $id, ?string $userId): bool
    {
        if ($tenantId === null) {
            $n = DB::run("UPDATE notifications SET status='acknowledged', acknowledged_at=NOW(), acknowledged_by=:u WHERE id=:i AND status='unread'",
                ['u' => $userId, 'i' => $id])->rowCount();
        } else {
            $n = DB::run("UPDATE notifications SET status='acknowledged', acknowledged_at=NOW(), acknowledged_by=:u WHERE id=:i AND tenant_id=:t AND status='unread'",
                ['u' => $userId, 'i' => $id, 't' => $tenantId])->rowCount();
        }
        return $n > 0;
    }

    public static function acknowledgeAll(?string $tenantId, ?string $userId): int
    {
        if ($tenantId === null) {
            return DB::run("UPDATE notifications SET status='acknowledged', acknowledged_at=NOW(), acknowledged_by=:u WHERE status='unread'",
                ['u' => $userId])->rowCount();
        }
        return DB::run("UPDATE notifications SET status='acknowledged', acknowledged_at=NOW(), acknowledged_by=:u WHERE tenant_id=:t AND status='unread'",
            ['u' => $userId, 't' => $tenantId])->rowCount();
    }

    /**
     * Clear (delete) notifications from the feed. $tenantId === null = fleet
     * (super_admin) clears all clients; otherwise strictly the current tenant.
     * This removes only the derived in-app notification rows — the underlying
     * alerts in the `alerts` table are never touched. Returns rows removed.
     */
    public static function clear(?string $tenantId): int
    {
        if ($tenantId === null) {
            return DB::run("DELETE FROM notifications")->rowCount();
        }
        return DB::run("DELETE FROM notifications WHERE tenant_id = :t", ['t' => $tenantId])->rowCount();
    }

    // ───────────────────────── per-user preferences ─────────────────────────

    public static function prefs(string $userId): array
    {
        $r = DB::first("SELECT sound_critical, sound_high, browser, email FROM notification_prefs WHERE user_id = :u", ['u' => $userId]);
        if (!$r) return self::PREF_DEFAULTS;
        return array_map('intval', $r);
    }

    public static function savePrefs(string $userId, string $tenantId, array $p): array
    {
        $vals = [
            'sound_critical' => !empty($p['sound_critical']) ? 1 : 0,
            'sound_high'     => !empty($p['sound_high'])     ? 1 : 0,
            'browser'        => !empty($p['browser'])        ? 1 : 0,
            'email'          => !empty($p['email'])          ? 1 : 0,
        ];
        if (DB::value("SELECT user_id FROM notification_prefs WHERE user_id = :u", ['u' => $userId])) {
            DB::update('notification_prefs', $vals + ['updated_at' => date('Y-m-d H:i:s')], ['user_id' => $userId]);
        } else {
            DB::insert('notification_prefs', $vals + ['user_id' => $userId, 'tenant_id' => $tenantId, 'updated_at' => date('Y-m-d H:i:s')]);
        }
        return $vals;
    }

    // ───────────────────────── async e-mail (worker) ─────────────────────────

    /**
     * Worker step: e-mail HIGH/CRITICAL notifications. Recipients:
     *   - the tenant's users who enabled the e-mail preference, PLUS
     *   - the central MSSP SOC mailbox (MAIL_TO_SOC) for HIGH+CRITICAL, and
     *   - incident-response (MAIL_TO_IR) for CRITICAL — so an alert is NEVER
     *     left un-emailed just because a tenant has no opted-in user.
     * Fully asynchronous (never on the alert path). No-op when SMTP is unset.
     * Delivery is at-least-once: the row is marked sent only when ≥1 recipient
     * succeeds; a TOTAL failure (e.g. SMTP outage) leaves it for the next run,
     * bounded by the 1-day window above — no permanent silent drop, no dupe storm.
     */
    public static function flushEmails(int $limit = 50): int
    {
        if (!env('MAIL_HOST', '') || !env('MAIL_USER', '')) return 0; // SMTP not configured
        $limit = max(1, min(200, $limit));
        $rows = DB::all(
            "SELECT id, tenant_id, alert_id, severity, title, body, created_at FROM notifications
              WHERE email_sent_at IS NULL AND severity IN ('HIGH','CRITICAL')
                AND created_at > (NOW() - INTERVAL 1 DAY)
              ORDER BY created_at ASC LIMIT $limit"
        );
        $socTo   = trim((string) env('MAIL_TO_SOC', ''));
        $irTo    = trim((string) env('MAIL_TO_IR', ''));
        $adminTo = trim((string) env('MAIL_TO_ADMIN', ''));   // always-CC ops/admin mailbox (HIGH+CRITICAL)
        $sent = 0;
        foreach ($rows as $n) {
            // Build the de-duplicated recipient set for this notification.
            $recipients = [];
            foreach (DB::all(
                "SELECT u.email FROM users u JOIN notification_prefs p ON p.user_id = u.id
                  WHERE u.tenant_id = :t AND u.status = 'active' AND p.email = 1 AND u.email IS NOT NULL",
                ['t' => $n['tenant_id']]
            ) as $u) {
                $e = strtolower(trim((string)$u['email']));
                if ($e !== '') $recipients[$e] = (string)$u['email'];
            }
            if ($socTo !== '')   $recipients[strtolower($socTo)] = $socTo;                                // SOC: HIGH+CRITICAL
            if ($adminTo !== '') $recipients[strtolower($adminTo)] = $adminTo;                            // Admin/ops CC: HIGH+CRITICAL
            if ($n['severity'] === 'CRITICAL' && $irTo !== '') $recipients[strtolower($irTo)] = $irTo;     // IR: CRITICAL only

            if (!$recipients) {
                // No recipient configured at all — record and move on (avoid infinite loop).
                Logger::warn('notif_email_no_recipients', ['id' => $n['id'], 'tenant' => $n['tenant_id']]);
                DB::update('notifications', ['email_sent_at' => date('Y-m-d H:i:s')], ['id' => $n['id']]);
                continue;
            }

            $mail  = EmailTemplate::render($n);   // premium MSSP incident email (presentation only)
            $anyOk = false;
            foreach ($recipients as $addr) {
                try {
                    $ok = Mail::send($addr, $mail['subject'], $mail['html'], $mail['text']);
                    if ($ok) { $anyOk = true; }
                    else { Logger::warn('notif_email_send_failed', ['id' => $n['id'], 'to' => $addr, 'err' => Mail::$lastError]); }
                } catch (\Throwable $e) {
                    Logger::warn('notif_email_exception', ['id' => $n['id'], 'to' => $addr, 'err' => $e->getMessage()]);
                }
            }
            if ($anyOk) {
                DB::update('notifications', ['email_sent_at' => date('Y-m-d H:i:s')], ['id' => $n['id']]);
                $sent++;
            } else {
                Logger::warn('notif_email_all_failed_will_retry', ['id' => $n['id']]); // leave email_sent_at NULL → retry next run
            }
        }
        return $sent;
    }

    private static function emailHtml(array $n): string
    {
        $h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
        return '<h3>Spectranox ' . $h($n['severity']) . ' alert</h3>'
             . '<p><b>' . $h($n['title']) . '</b></p>'
             . '<p>' . $h($n['body']) . '</p>';
    }
}
