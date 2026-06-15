<?php
/**
 * Task 20 — SOC notification system unit tests.
 *
 * Covers severity routing, alert-fatigue protection (dedup/cooldown/burst),
 * tenant isolation, acknowledge flow, per-user preferences, fleet feed,
 * HTML escaping, and the async-email no-op guard. Uses clearly-synthetic
 * TSTN_* tenant/user ids and cleans up after every test (no residue).
 */
declare(strict_types=1);

use Spectranox\Core\DB;
use Spectranox\Modules\Notifications\Inbox;

function _notif_cleanup(): void {
    DB::run("DELETE FROM notifications WHERE tenant_id LIKE 'TSTN\\_%'");
    DB::run("DELETE FROM notification_prefs WHERE user_id LIKE 'TSTN\\_%' OR tenant_id LIKE 'TSTN\\_%'");
}

return [
    'info_severity_never_notifies' => function (): void {
        _notif_cleanup();
        $r = Inbox::record(['tenant_id' => 'TSTN_A', 'severity' => 'INFO', 'title' => 'heartbeat', 'detection_id' => 'd-hb']);
        assertEquals(false, $r['created'], 'INFO must not raise a notification');
        assertEquals(0, Inbox::unreadCount('TSTN_A'), 'no unread for INFO');
        _notif_cleanup();
    },

    'creates_for_low_to_critical' => function (): void {
        _notif_cleanup();
        foreach (['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as $sev) {
            $r = Inbox::record(['tenant_id' => 'TSTN_A', 'severity' => $sev, 'title' => 't-' . $sev, 'detection_id' => 'det-' . $sev, 'id' => 'al-' . $sev]);
            assertTrue($r['created'] === true, "$sev creates a notification");
        }
        assertEquals(4, Inbox::unreadCount('TSTN_A'), 'four unread notifications');
        _notif_cleanup();
    },

    'burst_suppression_and_dedup' => function (): void {
        _notif_cleanup();
        $a = ['tenant_id' => 'TSTN_A', 'severity' => 'HIGH', 'title' => 'SQLi', 'detection_id' => 'det-sql'];
        $r1 = Inbox::record($a);
        assertTrue($r1['created'] === true, 'first alert creates notification');
        $r2 = Inbox::record($a);
        assertTrue($r2['created'] === false && $r2['suppressed'] === true, 'second within cooldown suppressed');
        Inbox::record($a);
        $cnt = (int)DB::value("SELECT cnt FROM notifications WHERE id = :i", ['i' => $r1['id']]);
        assertEquals(3, $cnt, 'burst collapsed into cnt=3 on one notification');
        assertEquals(1, Inbox::unreadCount('TSTN_A'), 'still a single notification');
        // different detection → its own notification
        $b = $a; $b['detection_id'] = 'det-xss'; $b['title'] = 'XSS';
        $rb = Inbox::record($b);
        assertTrue($rb['created'] === true, 'distinct detection creates a separate notification');
        assertEquals(2, Inbox::unreadCount('TSTN_A'), 'two distinct notifications');
        _notif_cleanup();
    },

    'tenant_isolation' => function (): void {
        _notif_cleanup();
        Inbox::record(['tenant_id' => 'TSTN_A', 'severity' => 'HIGH', 'title' => 'A1', 'detection_id' => 'dA']);
        Inbox::record(['tenant_id' => 'TSTN_B', 'severity' => 'HIGH', 'title' => 'B1', 'detection_id' => 'dB']);
        assertEquals(1, Inbox::unreadCount('TSTN_A'), 'A sees only its own');
        assertEquals(1, Inbox::unreadCount('TSTN_B'), 'B sees only its own');
        foreach (Inbox::feed('TSTN_A', 50) as $n) {
            assertTrue(strpos((string)$n['title'], 'B1') === false, 'A feed contains no B data');
        }
        $bId = (string)DB::value("SELECT id FROM notifications WHERE tenant_id = 'TSTN_B' LIMIT 1");
        assertEquals(false, Inbox::acknowledge('TSTN_A', $bId, null), 'cannot acknowledge another tenant notification');
        assertTrue(Inbox::acknowledge('TSTN_B', $bId, null) === true, 'owner can acknowledge');
        _notif_cleanup();
    },

    'acknowledge_flow' => function (): void {
        _notif_cleanup();
        $r = Inbox::record(['tenant_id' => 'TSTN_A', 'severity' => 'CRITICAL', 'title' => 'C', 'detection_id' => 'dC']);
        assertEquals(1, Inbox::unreadCount('TSTN_A'), 'one unread');
        assertTrue(Inbox::acknowledge('TSTN_A', $r['id'], 'u1') === true, 'ack succeeds');
        assertEquals(0, Inbox::unreadCount('TSTN_A'), 'unread cleared after ack');
        assertEquals(false, Inbox::acknowledge('TSTN_A', $r['id'], 'u1'), 'second ack is a no-op');
        _notif_cleanup();
    },

    'fleet_feed_spans_tenants' => function (): void {
        _notif_cleanup();
        Inbox::record(['tenant_id' => 'TSTN_A', 'severity' => 'HIGH', 'title' => 'A', 'detection_id' => 'dA']);
        Inbox::record(['tenant_id' => 'TSTN_B', 'severity' => 'HIGH', 'title' => 'B', 'detection_id' => 'dB']);
        $haveA = $haveB = false;
        foreach (Inbox::feed(null, 100) as $n) {
            if (($n['tenant_id'] ?? '') === 'TSTN_A') $haveA = true;
            if (($n['tenant_id'] ?? '') === 'TSTN_B') $haveB = true;
        }
        assertTrue($haveA && $haveB, 'fleet feed (null tenant) includes both tenants');
        assertTrue(Inbox::unreadCount(null) >= 2, 'fleet unread counts across tenants');
        _notif_cleanup();
    },

    'prefs_defaults_and_roundtrip' => function (): void {
        _notif_cleanup();
        $d = Inbox::prefs('TSTN_USER_DEFAULT');
        assertEquals(1, $d['sound_critical'], 'critical sound ON by default');
        assertEquals(0, $d['sound_high'], 'high sound OFF by default');
        assertEquals(0, $d['browser'], 'browser OFF by default');
        assertEquals(0, $d['email'], 'email OFF by default');
        $saved = Inbox::savePrefs('TSTN_USERX', 'TSTN_A', ['sound_critical' => 1, 'sound_high' => 1, 'browser' => 1, 'email' => 0]);
        assertEquals(1, $saved['sound_high'], 'save returns applied value');
        $read = Inbox::prefs('TSTN_USERX');
        assertEquals(1, $read['browser'], 'saved browser pref persists');
        assertEquals(0, $read['email'], 'email stayed off');
        // update existing row
        Inbox::savePrefs('TSTN_USERX', 'TSTN_A', ['sound_critical' => 0]);
        assertEquals(0, Inbox::prefs('TSTN_USERX')['sound_critical'], 'pref update persists');
        _notif_cleanup();
    },

    'email_html_is_escaped' => function (): void {
        $ref = new \ReflectionMethod(Inbox::class, 'emailHtml');
        $ref->setAccessible(true);
        $html = $ref->invoke(null, ['severity' => 'HIGH', 'title' => '<script>alert(1)</script>', 'body' => '<img src=x onerror=alert(1)>']);
        assertTrue(strpos($html, '<script>') === false, 'raw <script> must not appear in e-mail HTML');
        assertTrue(strpos($html, '&lt;script&gt;') !== false, 'title is HTML-escaped');
        assertTrue(strpos($html, 'onerror=alert') === false || strpos($html, '&lt;img') !== false, 'body is HTML-escaped');
    },

    'flush_emails_noop_without_smtp' => function (): void {
        if (env('MAIL_HOST', '') === '' || env('MAIL_USER', '') === '') {
            assertEquals(0, Inbox::flushEmails(10), 'no SMTP configured → flushEmails is a no-op');
        } else {
            assertTrue(true, 'SMTP configured — no-op assertion skipped');
        }
    },
];
