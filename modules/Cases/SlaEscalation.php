<?php
declare(strict_types=1);

namespace Spectranox\Modules\Cases;

use Spectranox\Core\{DB, Mail, Audit, Logger};
use Spectranox\Modules\Notifications\Router;

/**
 * SLA breach escalation.
 *
 * Runs every worker cycle, independent of notification_channels configuration
 * (the old SLA sweep was gated behind ≥1 enabled channel — with none configured
 * it never fired, so 248 overdue cases produced 0 escalations). This delivers via
 * the VERIFIED direct SMTP path (MAIL_TO_SOC, +MAIL_TO_IR for CRITICAL) and ALSO
 * fans out to Router channels when any are enabled (Router behaviour preserved).
 * Idempotent via cases.escalated_at — one escalation per breach.
 */
final class SlaEscalation
{
    /** Recipients for a severity: SOC always; incident-response for CRITICAL. Pure/testable. */
    public static function recipientsFor(string $severity, string $socTo, string $irTo): array
    {
        $r = [];
        $socTo = trim($socTo); $irTo = trim($irTo);
        if ($socTo !== '') $r[strtolower($socTo)] = $socTo;
        if (strtoupper($severity) === 'CRITICAL' && $irTo !== '') $r[strtolower($irTo)] = $irTo;
        return array_values($r);
    }

    public static function run(int $limit = 25): int
    {
        $limit = max(1, min(100, $limit));
        $socTo = (string) env('MAIL_TO_SOC', '');
        $irTo  = (string) env('MAIL_TO_IR', '');
        $hasChannels = (int) DB::value("SELECT COUNT(*) FROM notification_channels WHERE enabled = 1") > 0;

        $rows = DB::all(
            "SELECT id, tenant_id, number, title, severity, sla_due_at FROM cases
              WHERE status <> 'closed' AND escalated_at IS NULL
                AND sla_due_at IS NOT NULL AND sla_due_at < NOW()
              ORDER BY sla_due_at ASC LIMIT $limit"
        );

        $sent = 0;
        foreach ($rows as $c) {
            $sev    = strtoupper((string)$c['severity']);
            $recips = self::recipientsFor($sev, $socTo, $irTo);
            $client = (string) DB::value("SELECT name FROM tenants WHERE id = :i", ['i' => $c['tenant_id']]);
            $h      = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8');
            $subject = "[SLA BREACH] Case #{$c['number']} {$sev} — " . substr((string)$c['title'], 0, 120);
            $text = "SLA BREACH\nClient: $client\nCase #{$c['number']} ($sev)\n{$c['title']}\nSLA due: {$c['sla_due_at']} (OVERDUE)\n";
            $html = '<h3>SLA Breach — Case #' . $h($c['number']) . ' (' . $h($sev) . ')</h3>'
                  . '<p><b>' . $h($c['title']) . '</b></p>'
                  . '<p>Client: ' . $h($client) . '<br>SLA due: ' . $h($c['sla_due_at']) . ' — <b>OVERDUE</b></p>';

            $delivered = false;
            foreach ($recips as $addr) {
                try {
                    if (Mail::send($addr, $subject, $html, $text)) $delivered = true;
                    else Logger::warn('sla_email_failed', ['case' => $c['id'], 'to' => $addr, 'err' => Mail::$lastError]);
                } catch (\Throwable $e) {
                    Logger::warn('sla_email_exception', ['case' => $c['id'], 'err' => $e->getMessage()]);
                }
            }
            // Preserve existing Router channel delivery when channels are configured.
            if ($hasChannels) {
                try { Router::notifySlaBreach($c); $delivered = true; }
                catch (\Throwable $e) { Logger::warn('sla_router_failed', ['case' => $c['id'], 'err' => $e->getMessage()]); }
            }

            if ($delivered) {
                DB::run("UPDATE cases SET escalated_at = NOW() WHERE id = :i", ['i' => $c['id']]);
                Audit::log('case.sla_escalated', 'case', (string)$c['id'], 'success',
                    ['severity' => $sev, 'recipients' => $recips, 'via_channels' => $hasChannels]);
                $sent++;
            } elseif (!$recips && !$hasChannels) {
                // Nothing configured to notify — mark handled to avoid an infinite loop, but log + audit the gap.
                Logger::warn('sla_no_target', ['case' => $c['id']]);
                DB::run("UPDATE cases SET escalated_at = NOW() WHERE id = :i", ['i' => $c['id']]);
                Audit::log('case.sla_escalated', 'case', (string)$c['id'], 'failure', ['reason' => 'no_target_configured']);
            } else {
                // Transient total failure (e.g. SMTP down) — leave NULL → retry next run.
                Logger::warn('sla_escalation_all_failed', ['case' => $c['id']]);
            }
        }
        return $sent;
    }
}
