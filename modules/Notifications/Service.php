<?php
declare(strict_types=1);

namespace Spectranox\Modules\Notifications;

/**
 * Single entry point invoked (guarded) from the alert pipeline for each NEW alert.
 *
 * Severity routing (spec):
 *   CRITICAL/HIGH → Dashboard + Email + Case
 *   MEDIUM/LOW    → Dashboard
 *
 * Responsibilities are deliberately split so the alert hot path stays cheap:
 *   - Dashboard (in-app)   : handled here, synchronously, but only a tiny indexed
 *                            INSERT/UPDATE with built-in burst suppression (Inbox).
 *   - Email (CRIT/HIGH)    : handled ASYNCHRONOUSLY by the worker (Inbox::flushEmails)
 *                            reading the same notification rows — no SMTP on the path.
 *   - Case (CRIT/HIGH)     : handled by the existing auto-triage / high-auto-case
 *                            playbooks (worker) — unchanged.
 *   - Slack/Teams/Discord/Webhook/PagerDuty/OpsGenie : future-ready outbound via the
 *                            existing channel store + Router (not in the default path).
 *
 * This method must never throw into the caller; callers also wrap it in try/catch.
 */
final class Service
{
    public static function dispatch(array $alert): array
    {
        // Dashboard notification + alert-fatigue protection (dedup/cooldown/burst).
        // Email (CRIT/HIGH) is delivered later by the worker from this same record;
        // Case (CRIT/HIGH) is opened by the existing playbooks. Nothing else runs
        // on the alert path, so event ingestion / detection are unaffected.
        return Inbox::record($alert);
    }
}
