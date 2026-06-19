<?php
/**
 * Spectranox scheduled worker — CloudLinux/Shared-hosting friendly.
 *
 * Cron (every minute):
 *   * * * * * cd /home/user/domains/example.com/public_html/soctool && /usr/bin/php cli/worker.php >> storage/logs/worker.log 2>&1
 *
 * Self-budgeted: bails before WORKER_BUDGET_SECONDS so CloudLinux LVE
 * doesn't kill us mid-cycle. Each cycle drains as much queued work as it
 * can; whatever it didn't finish gets picked up on the next minute.
 */
declare(strict_types=1);

define('BASE_PATH', dirname(__DIR__));
require BASE_PATH . '/config/bootstrap.php';

use Spectranox\Core\{DB, Logger, RateLimit};
use Spectranox\Modules\Detection\Correlation;
use Spectranox\Modules\Detection\PerformanceScorer;
use Spectranox\Modules\UEBA\Baseline;
use Spectranox\Modules\UEBA\BehaviorScorer;
use Spectranox\Modules\UEBA\PeerGroup;
use Spectranox\Modules\UEBA\EntityRisk;
use Spectranox\Modules\Intel\FeedRunner;
use Spectranox\Modules\Playbooks\Engine as PlaybookEngine;
use Spectranox\Modules\Assets\Manager as Assets;
use Spectranox\Modules\EDR\CommandQueue;

$start = microtime(true);
$budget = (int)env('WORKER_BUDGET_SECONDS', '45');
$deadline = $start + $budget;

$minute = (int)date('i');
$hour   = (int)date('G');

function remaining(float $deadline): float { return max(0, $deadline - microtime(true)); }
function expired(float $deadline): bool    { return microtime(true) >= $deadline; }

$stats = [
    'playbook_runs'      => 0,
    'correlation_alerts' => 0,
    'expired_commands'   => 0,
    'stale_agents'       => 0,
    'ueba_baselines'     => 0,
    'intel_imported'     => 0,
    'retention_deleted'  => 0,
    'aborted'            => false,
];

try {
    // ─── Always-run, cheap ───
    $stats['playbook_runs']    = PlaybookEngine::runQueued(25);
    $stats['expired_commands'] = CommandQueue::expireOld();
    $stats['stale_agents']     = Assets::markStaleAgents(15);
    RateLimit::gc();

    // ─── Async per-user e-mail for CRITICAL/HIGH dashboard notifications.
    // No-op unless SMTP is configured; keeps all e-mail off the alert hot path. ───
    try { $stats['notif_emails'] = \Spectranox\Modules\Notifications\Inbox::flushEmails(50); }
    catch (\Throwable $e) { Logger::warn('notif_email_flush_failed', ['err' => $e->getMessage()]); }

    // ─── Outbound channel delivery (Slack / Teams / webhook) for new HIGH/CRITICAL
    // notifications via the severity router. Idempotent (notifications.routed_at);
    // skipped entirely when no delivery channel is enabled (nothing to deliver to). ───
    try {
      if ((int)DB::value("SELECT COUNT(*) FROM notification_channels WHERE enabled = 1 AND type IN ('slack','teams','webhook','discord','email')") > 0) {
        $stats['notif_channels'] = \Spectranox\Modules\Notifications\Router::flushChannels(50);
      }
    } catch (\Throwable $e) { Logger::warn('notif_channel_flush_failed', ['err' => $e->getMessage()]); }

    // ─── SLA breach escalation notifications (idempotent via the notifications
    // ledger). Notifies once per overdue case via the severity router. Skipped
    // entirely when no delivery channel is enabled (nothing to deliver to). ───
    try {
      if ((int)DB::value("SELECT COUNT(*) FROM notification_channels WHERE enabled = 1") > 0) {
        $overdue = DB::all(
            "SELECT id, tenant_id, number, title, severity FROM cases
              WHERE status NOT IN ('closed') AND sla_due_at IS NOT NULL AND sla_due_at < NOW()
              ORDER BY sla_due_at LIMIT 50"
        );
        foreach ($overdue as $c) {
            if (expired($deadline)) break;
            $seen = (int)DB::value(
                "SELECT COUNT(*) FROM notifications_queue WHERE tenant_id = :t AND meta LIKE :m",
                ['t' => $c['tenant_id'], 'm' => '%"alert_id":"sla:' . $c['id'] . '"%']
            );
            if ($seen > 0) continue;
            \Spectranox\Modules\Notifications\Router::notifySlaBreach($c);
            $stats['sla_notified'] = ($stats['sla_notified'] ?? 0) + 1;
        }
      }
    } catch (\Throwable $e) { Logger::warn('sla_sweep_failed', ['err' => $e->getMessage()]); }

    if (expired($deadline)) throw new \RuntimeException('budget_exhausted_early');

    // ─── Correlation per tenant ───
    // Process up to N tenants; remember where we stopped so next minute resumes
    $stateFile = BASE_PATH . '/storage/cache/worker_cursor.json';
    $cursor = is_file($stateFile) ? (json_decode((string)file_get_contents($stateFile), true) ?: []) : [];
    $lastTenant = $cursor['last_tenant'] ?? '';

    $tenants = DB::all("SELECT id FROM tenants WHERE status='active' AND id > :c ORDER BY id LIMIT 50", ['c' => $lastTenant]);
    if (!$tenants && $lastTenant) {
        // Wrapped around — reset cursor
        $tenants = DB::all("SELECT id FROM tenants WHERE status='active' ORDER BY id LIMIT 50");
        $cursor['last_tenant'] = '';
    }

    $processed = '';
    foreach ($tenants as $t) {
        if (expired($deadline)) { $stats['aborted'] = true; break; }
        $stats['correlation_alerts'] += Correlation::run($t['id']);
        $processed = $t['id'];
    }
    $cursor['last_tenant'] = $processed;
    @file_put_contents($stateFile, json_encode($cursor));

    // ─── Hourly: UEBA + intel (at minute 5 only) ───
    if ($minute === 5 && !expired($deadline)) {
        $stats['ueba_baselines'] = Baseline::rebuildAllTenants();
    }
    // UEBA 2.0: behavioral risk scoring + peer-group analysis (minute 25).
    if ($minute === 25 && !expired($deadline)) {
        try { $stats['ueba_scored'] = BehaviorScorer::runAllTenants(); } catch (\Throwable $e) { Logger::warn('ueba_score_failed', ['err' => $e->getMessage()]); }
        try { $stats['ueba_peer_groups'] = PeerGroup::runAllTenants(); } catch (\Throwable $e) { Logger::warn('ueba_peer_failed', ['err' => $e->getMessage()]); }
    }
    // Unified per-entity composite risk (Task 13) — aggregates behavioral risk +
    // alert pressure + ASM exposure + intel + attack-chain context. Runs at minute
    // 26, after BehaviorScorer/PeerGroup have refreshed the behavioral scores.
    if ($minute === 26 && !expired($deadline)) {
        try { $stats['entity_risk'] = EntityRisk::runAllTenants(); } catch (\Throwable $e) { Logger::warn('entity_risk_failed', ['err' => $e->getMessage()]); }
    }
    // ASM: asset exposure recompute (Task 11), minute 45.
    if ($minute === 45 && !expired($deadline)) {
        try {
            $exp = 0;
            foreach (DB::all("SELECT id FROM tenants WHERE status='active'") as $t) {
                $exp += \Spectranox\Modules\ASM\Exposure::recomputeAll($t['id']);
                if (expired($deadline)) break;
            }
            $stats['exposure_scored'] = $exp;
        } catch (\Throwable $e) { Logger::warn('exposure_recompute_failed', ['err' => $e->getMessage()]); }
    }
    // ASM 2.0: TLS certificate inventory + expiry monitoring (Task 12), minute 47.
    if ($minute === 47 && !expired($deadline)) {
        try {
            $certs = 0;
            foreach (DB::all("SELECT id FROM tenants WHERE status='active'") as $t) {
                $certs += \Spectranox\Modules\ASM\Certificates::recomputeAll($t['id']);
                if (expired($deadline)) break;
            }
            $stats['certs_scanned'] = $certs;
        } catch (\Throwable $e) { Logger::warn('cert_scan_failed', ['err' => $e->getMessage()]); }
    }
    if ($minute === 5 && !expired($deadline)) {
        $stats['intel_imported'] = FeedRunner::runDue();
    }
    // ─── MEDIUM-alert digest flush (minute 20) — batches queued digest rows
    // into one summary email per tenant via the notification router. ───
    if ($minute === 20 && !expired($deadline)) {
        try { $stats['digest_flushed'] = \Spectranox\Modules\Notifications\Router::flushDigest(); }
        catch (\Throwable $e) { Logger::warn('digest_flush_failed', ['err' => $e->getMessage()]); }
    }
    // IOC aging + scoring maintenance (Task 7), hourly at minute 35.
    if ($minute === 35 && !expired($deadline)) {
        try { $aged = \Spectranox\Modules\Intel\Aging::run(); $stats['ioc_scored'] = $aged['scored']; $stats['ioc_retired'] = $aged['retired']; }
        catch (\Throwable $e) { Logger::warn('ioc_aging_failed', ['err' => $e->getMessage()]); }
    }

    // ─── Hourly: detection rule performance scoring (minute 15) ───
    if ($minute === 15 && !expired($deadline)) {
        try { $stats['perf_scored'] = PerformanceScorer::recomputeAll(); }
        catch (\Throwable $e) { Logger::warn('perf_recompute_failed', ['err' => $e->getMessage()]); }
    }

    // ─── Hourly: detection QUALITY + alert-fatigue + layer (Task 1, minute 50) ───
    if ($minute === 50 && !expired($deadline)) {
        try { $stats['detections_scored'] = \Spectranox\Modules\Detection\Quality::recompute(); }
        catch (\Throwable $e) { Logger::warn('detection_quality_failed', ['err' => $e->getMessage()]); }
    }

    // ─── Daily 02:10 retention — every growth table pruned in bounded batches
    // so a large backlog can never lock a table or blow the worker budget. ───
    if ($hour === 2 && $minute === 10 && !expired($deadline)) {
        $batch = 5000;
        // table => [date_column, env_key, default_days]
        $retain = [
            'events'        => ['received_at', 'RETENTION_EVENTS', 90],
            'alerts'        => ['created_at',  'RETENTION_ALERTS', 365],
            'audit_log'     => ['occurred_at', 'RETENTION_AUDIT',  2555],
            'login_history' => ['occurred_at', 'RETENTION_LOGINS', 180],
        ];
        foreach ($retain as $tbl => [$col, $envKey, $def]) {
            if (expired($deadline)) break;
            $days = (int)env($envKey, (string)$def);
            $loops = 0;
            do {
                $n = DB::run("DELETE FROM `$tbl` WHERE `$col` < NOW() - INTERVAL :d DAY LIMIT $batch", ['d' => $days])->rowCount();
                $stats['retention_deleted'] += $n;
                $loops++;
            } while ($n === $batch && $loops < 10 && !expired($deadline));
        }
    }

    // ─── Log rotation — keep worker.log itself from filling the inode quota ───
    $logFile = BASE_PATH . '/storage/logs/worker.log';
    if (is_file($logFile) && filesize($logFile) > 50 * 1024 * 1024) {
        @rename($logFile, $logFile . '.' . date('Ymd_His'));
        // Also prune old rotated logs (keep last 7)
        $rotated = glob($logFile . '.*');
        if ($rotated && count($rotated) > 7) {
            sort($rotated);
            $toDelete = array_slice($rotated, 0, count($rotated) - 7);
            foreach ($toDelete as $f) @unlink($f);
        }
    }
    // Prune old daily application logs (app-YYYY-MM-DD.log) beyond retention so
    // they cannot fill the inode/disk quota over time.
    $appLogDays = (int)env('RETENTION_LOGS_DAYS', '30');
    $cutoff = time() - $appLogDays * 86400;
    foreach (glob(BASE_PATH . '/storage/logs/app-*.log') ?: [] as $f) {
        if (@filemtime($f) < $cutoff) @unlink($f);
    }

    $duration = (int)((microtime(true) - $start) * 1000);
    Logger::info('worker_cycle', $stats + ['duration_ms' => $duration, 'budget_ms' => $budget * 1000]);

    fprintf(STDOUT,
        "[%s] worker %s: runs=%d corr=%d stale=%d ueba=%d intel=%d retention=%d (%dms / budget %ds)\n",
        date('c'),
        $stats['aborted'] ? 'partial' : 'ok',
        $stats['playbook_runs'], $stats['correlation_alerts'], $stats['stale_agents'],
        $stats['ueba_baselines'], $stats['intel_imported'], $stats['retention_deleted'],
        $duration, $budget
    );

    // Liveness heartbeat — dashboards/health checks read this; stale (>5m) = cron dead.
    \Spectranox\Core\Heartbeat::beat('worker', $stats['aborted'] ? 'error' : 'ok', $duration, $stats);

} catch (\Throwable $e) {
    Logger::error('worker_failed', ['err' => $e->getMessage(), 'stats' => $stats]);
    \Spectranox\Core\Heartbeat::beat('worker', 'error', null, ['err' => substr($e->getMessage(), 0, 200)]);
    fprintf(STDERR, "[%s] worker failed: %s\n", date('c'), $e->getMessage());
    exit(1);
}
