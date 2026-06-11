<?php
declare(strict_types=1);

namespace Spectranox\Modules\Playbooks;

use Spectranox\Core\{DB, Ulid, Webhook, Mail, AI, Audit, Logger};
use Spectranox\Modules\Intel\{AbuseIPDB, VirusTotal, OTX};
use Spectranox\Modules\EDR\CommandQueue;

/**
 * Playbook actions library. Add new actions by adding a method.
 * Inputs are already resolved (no ${} placeholders).
 */
final class Actions
{
    public static function run(string $name, array $input, array $ctx): array
    {
        $method = 'a_' . preg_replace('/[^a-z0-9_]/i', '_', $name);
        if (!method_exists(self::class, $method)) {
            return ['error' => 'unknown_action', 'action' => $name];
        }
        try { return self::$method($input, $ctx); }
        catch (\Throwable $e) {
            Logger::warn('playbook_action_failed', ['action' => $name, 'err' => $e->getMessage()]);
            return ['error' => $e->getMessage(), 'action' => $name];
        }
    }

    // ---------- ENRICHMENT ----------
    public static function a_enrich_ip(array $i): array
    {
        $ip = $i['ip'] ?? '';
        if (!$ip) return ['error' => 'missing_ip'];
        return [
            'abuseipdb' => AbuseIPDB::lookup($ip),
            'vt'        => VirusTotal::ipReport($ip),
            'otx'       => OTX::indicator('IPv4', $ip),
        ];
    }

    public static function a_enrich_hash(array $i): array
    {
        $h = $i['hash'] ?? '';
        if (!$h) return ['error' => 'missing_hash'];
        return [
            'vt'  => VirusTotal::fileReport($h),
            'otx' => OTX::indicator('file', $h),
        ];
    }

    public static function a_enrich_url(array $i): array
    {
        $u = $i['url'] ?? '';
        if (!$u) return ['error' => 'missing_url'];
        return [
            'vt'  => VirusTotal::urlReport($u),
            'otx' => OTX::indicator('url', $u),
        ];
    }

    // ---------- AI ----------
    public static function a_ai_summarize(array $i, array $ctx): array
    {
        $alert = $ctx['alert'] ?? [];
        $prompt = "Summarize the following security alert in 3-4 sentences for an L1 SOC analyst. Include severity, what likely happened, and a recommended next step.\n\nAlert:\n" . json_encode($alert, JSON_PRETTY_PRINT);
        return AI::complete(AI::PURPOSE_SUMMARIZE, $prompt);
    }

    public static function a_ai_triage(array $i, array $ctx): array
    {
        $alert = $ctx['alert'] ?? [];
        $prompt = "Triage this security alert. Respond as JSON with keys: verdict (true_positive|false_positive|needs_more_info), confidence (0-100), reasoning, recommended_actions (array).\n\n" . json_encode($alert);
        $out = AI::complete(AI::PURPOSE_TRIAGE, $prompt);
        if (!empty($out['text'])) {
            $j = json_decode(preg_replace('/^```json|```$/m', '', trim($out['text'])), true);
            if ($j) $out['parsed'] = $j;
        }
        return $out;
    }

    // ---------- RESPONSE ----------
    public static function a_block_ip(array $i, array $ctx): array
    {
        $ip = $i['ip'] ?? '';
        $ttl = (int)($i['ttl_minutes'] ?? 60);
        $reason = $i['reason'] ?? 'Playbook auto-block';
        $tid = $ctx['alert']['tenant_id'] ?? ($i['tenant_id'] ?? null);
        if (!$ip || !$tid) return ['error' => 'missing_args'];
        DB::run("REPLACE INTO blocklist (tenant_id, ip_address, reason, expires_at) VALUES (:t, :ip, :r, :e)", [
            't' => $tid, 'ip' => $ip, 'r' => $reason,
            'e' => date('Y-m-d H:i:s', time() + $ttl * 60),
        ]);
        Audit::log('response.ip_blocked', 'ip', $ip, 'success', ['ttl_minutes' => $ttl, 'reason' => $reason]);
        return ['blocked' => true, 'expires_in_minutes' => $ttl];
    }

    public static function a_unblock_ip(array $i, array $ctx): array
    {
        $ip = $i['ip'] ?? '';
        $tid = $ctx['alert']['tenant_id'] ?? null;
        if (!$ip || !$tid) return ['error' => 'missing_args'];
        DB::delete('blocklist', ['tenant_id' => $tid, 'ip_address' => $ip]);
        return ['unblocked' => true];
    }

    public static function a_isolate_host(array $i, array $ctx): array
    {
        $assetId = $i['asset_id'] ?? null;
        $tid = $ctx['alert']['tenant_id'] ?? null;
        if (!$assetId || !$tid) return ['error' => 'missing_args'];
        $cmdId = CommandQueue::queue($tid, $assetId, 'isolate', ['reason' => $i['reason'] ?? 'auto']);
        return ['command_id' => $cmdId];
    }

    public static function a_kill_process(array $i, array $ctx): array
    {
        $assetId = $i['asset_id'] ?? null;
        $tid = $ctx['alert']['tenant_id'] ?? null;
        $pid = $i['pid'] ?? null;
        if (!$assetId || !$tid || !$pid) return ['error' => 'missing_args'];
        $cmdId = CommandQueue::queue($tid, $assetId, 'kill_process', ['pid' => (int)$pid]);
        return ['command_id' => $cmdId];
    }

    // ---------- NOTIFICATIONS ----------
    public static function a_notify_slack(array $i): array
    {
        $url = $i['webhook'] ?? env('SLACK_WEBHOOK', '');
        if (!$url) return ['error' => 'no_webhook'];
        $msg = $i['message'] ?? 'Spectranox alert';
        return Webhook::slack($url, $msg);
    }

    public static function a_notify_teams(array $i): array
    {
        $url = $i['webhook'] ?? env('TEAMS_WEBHOOK', '');
        if (!$url) return ['error' => 'no_webhook'];
        return Webhook::teams($url, $i['title'] ?? 'Spectranox', $i['message'] ?? '', $i['color'] ?? 'CC0000');
    }

    public static function a_notify_email(array $i): array
    {
        $to = $i['to'] ?? '';
        if (!$to) return ['error' => 'no_recipient'];
        $ok = Mail::send($to, $i['subject'] ?? 'Spectranox alert', $i['html'] ?? $i['message'] ?? '');
        return ['sent' => $ok];
    }

    public static function a_notify_webhook(array $i): array
    {
        $url = $i['url'] ?? '';
        if (!$url) return ['error' => 'no_url'];
        return Webhook::post($url, $i['payload'] ?? []);
    }

    // ---------- CASE OPS ----------
    public static function a_open_case(array $i, array $ctx): array
    {
        $alert = $ctx['alert'] ?? [];
        $tid = $alert['tenant_id'] ?? null;
        if (!$tid) return ['error' => 'no_tenant'];
        $case = \Spectranox\Modules\Cases\Manager::create($tid, [
            'title'    => $i['title']    ?? ('Auto-case: ' . ($alert['title'] ?? 'alert')),
            'severity' => $i['severity'] ?? ($alert['severity'] ?? 'MEDIUM'),
            'description' => $i['description'] ?? ($alert['description'] ?? ''),
            'alert_ids'   => [$alert['id']],
        ]);
        return ['case_id' => $case['id'], 'number' => $case['number']];
    }

    public static function a_close_alert(array $i, array $ctx): array
    {
        $alertId = $i['alert_id'] ?? ($ctx['alert']['id'] ?? null);
        $tid = $ctx['alert']['tenant_id'] ?? null;
        if (!$alertId || !$tid) return ['error' => 'missing_args'];
        $ok = \Spectranox\Modules\Alerts\Manager::close($tid, $alertId, $i['reason'] ?? 'playbook_resolved', null);
        return ['closed' => $ok];
    }

    public static function a_add_ioc(array $i, array $ctx): array
    {
        $tid = $ctx['alert']['tenant_id'] ?? null;
        if (!$tid) return ['error' => 'no_tenant'];
        $id = \Spectranox\Modules\IOC\Matcher::add($tid, [
            'kind'       => $i['kind'],
            'value'      => $i['value'],
            'source'     => 'playbook',
            'confidence' => $i['confidence'] ?? 70,
            'severity'   => $i['severity']   ?? 'HIGH',
            'context'    => $i['context']    ?? null,
        ]);
        return ['ioc_id' => $id];
    }
}
