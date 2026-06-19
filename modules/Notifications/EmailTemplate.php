<?php
declare(strict_types=1);

namespace Spectranox\Modules\Notifications;

use Spectranox\Core\DB;
use Spectranox\Modules\Detection\KillChain;

/**
 * Premium MSSP-grade incident email renderer.
 *
 * Presentation only — it builds the subject/HTML/text from a notification row
 * (hydrating the linked alert, case, attack chain and blocklist state). SMTP,
 * delivery, retry and recipient logic live in Inbox/Mail and are untouched.
 * Degrades gracefully when alert/correlation data is missing. Table-based,
 * inline-CSS, no external assets → Outlook/Gmail/mobile/dark-mode safe.
 */
final class EmailTemplate
{
    /** Kill-chain order shown in the progression timeline. */
    private const STAGES = [
        'Reconnaissance', 'Initial Access', 'Execution', 'Persistence',
        'Privilege Escalation', 'Defense Evasion', 'Credential Access',
        'Lateral Movement', 'Collection', 'Exfiltration',
    ];

    private const SEV = [
        'CRITICAL' => ['#b91c1c', '#fef2f2', 'CRITICAL SECURITY INCIDENT'],
        'HIGH'     => ['#c2410c', '#fff7ed', 'HIGH RISK SECURITY EVENT'],
        'MEDIUM'   => ['#a16207', '#fefce8', 'MEDIUM SECURITY EVENT'],
        'LOW'      => ['#1d4ed8', '#eff6ff', 'LOW SECURITY EVENT'],
        'INFO'     => ['#334155', '#f8fafc', 'SECURITY NOTICE'],
    ];

    /** @return array{subject:string,html:string,text:string} */
    public static function render(array $n): array
    {
        $base   = rtrim((string) env('APP_URL', 'https://socastra.spectranox.com'), '/');
        $sev    = strtoupper((string)($n['severity'] ?? 'MEDIUM'));
        [$accent, $tint, $bannerLabel] = self::SEV[$sev] ?? self::SEV['MEDIUM'];

        // ---- hydrate context (graceful degradation) ----
        $alert = !empty($n['alert_id']) ? DB::first("SELECT * FROM alerts WHERE id = :i", ['i' => $n['alert_id']]) : null;
        $ctx = self::context($n, $alert);

        $subject = '[' . $sev . '] ' . $ctx['title'] . ' — ' . $ctx['client'];
        $html = self::html($ctx, $sev, $accent, $tint, $bannerLabel, $base);
        $text = self::text($ctx, $sev, $base);
        return ['subject' => $subject, 'html' => $html, 'text' => $text];
    }

    /** Build the flat context used by both html() and text(). */
    private static function context(array $n, ?array $alert): array
    {
        $tenantId = (string)($alert['tenant_id'] ?? $n['tenant_id'] ?? '');
        $client   = (string) (DB::value("SELECT name FROM tenants WHERE id = :i", ['i' => $tenantId]) ?? 'Unknown client');

        $ents = [];
        if ($alert && !empty($alert['entities'])) $ents = json_decode((string)$alert['entities'], true) ?: [];
        $ips   = array_values(array_unique(array_filter((array)($ents['ips'] ?? []))));
        $hosts = array_values(array_unique(array_filter((array)($ents['hosts'] ?? []))));
        $eventCount = $alert ? count(json_decode((string)($alert['event_ids'] ?? '[]'), true) ?: []) : 0;

        // Correlation chain (Spectranox differentiator).
        $chain = null;
        if (!empty($alert['correlation_id'])) {
            $c = DB::first("SELECT * FROM attack_chains WHERE id = :i", ['i' => $alert['correlation_id']]);
            if ($c) {
                $aids = json_decode((string)$c['alert_ids'], true) ?: [];
                $chain = [
                    'id' => $c['id'], 'name' => $c['name'],
                    'alerts' => count($aids),
                    'tactics' => json_decode((string)$c['tactics'], true) ?: [],
                    'first_seen' => $c['first_seen'], 'last_seen' => $c['last_seen'],
                    'pivot' => ($c['pivot_type'] ?? '') . ':' . ($c['pivot_value'] ?? ''),
                ];
            }
        }

        // Reached ATT&CK stages: from the chain if present, else the alert's own tactic.
        $reached = [];
        if ($chain && $chain['tactics']) foreach ($chain['tactics'] as $t) $reached[] = KillChain::canonTactic((string)$t);
        elseif (!empty($alert['mitre_tactic'])) $reached[] = KillChain::canonTactic((string)$alert['mitre_tactic']);
        $reached = array_values(array_unique($reached));
        $current = $reached ? end($reached) : null;

        // Automated response status.
        $blocked = false;
        if ($ips && $tenantId) {
            foreach ($ips as $ip) {
                $net = $ip;
                if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) { $b = @inet_pton($ip); if ($b !== false && strlen($b) === 16) $net = @inet_ntop(substr($b,0,8).str_repeat("\0",8)) . '/64'; }
                if (DB::value("SELECT 1 FROM blocklist WHERE tenant_id=:t AND ip_address IN (:a,:b) AND (expires_at IS NULL OR expires_at>NOW()) LIMIT 1", ['t'=>$tenantId,'a'=>$ip,'b'=>$net])) { $blocked = true; break; }
            }
        }

        return [
            'title'       => (string)($alert['title'] ?? $n['title'] ?? 'Security alert'),
            'client'      => $client,
            'tenant_id'   => $tenantId,
            'alert_id'    => (string)($alert['id'] ?? $n['alert_id'] ?? ''),
            'case_id'     => (string)($alert['case_id'] ?? ''),
            'status'      => strtoupper((string)($alert['status'] ?? 'open')),
            'detected'    => (string)($alert['first_seen'] ?? $n['created_at'] ?? date('Y-m-d H:i:s')),
            'severity'    => strtoupper((string)($n['severity'] ?? $alert['severity'] ?? 'MEDIUM')),
            'src_ips'     => $ips,
            'host'        => $hosts[0] ?? '',
            'attack_type' => (string)($alert['title'] ?? $n['title'] ?? ''),
            'tactic'      => !empty($alert['mitre_tactic']) ? KillChain::canonTactic((string)$alert['mitre_tactic']) : '',
            'technique'   => (string)($alert['mitre_technique'] ?? ''),
            'confidence'  => (int)($alert['confidence'] ?? 0),
            'risk'        => (float)($alert['risk_score'] ?? 0),
            'event_count' => $eventCount,
            'chain'       => $chain,
            'reached'     => $reached,
            'current'     => $current,
            'blocked'     => $blocked,
        ];
    }

    private static function h($s): string { return htmlspecialchars((string)$s, ENT_QUOTES, 'UTF-8'); }

    private static function actionsFor(string $sev): array
    {
        return match ($sev) {
            'CRITICAL' => ['Review the attack timeline & progression', 'Validate the affected asset', 'Block the malicious source IP(s)', 'Check related/correlated alerts', 'Escalate to the Incident Response team'],
            'HIGH'     => ['Investigate the alert detail', 'Validate the indicators of compromise', 'Review recent activity from the source', 'Block the source IP if confirmed malicious'],
            'MEDIUM'   => ['Triage the alert', 'Confirm whether the activity is expected', 'Monitor the source for escalation'],
            default    => ['Review when convenient', 'No immediate action required'],
        };
    }

    private static function html(array $c, string $sev, string $accent, string $tint, string $banner, string $base): string
    {
        $h = fn($s) => self::h($s);
        $alertUrl = $base . '/alerts/' . rawurlencode($c['alert_id']);
        $caseUrl  = $c['case_id'] !== '' ? $base . '/cases/' . rawurlencode($c['case_id']) : $alertUrl;
        $row = fn($k, $v) => '<tr><td style="padding:4px 10px 4px 0;color:#64748b;font-size:12px;white-space:nowrap;vertical-align:top">' . $h($k) . '</td><td style="padding:4px 0;color:#0f172a;font-size:13px;font-weight:600">' . $v . '</td></tr>';

        // Executive summary card rows.
        $exec = $row('Alert', $h($c['title']))
              . $row('Client', $h($c['client']))
              . $row('Severity', '<span style="color:' . $accent . '">' . $h($sev) . '</span>')
              . $row('Detected', $h($c['detected']))
              . $row('Alert ID', '<span style="font-family:monospace;font-size:11px">' . $h($c['alert_id']) . '</span>')
              . $row('Case ID', $c['case_id'] !== '' ? '<span style="font-family:monospace;font-size:11px">' . $h($c['case_id']) . '</span>' : '<span style="color:#94a3b8">—</span>')
              . $row('Status', $h($c['status']));

        // Attack intelligence.
        $ipsHtml = $c['src_ips'] ? implode('<br>', array_map(fn($ip) => '<span style="font-family:monospace;font-size:12px">' . $h($ip) . '</span>', $c['src_ips'])) : '<span style="color:#94a3b8">—</span>';
        $intel = $row('Source IP' . (count($c['src_ips']) > 1 ? 's (' . count($c['src_ips']) . ')' : ''), $ipsHtml)
               . $row('Target Host', $c['host'] !== '' ? $h($c['host']) : '<span style="color:#94a3b8">—</span>')
               . $row('Attack Type', $h($c['attack_type']))
               . $row('MITRE Tactic', $c['tactic'] !== '' ? $h($c['tactic']) : '<span style="color:#94a3b8">—</span>')
               . $row('MITRE Technique', $c['technique'] !== '' ? $h($c['technique']) : '<span style="color:#94a3b8">—</span>')
               . $row('Confidence', $c['confidence'] . '%')
               . $row('Risk Score', (string)round($c['risk']))
               . $row('Correlated Events', (string)$c['event_count']);
        if ($c['chain']) $intel .= $row('Correlation Chain', '<span style="font-family:monospace;font-size:11px">' . $h($c['chain']['id']) . '</span>');

        // ATT&CK progression timeline.
        $stagesHtml = '';
        foreach (self::STAGES as $st) {
            $done = in_array($st, $c['reached'], true);
            $isCur = $st === $c['current'];
            $bg = $isCur ? $accent : ($done ? '#dcfce7' : '#f1f5f9');
            $fg = $isCur ? '#ffffff' : ($done ? '#166534' : '#94a3b8');
            $mark = $done ? '&#10003; ' : '';
            $stagesHtml .= '<span style="display:inline-block;margin:3px 4px 3px 0;padding:5px 10px;border-radius:14px;background:' . $bg . ';color:' . $fg . ';font-size:11px;font-weight:600">' . $mark . $h($st) . ($isCur ? ' &#9679;' : '') . '</span>';
        }
        $curLine = $c['current'] ? '<div style="margin-top:8px;font-size:12px;color:#0f172a"><b>Current stage:</b> <span style="color:' . $accent . '">' . $h($c['current']) . '</span></div>' : '';

        // Correlation summary (only if chain).
        $corr = '';
        if ($c['chain']) {
            $ch = $c['chain'];
            $corr = '<div style="margin:0 0 18px;border:1px solid ' . $accent . ';border-radius:10px;overflow:hidden">'
                  . '<div style="background:' . $accent . ';color:#fff;padding:8px 14px;font-size:13px;font-weight:700">&#128279; ATTACK CHAIN DETECTED</div>'
                  . '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="padding:10px 14px"><tbody>'
                  . $row('Chain', $h($ch['name']))
                  . $row('Linked Alerts', (string)$ch['alerts'])
                  . $row('Pivot / Asset', $h($ch['pivot']))
                  . $row('First Seen', $h($ch['first_seen']))
                  . $row('Last Seen', $h($ch['last_seen']))
                  . '</tbody></table></div>';
        }

        // Analyst actions.
        $acts = '';
        foreach (self::actionsFor($sev) as $a) $acts .= '<tr><td style="padding:3px 0;color:#0f172a;font-size:13px">&#9744; ' . $h($a) . '</td></tr>';

        // Automated response status.
        $st = fn($ok, $label) => '<tr><td style="padding:3px 0;font-size:13px;color:' . ($ok ? '#166534' : '#b91c1c') . '">' . ($ok ? '&#10003;' : '&#10007;') . ' ' . $h($label) . '</td></tr>';
        $resp = $st(true, 'Alert generated')
              . $st($c['case_id'] !== '', $c['case_id'] !== '' ? 'Case created' : 'Case not created')
              . $st($c['chain'] !== null, $c['chain'] !== null ? 'Correlation analysis completed' : 'Correlation: no chain')
              . $st(true, 'Notifications sent')
              . $st($c['blocked'], $c['blocked'] ? 'Blocklist updated' : 'Blocklist not applied');

        // Quick action buttons.
        $btn = fn($label, $url, $bg) => '<a href="' . $h($url) . '" style="display:inline-block;margin:0 6px 8px 0;padding:10px 16px;background:' . $bg . ';color:#fff;text-decoration:none;border-radius:6px;font-size:13px;font-weight:600">' . $h($label) . '</a>';
        $buttons = $btn('View Alert', $alertUrl, $accent) . $btn('Open Case', $caseUrl, '#334155') . $btn('View Timeline', $caseUrl, '#334155') . $btn('Block IP', $alertUrl, '#b91c1c');

        $card = fn($title, $inner) => '<div style="margin:0 0 18px"><div style="font-size:11px;letter-spacing:1px;text-transform:uppercase;color:#64748b;margin:0 0 6px;font-weight:700">' . $h($title) . '</div><div style="background:#ffffff;border:1px solid #e2e8f0;border-radius:10px;padding:12px 14px">' . $inner . '</div></div>';

        return '<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"></head>'
            . '<body style="margin:0;padding:0;background:#0f172a;font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif">'
            . '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#0f172a"><tr><td align="center" style="padding:18px 10px">'
            . '<table role="presentation" width="640" cellpadding="0" cellspacing="0" style="max-width:640px;width:100%;background:#f8fafc;border-radius:14px;overflow:hidden">'
            // Header
            . '<tr><td style="background:#0b1220;padding:16px 22px"><table role="presentation" width="100%"><tr>'
            . '<td style="color:#fff;font-size:18px;font-weight:800;letter-spacing:.5px">&#128737; SPECTRANOX <span style="color:#38bdf8">SOC</span></td>'
            . '<td align="right" style="color:#94a3b8;font-size:11px">Managed Detection &amp; Response</td>'
            . '</tr></table></td></tr>'
            // Severity banner
            . '<tr><td style="background:' . $accent . ';color:#fff;padding:12px 22px;font-size:16px;font-weight:800;letter-spacing:.5px">' . $h($banner) . '</td></tr>'
            // Body
            . '<tr><td style="padding:20px 22px;background:' . $tint . '">'
            . $card('Executive Summary', '<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tbody>' . $exec . '</tbody></table>')
            . $card('Attack Intelligence', '<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tbody>' . $intel . '</tbody></table>')
            . $card('Attack Progression (MITRE ATT&amp;CK)', $stagesHtml . $curLine)
            . $corr
            . $card('Recommended Analyst Actions', '<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tbody>' . $acts . '</tbody></table>')
            . $card('Automated Response Status', '<table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tbody>' . $resp . '</tbody></table>')
            // MSSP tenant context (visually separated)
            . '<div style="margin:0 0 18px;border-left:4px solid #38bdf8;background:#0b1220;border-radius:8px;padding:12px 14px">'
            . '<div style="color:#38bdf8;font-size:11px;letter-spacing:1px;text-transform:uppercase;font-weight:700;margin-bottom:6px">Client / Tenant Context</div>'
            . '<table role="presentation" width="100%"><tbody>'
            . '<tr><td style="color:#94a3b8;font-size:12px;padding:2px 10px 2px 0">Client</td><td style="color:#fff;font-size:13px;font-weight:600">' . $h($c['client']) . '</td></tr>'
            . '<tr><td style="color:#94a3b8;font-size:12px;padding:2px 10px 2px 0">Tenant</td><td style="color:#e2e8f0;font-size:11px;font-family:monospace">' . $h($c['tenant_id']) . '</td></tr>'
            . '<tr><td style="color:#94a3b8;font-size:12px;padding:2px 10px 2px 0">Asset</td><td style="color:#e2e8f0;font-size:13px">' . ($c['host'] !== '' ? $h($c['host']) : '&mdash;') . '</td></tr>'
            . '</tbody></table></div>'
            // Buttons
            . '<div style="margin:4px 0 8px">' . $buttons . '</div>'
            . '</td></tr>'
            // Footer
            . '<tr><td style="background:#0b1220;color:#94a3b8;padding:14px 22px;font-size:11px;line-height:1.6">'
            . 'Generated by <b style="color:#e2e8f0">Spectranox SOC</b> &middot; automated security notification.<br>'
            . 'SOC Portal: <a href="' . $h($base) . '" style="color:#38bdf8">' . $h($base) . '</a>'
            . '</td></tr>'
            . '</table></td></tr></table></body></html>';
    }

    private static function text(array $c, string $sev, string $base): string
    {
        $L = [];
        $L[] = "SPECTRANOX SOC — " . ($c['severity'] === 'CRITICAL' ? 'CRITICAL SECURITY INCIDENT' : strtoupper($sev) . ' SECURITY EVENT');
        $L[] = str_repeat('=', 56);
        $L[] = "Alert    : {$c['title']}";
        $L[] = "Client   : {$c['client']}";
        $L[] = "Severity : {$sev}";
        $L[] = "Detected : {$c['detected']}";
        $L[] = "Alert ID : {$c['alert_id']}";
        $L[] = "Case ID  : " . ($c['case_id'] !== '' ? $c['case_id'] : '—');
        $L[] = "Status   : {$c['status']}";
        $L[] = '';
        $L[] = "ATTACK INTELLIGENCE";
        $L[] = "  Source IP(s)   : " . ($c['src_ips'] ? implode(', ', $c['src_ips']) : '—');
        $L[] = "  Target Host    : " . ($c['host'] !== '' ? $c['host'] : '—');
        $L[] = "  MITRE Tactic   : " . ($c['tactic'] !== '' ? $c['tactic'] : '—');
        $L[] = "  MITRE Technique: " . ($c['technique'] !== '' ? $c['technique'] : '—');
        $L[] = "  Confidence     : {$c['confidence']}%   Risk: " . round($c['risk']);
        $L[] = "  Correlated evts: {$c['event_count']}";
        if ($c['chain']) {
            $L[] = '';
            $L[] = "ATTACK CHAIN DETECTED: {$c['chain']['name']} ({$c['chain']['alerts']} alerts) pivot {$c['chain']['pivot']}";
        }
        if ($c['reached']) { $L[] = ''; $L[] = "Progression: " . implode(' -> ', $c['reached']) . ($c['current'] ? "   [current: {$c['current']}]" : ''); }
        $L[] = '';
        $L[] = "RECOMMENDED ACTIONS";
        foreach (self::actionsFor($sev) as $a) $L[] = "  [ ] $a";
        $L[] = '';
        $L[] = "AUTOMATED RESPONSE";
        $L[] = "  [x] Alert generated   [" . ($c['case_id'] !== '' ? 'x' : ' ') . "] Case created   [" . ($c['chain'] ? 'x' : ' ') . "] Correlation   [x] Notified   [" . ($c['blocked'] ? 'x' : ' ') . "] Blocklist";
        $L[] = '';
        $L[] = "View alert: {$base}/alerts/{$c['alert_id']}";
        if ($c['case_id'] !== '') $L[] = "Open case : {$base}/cases/{$c['case_id']}";
        $L[] = '';
        $L[] = "— Generated by Spectranox SOC · {$base}";
        return implode("\n", $L);
    }
}
