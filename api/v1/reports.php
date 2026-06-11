<?php
declare(strict_types=1);

if (!defined('BASE_PATH')) {
    define('BASE_PATH', dirname(__DIR__, 2));
    require BASE_PATH . '/config/bootstrap.php';
}

use Spectranox\Core\{Auth, DB, Tenant, Http\Request};
use Spectranox\Modules\Reports\{Generator, Pdf, Xlsx};

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();

if (!Auth::check() && !Auth::tryApiAuth()) { http_response_code(401); header('Content-Type: application/json'); echo json_encode(['error' => 'unauth']); return; }
if (function_exists('session_write_close')) @session_write_close();
$tid = Tenant::require();
$action = $_GET['action'] ?? 'list';

$periodDays = fn(string $p): int => match (strtolower($p)) {
    '7d' => 7, '30d' => 30, 'quarter' => 90, 'year' => 365,
    default => max(1, (int)preg_replace('/\D/', '', $p) ?: 30),
};
$tenantName = (string)(DB::value("SELECT name FROM tenants WHERE id = :t", ['t' => $tid]) ?? 'Tenant');
$h = fn($s) => htmlspecialchars((string)$s, ENT_QUOTES);

function send_binary(string $bytes, string $mime, string $filename): void
{
    header('Content-Type: ' . $mime);
    header('Content-Disposition: attachment; filename="' . $filename . '"');
    header('Content-Length: ' . strlen($bytes));
    echo $bytes;
}

if ($action === 'list') {
    header('Content-Type: application/json');
    echo json_encode(['data' => []]);
    return;
}

// ── Gather data ──
$isCompliance = ($action === 'compliance') || (($_GET['template'] ?? '') === 'compliance');
$format = strtolower($_GET['format'] ?? 'pdf');

if ($isCompliance) {
    $framework = strtoupper($_GET['framework'] ?? 'SOC2');
    $days = $periodDays($_GET['period'] ?? 'quarter');
    $data = Generator::complianceEvidence($tid, $framework, $days);
    $title = $framework . ' Compliance Evidence';
    $sub = 'Control evidence · last ' . $days . ' days · ' . $tenantName;

    // Flatten to rows
    $rows = [['Control', 'Metric', 'Value']];
    foreach (($data['controls'] ?? []) as $ctrl => $kv) {
        foreach ((array)$kv as $metric => $val) {
            $rows[] = [$ctrl, $metric, is_array($val) ? json_encode($val) : (string)$val];
        }
    }
    $slug = 'compliance-' . strtolower($framework);
} else {
    $template = $_GET['template'] ?? 'exec_summary';
    $days = $periodDays($_GET['period'] ?? '30d');
    $data = Generator::executiveSummary($tid, $days);
    $titles = ['exec_summary'=>'Executive Summary','incident'=>'Incident Report','threat_brief'=>'Threat Briefing','ueba'=>'UEBA Anomaly Report','mitre_coverage'=>'MITRE ATT&CK Coverage'];
    $title = $titles[$template] ?? 'SOC Report';
    $sub = 'Reporting period: last ' . $days . ' days · ' . $tenantName;
    $a = $data['alerts']; $c = $data['cases'];
    $rows = [['Metric', 'Value'],
        ['Total alerts', $a['total']], ['Critical', $a['critical']], ['High', $a['high']], ['Closed', $a['closed']],
        ['Cases opened', $c['opened']], ['Cases closed', $c['closed']], ['Avg MTTR (h)', $c['avg_mttr_hours']], [], ['Top attacker IP', 'Events']];
    foreach ($data['top_attacker_ips'] as $r) $rows[] = [$r['src_ip'], $r['c']];
    $rows[] = []; $rows[] = ['MITRE technique', 'Count'];
    foreach ($data['top_mitre'] as $r) $rows[] = [$r['mitre_technique'], $r['c']];
    $slug = $template;
}

// ── JSON ──
if ($format === 'json') { header('Content-Type: application/json'); echo json_encode($data, JSON_PRETTY_PRINT); return; }

// ── CSV ──
if ($format === 'csv') {
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="spectranox-' . $slug . '-' . date('Ymd') . '.csv"');
    $out = fopen('php://output', 'w');
    foreach ($rows as $r) fputcsv($out, $r);
    fclose($out);
    return;
}

// ── XLSX (real binary; falls back to CSV if ZipArchive missing) ──
if ($format === 'xlsx') {
    $bytes = Xlsx::build($rows, substr($title, 0, 31));
    if ($bytes !== '') {
        send_binary($bytes, 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', 'spectranox-' . $slug . '-' . date('Ymd') . '.xlsx');
        return;
    }
    header('Content-Type: text/csv; charset=utf-8');
    header('Content-Disposition: attachment; filename="spectranox-' . $slug . '-' . date('Ymd') . '.csv"');
    $out = fopen('php://output', 'w');
    foreach ($rows as $r) fputcsv($out, $r);
    fclose($out);
    return;
}

// ── HTML (printable fallback) ──
if ($format === 'html') {
    header('Content-Type: text/html; charset=utf-8');
    echo '<!doctype html><meta charset="utf-8"><title>' . $h($title) . '</title><body style="font-family:Arial;padding:40px"><h1>' . $h($title) . '</h1><p>' . $h($sub) . '</p><table border="1" cellpadding="6" cellspacing="0">';
    foreach ($rows as $r) { echo '<tr>'; foreach ($r as $cell) echo '<td>' . $h($cell) . '</td>'; echo '</tr>'; }
    echo '</table><p style="margin-top:20px"><button onclick="print()">Print / Save as PDF</button></p></body>';
    return;
}

// ── PDF (real binary, default) ──
$pdf = new Pdf('Spectranox', $title . ' — ' . $sub);
if ($isCompliance) {
    $pdf->heading('Control Evidence');
    $pdf->row(['Control', 'Metric', 'Value'], [110, 200, 180], 9, true);
    foreach (array_slice($rows, 1) as $r) { if (!$r) { $pdf->space(4); continue; } $pdf->row($r, [110, 200, 180]); }
} else {
    $a = $data['alerts']; $c = $data['cases'];
    $pdf->heading('Key Metrics');
    $pdf->kv('Total alerts', (string)$a['total']);
    $pdf->kv('Critical / High', $a['critical'] . ' / ' . $a['high']);
    $pdf->kv('Cases opened / closed', $c['opened'] . ' / ' . $c['closed']);
    $pdf->kv('Avg MTTR (hours)', (string)$c['avg_mttr_hours']);
    $pdf->heading('Top Attacker IPs');
    $pdf->row(['Source IP', 'Events'], [360, 120], 9, true);
    foreach ($data['top_attacker_ips'] as $r) $pdf->row([$r['src_ip'], $r['c']], [360, 120]);
    $pdf->heading('Top MITRE Techniques');
    $pdf->row(['Technique', 'Count'], [360, 120], 9, true);
    foreach ($data['top_mitre'] as $r) $pdf->row([$r['mitre_technique'], $r['c']], [360, 120]);
}
send_binary($pdf->output(), 'application/pdf', 'spectranox-' . $slug . '-' . date('Ymd') . '.pdf');
