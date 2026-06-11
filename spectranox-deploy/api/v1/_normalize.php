<?php
declare(strict_types=1);

/** Returns a callable that normalizes a raw event into a DB row. */
return function (array $e, string $tenantId, ?string $assetId = null): array {
    $now = date('Y-m-d H:i:s.v');
    $occurred = $e['occurred_at'] ?? $e['timestamp'] ?? $e['time'] ?? $now;
    if (is_int($occurred)) $occurred = date('Y-m-d H:i:s.v', $occurred);

    $allowedSev = ['INFO','LOW','MEDIUM','HIGH','CRITICAL'];
    $sev = strtoupper((string)($e['severity'] ?? 'INFO'));
    if (!in_array($sev, $allowedSev, true)) $sev = 'INFO';

    return [
        'tenant_id'        => $tenantId,
        'asset_id'         => $assetId,
        'occurred_at'      => $occurred,
        'source'           => substr((string)($e['source'] ?? 'api'), 0, 64),
        'category'         => substr((string)($e['category'] ?? 'other'), 0, 64),
        'action'           => isset($e['action']) ? substr((string)$e['action'], 0, 64) : null,
        'outcome'          => in_array(($e['outcome'] ?? 'unknown'), ['success','failure','unknown'], true) ? $e['outcome'] : 'unknown',
        'severity'         => $sev,
        'src_ip'           => $e['src_ip']  ?? $e['ip'] ?? null,
        'src_port'         => isset($e['src_port']) ? (int)$e['src_port'] : null,
        'dst_ip'           => $e['dst_ip']  ?? null,
        'dst_port'         => isset($e['dst_port']) ? (int)$e['dst_port'] : null,
        'user_name'        => isset($e['user_name']) ? substr((string)$e['user_name'], 0, 160) : null,
        'host_name'        => isset($e['host_name']) ? substr((string)$e['host_name'], 0, 255) : null,
        'process_name'     => isset($e['process_name']) ? substr((string)$e['process_name'], 0, 255) : null,
        'process_pid'      => isset($e['process_pid']) ? (int)$e['process_pid'] : null,
        'parent_process'   => isset($e['parent_process']) ? substr((string)$e['parent_process'], 0, 255) : null,
        'command_line'     => $e['command_line'] ?? null,
        'file_path'        => isset($e['file_path']) ? substr((string)$e['file_path'], 0, 512) : null,
        'file_hash_sha256' => (isset($e['file_hash_sha256']) && preg_match('/^[a-f0-9]{64}$/i', (string)$e['file_hash_sha256'])) ? strtolower((string)$e['file_hash_sha256']) : null,
        'http_method'      => isset($e['http_method']) ? substr((string)$e['http_method'], 0, 8) : null,
        'http_url'         => isset($e['http_url']) ? substr((string)$e['http_url'], 0, 1024) : null,
        'http_status'      => isset($e['http_status']) ? (int)$e['http_status'] : null,
        'user_agent'       => isset($e['user_agent']) ? substr((string)$e['user_agent'], 0, 512) : null,
        'message'          => isset($e['message']) ? substr((string)$e['message'], 0, 4000) : null,
        'raw'              => json_encode($e),
        'mitre_tactic'     => $e['mitre_tactic']    ?? null,
        'mitre_technique'  => $e['mitre_technique'] ?? null,
    ];
};
