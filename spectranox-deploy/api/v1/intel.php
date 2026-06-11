<?php
declare(strict_types=1);

use Spectranox\Core\{Auth, DB, Tenant, Http\Request};
use Spectranox\Modules\Intel\{AbuseIPDB, VirusTotal, OTX, FeedRunner};

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

if (!Auth::check() && !Auth::tryApiAuth()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
$tid = Tenant::require();
$action = $_GET['action'] ?? 'lookup';

switch ($action) {
    case 'lookup':
        $type = (string)($_GET['type'] ?? '');
        $value= (string)($_GET['value'] ?? '');
        if (!$type || !$value) { http_response_code(400); echo json_encode(['error' => 'missing_args']); return; }
        $out = match ($type) {
            'ip'     => ['abuseipdb' => AbuseIPDB::lookup($value), 'vt' => VirusTotal::ipReport($value), 'otx' => OTX::indicator('IPv4', $value)],
            'sha256' => ['vt' => VirusTotal::fileReport($value), 'otx' => OTX::indicator('file', $value)],
            'url'    => ['vt' => VirusTotal::urlReport($value),  'otx' => OTX::indicator('url', $value)],
            'domain' => ['otx' => OTX::indicator('domain', $value)],
            default  => ['error' => 'unsupported_type'],
        };
        echo json_encode($out);
        return;

    case 'run_feed':
        $id = $request->params['id'] ?? '';
        $feed = DB::first("SELECT * FROM intel_feeds WHERE id=:i AND (tenant_id IS NULL OR tenant_id=:t)", ['i' => $id, 't' => $tid]);
        if (!$feed) { http_response_code(404); echo json_encode(['error' => 'not_found']); return; }
        $n = FeedRunner::runFeed($feed);
        echo json_encode(['imported' => $n]);
        return;
}
http_response_code(404); echo json_encode(['error' => 'unknown_action']);
