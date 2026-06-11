<?php
declare(strict_types=1);

if (!defined("BASE_PATH")) {
    define("BASE_PATH", dirname(__DIR__, 2));
    require BASE_PATH . "/config/bootstrap.php";
}

use Spectranox\Core\{Auth, AI, DB, Tenant, Csrf, Http\Request};

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

if (!Auth::check() && !Auth::tryApiAuth()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
if (function_exists("session_write_close")) @session_write_close(); // _RELEASE_SESSION_LOCK
Auth::require('ai.use');
$tid = Tenant::require();
if (env('FEATURE_AI', 'true') !== 'true') { http_response_code(403); echo json_encode(['error' => 'ai_disabled']); return; }

$action = $_GET['action'] ?? '';
$d = $request->json();
$csrfOk = !Auth::user() || Csrf::check($request->header('x-csrf-token'));
if (Auth::user() && !$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }

switch ($action) {
    case 'summarize':
        $alert = DB::first("SELECT * FROM alerts WHERE id=:i AND tenant_id=:t", ['i' => $d['alert_id'] ?? '', 't' => $tid]);
        if (!$alert) { http_response_code(404); echo json_encode(['error' => 'alert_not_found']); return; }
        $events = [];
        $ids = json_decode((string)$alert['event_ids'], true) ?: [];
        if ($ids) {
            $in = implode(',', array_fill(0, count($ids), '?'));
            $events = DB::all("SELECT occurred_at, severity, category, action, src_ip, host_name, user_name, message FROM events WHERE id IN ($in) AND tenant_id = ? LIMIT 20", array_merge($ids, [$tid]));
        }
        $prompt = "Summarize this security alert for an SOC analyst in 3-4 sentences. Then list 3 recommended next steps as a numbered list.\n\nALERT:\n" . json_encode($alert, JSON_PRETTY_PRINT) . "\n\nSAMPLE EVENTS:\n" . json_encode($events, JSON_PRETTY_PRINT);
        echo json_encode(AI::complete(AI::PURPOSE_SUMMARIZE, $prompt));
        return;

    case 'nl_hunt':
        $nl = (string)($d['question'] ?? '');
        if (!$nl) { http_response_code(400); echo json_encode(['error' => 'no_question']); return; }
        $system = "You are a SOC threat-hunter assistant. Convert the user's question into a search expression for Spectranox hunt syntax. Supported fields: severity, category, action, src_ip, dst_ip, user_name, host_name, process_name, http_url, file_hash_sha256, outcome. Use field:value form (wildcards with *). Return only the query string, no commentary.";
        echo json_encode(AI::complete(AI::PURPOSE_NL_HUNT, $nl, $system));
        return;

    case 'explain':
        $what = (string)($d['text'] ?? '');
        if (!$what) { http_response_code(400); echo json_encode(['error' => 'no_text']); return; }
        $system = "You are a security analyst. Explain the following technical artifact (log line, command, hash, IOC, ATT&CK technique) clearly for an L1 SOC analyst. Keep under 200 words. Add a one-line risk rating.";
        echo json_encode(AI::complete(AI::PURPOSE_EXPLAIN, $what, $system));
        return;

    case 'generate_rule':
        $req = (string)($d['description'] ?? '');
        if (!$req) { http_response_code(400); echo json_encode(['error' => 'no_description']); return; }
        $system = "You are a detection engineer. Output a valid Sigma rule (YAML) that matches the user's described threat. Use logsource and detection blocks. Include MITRE ATT&CK tags. Output ONLY YAML — no markdown fences, no commentary.";
        echo json_encode(AI::complete(AI::PURPOSE_GENRULE, $req, $system));
        return;
}

http_response_code(404);
echo json_encode(['error' => 'unknown_action']);
