<?php
declare(strict_types=1);

if (!defined("BASE_PATH")) {
    define("BASE_PATH", dirname(__DIR__, 2));
    require BASE_PATH . "/config/bootstrap.php";
}

use Spectranox\Core\{Auth, DB, Tenant, Csrf, Http\Request};
use Spectranox\Modules\Detection\{EntityGraph, ThreatActorTracker, KillChain, CampaignDetector};

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

if (!Auth::check() && !Auth::tryApiAuth()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
if (function_exists("session_write_close")) @session_write_close();
Auth::require('alert.read');
$tid = Tenant::require();
$action = $_GET['action'] ?? 'chains';
$id = $request->params['id'] ?? ($_GET['id'] ?? null);
$csrfOk = !Auth::user() || Csrf::check($request->header('x-csrf-token'));

switch ($action) {
    case 'chains':
        echo json_encode(['data' => DB::all(
            "SELECT id, name, severity, pivot_type, pivot_value, tactics, techniques, stage_count, score, status, first_seen, last_seen
               FROM attack_chains WHERE tenant_id = :t ORDER BY last_seen DESC LIMIT 200", ['t' => $tid])]);
        return;

    case 'chain':
        $row = DB::first("SELECT * FROM attack_chains WHERE id = :i AND tenant_id = :t", ['i' => $id, 't' => $tid]);
        if (!$row) { http_response_code(404); echo json_encode(['error' => 'not_found']); return; }
        $alertIds = json_decode((string)($row['alert_ids'] ?? '[]'), true) ?: [];
        $alerts = [];
        if ($alertIds) {
            $in = implode(',', array_fill(0, count($alertIds), '?'));
            // Defence-in-depth: also tenant-scope (alert_ids come from a tenant-owned chain).
            $alerts = DB::all("SELECT id, title, severity, mitre_tactic, mitre_technique, last_seen FROM alerts WHERE id IN ($in) AND tenant_id = ?", array_merge(array_values($alertIds), [$tid]));
        }
        $row['alerts'] = $alerts;
        echo json_encode($row);
        return;

    case 'graph':
        $type = (string)($_GET['type'] ?? '');
        $value = (string)($_GET['value'] ?? '');
        if ($type === '' || $value === '') { http_response_code(422); echo json_encode(['error' => 'type_value_required']); return; }
        echo json_encode(EntityGraph::subgraph($tid, $type, $value, (int)($_GET['limit'] ?? 50)));
        return;

    case 'campaigns':
        echo json_encode(['data' => DB::all(
            "SELECT id, name, description, severity, indicators, entity_count, alert_count, status, first_seen, last_seen
               FROM campaigns WHERE tenant_id = :t ORDER BY last_seen DESC LIMIT 200", ['t' => $tid])]);
        return;

    case 'campaign':
        $row = DB::first("SELECT * FROM campaigns WHERE id = :i AND tenant_id = :t", ['i' => $id, 't' => $tid]);
        if (!$row) { http_response_code(404); echo json_encode(['error' => 'not_found']); return; }
        $row['members'] = DB::all("SELECT ref_type, ref_value, added_at FROM campaign_members WHERE campaign_id = :c", ['c' => $id]);
        echo json_encode($row);
        return;

    case 'actors':
        if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
            Auth::require('detection.write');
            if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
            $d = $request->json();
            if (empty($d['name'])) { http_response_code(422); echo json_encode(['error' => 'name_required']); return; }
            $newId = ThreatActorTracker::create($tid, $d);
            echo json_encode(['ok' => true, 'id' => $newId]);
            return;
        }
        echo json_encode(['data' => ThreatActorTracker::list($tid)]);
        return;

    case 'actor_sightings':
        if (!$id) { http_response_code(422); echo json_encode(['error' => 'id_required']); return; }
        echo json_encode(['data' => ThreatActorTracker::sightings((string)$id, $tid)]);
        return;

    case 'recompute':
        // Force a correlation pass for this tenant (on-demand attack-story build).
        Auth::require('detection.write');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $out = [];
        try { $out['chains'] = KillChain::detect($tid); } catch (\Throwable $e) { $out['error'] = 'migration_required'; }
        try { $out['graph_edges'] = EntityGraph::rebuild($tid); } catch (\Throwable $e) {}
        try { $out['campaigns'] = CampaignDetector::detect($tid); } catch (\Throwable $e) {}
        try { $out['sightings'] = ThreatActorTracker::track($tid); } catch (\Throwable $e) {}
        echo json_encode(['ok' => true] + $out);
        return;
}

http_response_code(404);
echo json_encode(['error' => 'unknown_action']);
