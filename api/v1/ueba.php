<?php
declare(strict_types=1);

if (!defined("BASE_PATH")) {
    define("BASE_PATH", dirname(__DIR__, 2));
    require BASE_PATH . "/config/bootstrap.php";
}

use Spectranox\Core\{Auth, DB, Tenant, Csrf, TrustScore, Http\Request};
use Spectranox\Modules\UEBA\{BehaviorScorer, PeerGroup, EntityRisk};

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

if (!Auth::check() && !Auth::tryApiAuth()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
if (function_exists("session_write_close")) @session_write_close();
Auth::require('alert.read');
$tid = Tenant::require();
$action = $_GET['action'] ?? 'entities';
$id = $request->params['id'] ?? ($_GET['id'] ?? null);
$csrfOk = !Auth::user() || Csrf::check($request->header('x-csrf-token'));

switch ($action) {
    case 'entities':
        try {
            $rows = DB::all(
                "SELECT entity_type, entity_key, entity_class, risk_score, behavior_score,
                        peer_outlier, ato_score, insider_score, updated_at
                   FROM ueba_entity_scores WHERE tenant_id = :t
                  ORDER BY risk_score DESC LIMIT 200", ['t' => $tid]
            );
        } catch (\Throwable $e) { http_response_code(409); echo json_encode(['error' => 'migration_required', 'detail' => 'Run migration 0004']); return; }
        echo json_encode(['data' => $rows]);
        return;

    case 'entity':
        $key = (string)($_GET['key'] ?? $id ?? '');
        $row = DB::first(
            "SELECT * FROM ueba_entity_scores WHERE tenant_id = :t AND entity_key = :k ORDER BY risk_score DESC LIMIT 1",
            ['t' => $tid, 'k' => $key]
        );
        if (!$row) { http_response_code(404); echo json_encode(['error' => 'not_found']); return; }
        echo json_encode($row);
        return;

    case 'risk':
        // Unified per-entity composite risk (Task 13), highest first.
        try {
            $rows = DB::all(
                "SELECT entity_type, entity_key, entity_class,
                        composite_risk, risk_score, behavior_score, ato_score, insider_score,
                        peer_outlier, risk_signals, updated_at
                   FROM ueba_entity_scores WHERE tenant_id = :t
                  ORDER BY COALESCE(composite_risk, risk_score) DESC LIMIT 200", ['t' => $tid]
            );
        } catch (\Throwable $e) { http_response_code(409); echo json_encode(['error' => 'migration_required', 'detail' => 'Run migration 0014']); return; }
        echo json_encode(['data' => $rows]);
        return;

    case 'trust':
        // Zero-Trust: continuous per-identity trust scores (lowest first), or one user via ?key=.
        $key = (string)($_GET['key'] ?? $id ?? '');
        try {
            if ($key !== '') {
                $one = TrustScore::forUser($tid, $key);
                if (!$one) { http_response_code(404); echo json_encode(['error' => 'user_not_found']); return; }
                echo json_encode($one);
            } else {
                echo json_encode(['data' => TrustScore::forTenant($tid)]);
            }
        } catch (\Throwable $e) { http_response_code(409); echo json_encode(['error' => 'migration_required', 'detail' => $e->getMessage()]); return; }
        return;

    case 'peer_groups':
        $rows = DB::all(
            "SELECT group_key, entity_type, member_count, feature_stats, outliers, updated_at
               FROM ueba_peer_groups WHERE tenant_id = :t ORDER BY member_count DESC", ['t' => $tid]
        );
        echo json_encode(['data' => $rows]);
        return;

    case 'recompute':
        Auth::require('detection.write');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $out = [];
        try { $out['scored'] = BehaviorScorer::run($tid); } catch (\Throwable $e) { http_response_code(409); echo json_encode(['error' => 'migration_required']); return; }
        try { $out['peer_groups'] = PeerGroup::run($tid); } catch (\Throwable $e) {}
        try { $out['entity_risk'] = EntityRisk::run($tid); } catch (\Throwable $e) {}
        echo json_encode(['ok' => true] + $out);
        return;
}

http_response_code(404);
echo json_encode(['error' => 'unknown_action']);
