<?php
declare(strict_types=1);

if (!defined("BASE_PATH")) {
    define("BASE_PATH", dirname(__DIR__, 2));
    require BASE_PATH . "/config/bootstrap.php";
}

use Spectranox\Core\{Auth, Tenant, Csrf, Http\Request};
use Spectranox\Modules\MSSP\TenantManager;

/** @var Request $request */
$request = $GLOBALS['request'] ?? Request::fromGlobals();
header('Content-Type: application/json');

if (!Auth::check()) { http_response_code(401); echo json_encode(['error' => 'unauth']); return; }
$tid = Tenant::require();
$isSuper = (Auth::user()['role'] ?? '') === 'super_admin';
$action = $_GET['action'] ?? 'overview';
$csrfOk = Csrf::check($request->header('x-csrf-token'));

// super_admin may target another tenant via ?tenant=, else self.
$target = ($isSuper && !empty($_GET['tenant'])) ? (string)$_GET['tenant'] : $tid;

switch ($action) {
    case 'overview':
        echo json_encode([
            'branding' => TenantManager::branding($target),
            'quotas'   => TenantManager::quotas($target),
            'billing'  => TenantManager::billing($target),
            'usage'    => TenantManager::usage($target, 30),
        ]);
        return;

    case 'set_branding':
        Auth::require('admin.settings');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        TenantManager::setBranding($target, $request->json());
        echo json_encode(['ok' => true, 'branding' => TenantManager::branding($target)]);
        return;

    case 'set_quotas':
        Auth::require('admin.settings');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        // Only super_admin sets quotas (MSSP operator); tenant_admin can view.
        if (!$isSuper) { http_response_code(403); echo json_encode(['error' => 'forbidden']); return; }
        TenantManager::setQuotas($target, array_map('intval', $request->json()));
        echo json_encode(['ok' => true, 'quotas' => TenantManager::quotas($target)]);
        return;

    case 'set_billing':
        Auth::require('admin.tenants');
        if (!$csrfOk) { http_response_code(403); echo json_encode(['error' => 'csrf']); return; }
        $d = $request->json();
        TenantManager::setBilling($target, (string)($d['plan'] ?? 'community'), $d['details'] ?? []);
        echo json_encode(['ok' => true, 'billing' => TenantManager::billing($target)]);
        return;
}

http_response_code(404);
echo json_encode(['error' => 'unknown_action']);
