<?php
/**
 * Route map.
 * Definitions: $router->{get|post|put|patch|delete}(path, handler)
 * Handler is either a closure (Request -> Response) or 'path/to/file.php'.
 */
declare(strict_types=1);

use Spectranox\Core\Http\Router;
use Spectranox\Core\Http\Request;
use Spectranox\Core\Http\Response;
use Spectranox\Core\Auth;

$router = new Router();

// ---------- Public ----------
$router->get('/login',                 'views/auth/login.php');
$router->post('/login',                'api/auth.php?action=login');
$router->get('/logout',                'api/auth.php?action=logout');
$router->get('/mfa',                   'views/auth/mfa.php');
$router->post('/mfa/verify',           'api/auth.php?action=verify_mfa');

// ---------- WebAuthn / passkey authentication (pre-auth ceremonies) ----------
$router->post('/api/v1/webauthn/auth/options', 'api/v1/webauthn.php?action=auth_options');
$router->post('/api/v1/webauthn/auth/verify',  'api/v1/webauthn.php?action=auth_verify');
// ---------- Token refresh (rotation) ----------
$router->post('/api/v1/auth/refresh',          'api/auth.php?action=refresh');

// ---------- Authenticated UI ----------
$router->group(['middleware' => ['auth']], function (Router $r) {
    $r->get('/',                       'views/dashboard.php');
    $r->get('/dashboard',              'views/dashboard.php');
    $r->get('/dashboards',             'views/dashboards.php');
    $r->get('/fleet',                  'views/fleet.php');
    $r->get('/attack',                 'views/attack.php');
    $r->get('/geomap',                 'views/geomap.php');
    $r->get('/alerts',                 'views/alerts/index.php');
    $r->get('/alerts/{id}',            'views/alerts/show.php');
    $r->get('/cases',                  'views/cases/index.php');
    $r->get('/cases/{id}',             'views/cases/show.php');
    $r->get('/hunt',                   'views/hunt.php');
    $r->get('/correlation',            'views/correlation.php');
    $r->get('/ueba',                   'views/ueba.php');
    $r->get('/datalake',               'views/datalake.php');
    $r->get('/attack-surface',         'views/attacksurface.php');
    $r->get('/blocklist',              'views/blocklist.php');
    $r->get('/detections',             'views/detections/index.php');
    $r->get('/detections/new',         'views/detections/editor.php');
    $r->get('/detections/coverage',    'views/detections/coverage.php');
    $r->get('/owasp',                  'views/owasp.php');
    $r->get('/owasp-api',              'views/owasp_api.php');
    $r->get('/detections/{id}',        'views/detections/editor.php');
    $r->get('/intel',                  'views/intel.php');
    $r->get('/playbooks',              'views/playbooks.php');
    $r->get('/assets',                 'views/assets.php');
    $r->get('/endpoints',              'views/endpoints.php');
    $r->get('/network',                'views/network.php');
    $r->get('/compliance',             'views/compliance.php');
    $r->get('/reports',                'views/reports.php');
    $r->get('/admin',                  'views/admin/index.php');
    $r->get('/admin/users',            'views/admin/users.php');
    $r->get('/admin/tenants',          'views/admin/tenants.php');
    $r->get('/admin/audit',            'views/admin/audit.php');
    $r->get('/admin/settings',         'views/admin/settings.php');
    $r->get('/admin/api-keys',         'views/admin/api_keys.php');
    $r->get('/ai',                     'views/ai.php');
    $r->get('/security',               'views/security.php');
    $r->get('/admin/login-history',    'views/admin/login_history.php');
});

// ---------- API v1 ----------
$router->group(['prefix' => '/api/v1'], function (Router $r) {
    // Ingestion (API key)
    $r->post('/events',                'api/v1/events.php');
    $r->post('/events/batch',          'api/v1/events.php?action=batch');

    // Enterprise integrations — unified ingestion framework (Task 15)
    $r->post('/integrations/ingest',   'api/v1/integrations.php?action=ingest');
    $r->get('/integrations/catalog',   'api/v1/integrations.php?action=catalog');

    // Blocklist enforcement — sensors pull their tenant's active IP blocks (API-key auth)
    $r->get('/blocklist',              'api/v1/blocklist.php');
    // Blocklist management (signed-in operators)
    $r->get('/blocklist/list',         'api/v1/blocklist.php?action=list');
    $r->post('/blocklist/block',       'api/v1/blocklist.php?action=block');
    $r->post('/blocklist/block-all',   'api/v1/blocklist.php?action=block_all');
    $r->post('/blocklist/unblock',     'api/v1/blocklist.php?action=unblock');

    // Agent
    $r->post('/agent/heartbeat',       'api/v1/agent.php?action=heartbeat');
    $r->post('/agent/telemetry',       'api/v1/agent.php?action=telemetry');
    $r->get('/agent/commands',         'api/v1/agent.php?action=poll_commands');
    $r->post('/agent/commands/{id}/result', 'api/v1/agent.php?action=command_result');
    $r->post('/agent/register',        'api/v1/agent.php?action=register');

    // Session-auth (UI)
    $r->get('/alerts',                 'api/v1/alerts.php');
    $r->get('/alerts/{id}',            'api/v1/alerts.php?action=show');
    $r->patch('/alerts/{id}',          'api/v1/alerts.php?action=update');
    $r->post('/alerts/{id}/ack',       'api/v1/alerts.php?action=ack');
    $r->post('/alerts/{id}/close',     'api/v1/alerts.php?action=close');

    $r->get('/cases',                  'api/v1/cases.php');
    $r->post('/cases',                 'api/v1/cases.php?action=create');
    $r->get('/cases/{id}',             'api/v1/cases.php?action=show');
    $r->patch('/cases/{id}',           'api/v1/cases.php?action=update');
    $r->post('/cases/{id}/notes',      'api/v1/cases.php?action=add_note');
    $r->post('/cases/{id}/evidence',   'api/v1/cases.php?action=add_evidence');
    $r->post('/cases/{id}/attach',     'api/v1/cases.php?action=attach_alert');
    $r->get('/cases/{id}/timeline',    'api/v1/cases.php?action=timeline');
    $r->get('/cases/{id}/attack',      'api/v1/cases.php?action=attack');
    $r->get('/cases/{id}/links',       'api/v1/cases.php?action=links');
    $r->post('/cases/{id}/link',       'api/v1/cases.php?action=link');
    $r->post('/cases/{id}/unlink',     'api/v1/cases.php?action=unlink');

    $r->get('/detections',             'api/v1/detections.php');
    // Literal sub-paths registered before {id} so they aren't captured as ids.
    $r->get('/detections/coverage',    'api/v1/detections.php?action=coverage');
    $r->get('/detections/performance', 'api/v1/detections.php?action=performance');
    $r->post('/detections/recompute-perf', 'api/v1/detections.php?action=recompute_perf');
    $r->post('/detections',            'api/v1/detections.php?action=create');
    $r->get('/detections/{id}',        'api/v1/detections.php?action=show');
    $r->put('/detections/{id}',        'api/v1/detections.php?action=update');
    $r->delete('/detections/{id}',     'api/v1/detections.php?action=delete');
    $r->post('/detections/{id}/test',  'api/v1/detections.php?action=test');
    $r->post('/detections/{id}/promote','api/v1/detections.php?action=promote');
    // Task 2 — versioning, simulation, testing framework, dependencies
    $r->get('/detections/{id}/versions',     'api/v1/detections.php?action=versions');
    $r->get('/detections/{id}/simulations',  'api/v1/detections.php?action=simulations');
    $r->get('/detections/{id}/tests',        'api/v1/detections.php?action=tests');
    $r->post('/detections/{id}/tests',       'api/v1/detections.php?action=tests');
    $r->post('/detections/{id}/tests/run',   'api/v1/detections.php?action=run_tests');
    $r->post('/detections/{id}/tests/delete','api/v1/detections.php?action=delete_test');
    $r->post('/detections/{id}/dependencies','api/v1/detections.php?action=set_dependencies');

    $r->get('/iocs',                   'api/v1/iocs.php');
    $r->post('/iocs',                  'api/v1/iocs.php?action=create');
    $r->post('/iocs/bulk',             'api/v1/iocs.php?action=bulk');
    $r->delete('/iocs/{id}',           'api/v1/iocs.php?action=delete');

    $r->get('/intel/lookup',           'api/v1/intel.php?action=lookup');
    $r->post('/intel/enrich',          'api/v1/intel.php?action=enrich');
    $r->post('/intel/feeds/{id}/run',  'api/v1/intel.php?action=run_feed');

    $r->get('/playbooks',              'api/v1/playbooks.php');
    $r->get('/playbooks/catalog',      'api/v1/playbooks.php?action=catalog');
    $r->get('/playbooks/approvals',    'api/v1/playbooks.php?action=approvals');
    $r->post('/playbooks',             'api/v1/playbooks.php?action=create');
    $r->get('/playbooks/{id}',         'api/v1/playbooks.php?action=show');
    $r->put('/playbooks/{id}',         'api/v1/playbooks.php?action=update');
    $r->post('/playbooks/{id}/toggle', 'api/v1/playbooks.php?action=toggle');
    $r->delete('/playbooks/{id}',      'api/v1/playbooks.php?action=delete');
    $r->post('/playbooks/{id}/run',    'api/v1/playbooks.php?action=run');
    $r->post('/playbooks/{id}/approve','api/v1/playbooks.php?action=approve');
    $r->post('/playbooks/{id}/deny',   'api/v1/playbooks.php?action=deny');

    $r->post('/hunt',                  'api/v1/hunt.php');
    $r->get('/hunt/packs',             'api/v1/hunt.php?action=packs');
    $r->post('/hunt/save',             'api/v1/hunt.php?action=save');
    $r->post('/hunt/{id}/run',         'api/v1/hunt.php?action=run');
    $r->delete('/hunt/{id}',           'api/v1/hunt.php?action=delete');
    $r->get('/hunt/stream',            'api/v1/hunt.php?action=stream');

    // Security Data Lake / search (Task 5)
    $r->get('/search',                 'api/v1/search.php?action=query');
    $r->post('/search',                'api/v1/search.php?action=query');
    $r->get('/search/status',          'api/v1/search.php?action=status');

    // UEBA 2.0 (Task 4)
    $r->get('/ueba/entities',          'api/v1/ueba.php?action=entities');
    $r->get('/ueba/risk',              'api/v1/ueba.php?action=risk');
    $r->get('/ueba/trust',             'api/v1/ueba.php?action=trust');
    $r->get('/ueba/entity',            'api/v1/ueba.php?action=entity');
    $r->get('/ueba/peer-groups',       'api/v1/ueba.php?action=peer_groups');
    $r->post('/ueba/recompute',        'api/v1/ueba.php?action=recompute');

    // Correlation Engine 2.0 (Task 3)
    $r->get('/correlation/chains',         'api/v1/correlation.php?action=chains');
    $r->get('/correlation/chains/{id}',    'api/v1/correlation.php?action=chain');
    $r->get('/correlation/graph',          'api/v1/correlation.php?action=graph');
    $r->get('/correlation/campaigns',      'api/v1/correlation.php?action=campaigns');
    $r->get('/correlation/campaigns/{id}', 'api/v1/correlation.php?action=campaign');
    $r->get('/correlation/actors',         'api/v1/correlation.php?action=actors');
    $r->post('/correlation/actors',        'api/v1/correlation.php?action=actors');
    $r->get('/correlation/actors/{id}/sightings', 'api/v1/correlation.php?action=actor_sightings');
    $r->post('/correlation/recompute',     'api/v1/correlation.php?action=recompute');

    $r->get('/assets',                 'api/v1/assets.php');
    // ASM (Task 11) — literals before {id}
    $r->get('/assets/attack-surface',  'api/v1/assets.php?action=attack_surface');
    $r->get('/assets/certificates',    'api/v1/assets.php?action=certificates');
    $r->post('/assets/scan-certs',     'api/v1/assets.php?action=scan_certs');
    $r->post('/assets/exposure',       'api/v1/assets.php?action=exposure');
    $r->post('/assets/import-scan',    'api/v1/assets.php?action=import_scan');
    $r->get('/assets/{id}',            'api/v1/assets.php?action=show');
    $r->post('/assets/{id}/command',   'api/v1/assets.php?action=command');
    $r->get('/assets/{id}/vulnerabilities',  'api/v1/assets.php?action=vulnerabilities');
    $r->post('/assets/{id}/vulnerabilities', 'api/v1/assets.php?action=vulnerabilities');

    // SOC notification system (in-app feed + per-user preferences)
    $r->get('/notifications',          'api/v1/notifications.php');
    $r->post('/notifications/ack-all', 'api/v1/notifications.php?action=ack_all');
    $r->post('/notifications/clear',   'api/v1/notifications.php?action=clear');
    $r->post('/notifications/test-email', 'api/v1/notifications.php?action=test_email');
    $r->post('/notifications/{id}/ack','api/v1/notifications.php?action=ack');
    $r->get('/notifications/prefs',    'api/v1/notifications.php?action=prefs');
    $r->post('/notifications/prefs',   'api/v1/notifications.php?action=save_prefs');

    $r->get('/dashboard/stats',        'api/v1/dashboard.php?action=stats');
    $r->get('/dashboard/stream',       'api/v1/dashboard.php?action=stream');
    $r->get('/dashboard/variant',      'api/v1/dashboard.php?action=variant');

    // Session management (Task 1) — manage your own active sessions
    $r->get('/sessions',               'api/v1/sessions.php');
    $r->post('/sessions/{id}/revoke',  'api/v1/sessions.php?action=revoke');
    $r->post('/sessions/revoke-others','api/v1/sessions.php?action=revoke_others');

    $r->get('/sessions/history',       'api/v1/sessions.php?action=history');

    // WebAuthn / passkey registration + management (Task 1) — active session
    $r->post('/webauthn/register/options', 'api/v1/webauthn.php?action=register_options');
    $r->post('/webauthn/register/verify',  'api/v1/webauthn.php?action=register_verify');
    $r->get('/webauthn/credentials',          'api/v1/webauthn.php?action=list');
    $r->post('/webauthn/credentials/{id}/delete', 'api/v1/webauthn.php?action=delete');

    // Security event auditing (Task 1)
    $r->get('/admin/login-history',    'api/v1/admin.php?action=login_history');

    // MSSP multi-tenant (Task 14)
    $r->get('/mssp/overview',          'api/v1/mssp.php?action=overview');
    $r->post('/mssp/branding',         'api/v1/mssp.php?action=set_branding');
    $r->post('/mssp/quotas',           'api/v1/mssp.php?action=set_quotas');
    $r->post('/mssp/billing',          'api/v1/mssp.php?action=set_billing');

    // Phase 2/5 — MSSP fleet console, ATT&CK matrix, threat geography
    $r->get('/fleet',                  'api/v1/fleet.php');
    $r->get('/attack-matrix',          'api/v1/attack_matrix.php');
    $r->get('/geo',                    'api/v1/geo.php');

    // Phase 3 — reports + compliance evidence
    $r->get('/reports',                'api/v1/reports.php');

    // Compliance reporting engine (Task 18)
    $r->get('/compliance/frameworks',  'api/v1/compliance.php?action=frameworks');
    $r->get('/compliance/report',      'api/v1/compliance.php?action=report');
    $r->get('/compliance/summary',     'api/v1/compliance.php?action=summary');

    $r->post('/ai/summarize',          'api/v1/ai.php?action=summarize');
    $r->post('/ai/hunt',               'api/v1/ai.php?action=nl_hunt');
    $r->post('/ai/explain',            'api/v1/ai.php?action=explain');
    $r->post('/ai/generate-rule',      'api/v1/ai.php?action=generate_rule');

    $r->get('/detections/owasp',       'api/v1/detections.php?action=owasp');
    $r->get('/detections/owasp-api',   'api/v1/detections.php?action=owasp_api');
    $r->get('/admin/audit',            'api/v1/admin.php?action=audit');
    $r->post('/admin/switch-tenant',   'api/v1/admin.php?action=switch_tenant');
    $r->get('/admin/users',            'api/v1/admin.php?action=users');
    $r->post('/admin/users',           'api/v1/admin.php?action=create_user');
    $r->post('/admin/users/{id}/reset','api/v1/admin.php?action=reset_user');
    $r->get('/admin/settings-data',    'api/v1/admin.php?action=get_settings');
    $r->post('/admin/settings-data',   'api/v1/admin.php?action=save_settings');
    $r->get('/admin/api-keys',         'api/v1/admin.php?action=api_keys');
    $r->post('/admin/api-keys',        'api/v1/admin.php?action=create_api_key');
    $r->get('/admin/api-keys/{id}/reveal', 'api/v1/admin.php?action=reveal_api_key');
    $r->post('/admin/api-keys/{id}/toggle','api/v1/admin.php?action=toggle_api_key');
    $r->delete('/admin/api-keys/{id}',     'api/v1/admin.php?action=delete_api_key');
});

// ---------- Health ----------
$router->get('/healthz',  fn(Request $r) => Response::json(['status' => 'ok', 'time' => date('c')]));
$router->get('/readyz',   'api/health.php');

return $router;
