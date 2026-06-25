<?php
/**
 * Task 2 — Alert Lifecycle Engine tests.
 */
declare(strict_types=1);

use Spectranox\Core\DB;
use Spectranox\Modules\Alerts\Manager as AlertManager;

function _task2_cleanup(): void {
    DB::run("DELETE FROM alert_status_history WHERE tenant_id LIKE 'TSTN\\_%'");
    DB::run("DELETE FROM alerts WHERE tenant_id LIKE 'TSTN\\_%'");
    DB::run("DELETE FROM users WHERE tenant_id LIKE 'TSTN\\_%'");
    DB::run("DELETE FROM tenants WHERE id LIKE 'TSTN\\_%'");
}

return [
    'test_initial_history_recorded' => function (): void {
        _task2_cleanup();
        
        DB::insert('tenants', [
            'id' => 'TSTN_LIFECYCLE',
            'slug' => 'test-tenant-lfc',
            'name' => 'Test Tenant Lifecycle',
            'status' => 'active',
        ]);
        
        $alertData = [
            'tenant_id' => 'TSTN_LIFECYCLE',
            'title' => 'Test Lifecycle Alert',
            'severity' => 'HIGH',
            'risk_score' => 50,
            'confidence' => 80,
            'entities' => [],
            'event_ids' => [],
        ];
        
        $alert = AlertManager::createOrCorrelate($alertData);
        assertTrue(!empty($alert['id']), 'Alert created');
        
        // Verify history has '' -> 'new' transition
        $history = AlertManager::history('TSTN_LIFECYCLE', $alert['id']);
        assertEquals(1, count($history), 'Initial history record exists');
        assertEquals('', $history[0]['old_status']);
        assertEquals('new', $history[0]['new_status']);
        assertEquals('Alert created', $history[0]['reason']);
        
        // Verify signature chain verification is intact
        $verify = AlertManager::verifyHistoryChain('TSTN_LIFECYCLE', $alert['id']);
        assertEquals(1, $verify['verified']);
        assertEquals(0, count($verify['broken']));
        
        _task2_cleanup();
    },
    
    'test_status_transition_signatures' => function (): void {
        _task2_cleanup();
        
        DB::insert('tenants', [
            'id' => 'TSTN_LIFECYCLE',
            'slug' => 'test-tenant-lfc',
            'name' => 'Test Tenant Lifecycle',
            'status' => 'active',
        ]);
        
        DB::insert('users', [
            'id' => 'USR_L1_ANALYST',
            'tenant_id' => 'TSTN_LIFECYCLE',
            'email' => 'analyst@spectranox.com',
            'username' => 'analyst_lfc',
            'display_name' => 'L1 Analyst',
            'role' => 'analyst_l1',
            'status' => 'active',
        ]);
        
        $alertData = [
            'tenant_id' => 'TSTN_LIFECYCLE',
            'title' => 'Test Lifecycle Alert',
            'severity' => 'HIGH',
            'risk_score' => 50,
            'confidence' => 80,
            'entities' => [],
            'event_ids' => [],
        ];
        
        $alert = AlertManager::createOrCorrelate($alertData);
        
        // Acknowledge alert
        $ok = AlertManager::acknowledge('TSTN_LIFECYCLE', $alert['id'], 'USR_L1_ANALYST');
        assertTrue($ok, 'Acknowledge succeeded');
        
        // Transition to investigating
        $ok = AlertManager::update('TSTN_LIFECYCLE', $alert['id'], [
            'status' => 'investigating',
            'reason' => 'Starting analysis'
        ]);
        assertTrue($ok, 'Transition to investigating succeeded');
        
        // Transition to escalated
        $ok = AlertManager::update('TSTN_LIFECYCLE', $alert['id'], [
            'status' => 'escalated',
            'reason' => 'Escalating to Tier 2'
        ]);
        assertTrue($ok, 'Transition to escalated succeeded');
        
        // Close alert
        $ok = AlertManager::close('TSTN_LIFECYCLE', $alert['id'], 'containment completed', 'USR_L1_ANALYST');
        assertTrue($ok, 'Close succeeded');
        
        // Verify history has 5 records ('', new, investigating, escalated, closed)
        $history = AlertManager::history('TSTN_LIFECYCLE', $alert['id']);
        assertEquals(5, count($history), 'Five history records exist');
        assertEquals('new', $history[0]['new_status']);
        assertEquals('acknowledged', $history[1]['new_status']);
        assertEquals('investigating', $history[2]['new_status']);
        assertEquals('escalated', $history[3]['new_status']);
        assertEquals('closed', $history[4]['new_status']);
        
        // Verify signatures verification
        $verify = AlertManager::verifyHistoryChain('TSTN_LIFECYCLE', $alert['id']);
        assertEquals(5, $verify['verified']);
        assertEquals(0, count($verify['broken']));
        
        _task2_cleanup();
    },
    
    'test_invalid_status_rejected' => function (): void {
        _task2_cleanup();
        
        DB::insert('tenants', [
            'id' => 'TSTN_LIFECYCLE',
            'slug' => 'test-tenant-lfc',
            'name' => 'Test Tenant Lifecycle',
            'status' => 'active',
        ]);
        
        $alert = AlertManager::createOrCorrelate([
            'tenant_id' => 'TSTN_LIFECYCLE',
            'title' => 'Test Lifecycle Alert',
            'severity' => 'HIGH',
            'risk_score' => 50,
            'confidence' => 80,
            'entities' => [],
            'event_ids' => [],
        ]);
        
        // Update to invalid status
        $ok = AlertManager::update('TSTN_LIFECYCLE', $alert['id'], [
            'status' => 'invalid_status_name'
        ]);
        // Update shouldn't transition status, history remains 1
        $history = AlertManager::history('TSTN_LIFECYCLE', $alert['id']);
        assertEquals(1, count($history), 'Invalid status transition was ignored');
        
        _task2_cleanup();
    },
    
    'test_tamper_detection' => function (): void {
        _task2_cleanup();
        
        DB::insert('tenants', [
            'id' => 'TSTN_LIFECYCLE',
            'slug' => 'test-tenant-lfc',
            'name' => 'Test Tenant Lifecycle',
            'status' => 'active',
        ]);
        
        DB::insert('users', [
            'id' => 'USR_L1_ANALYST',
            'tenant_id' => 'TSTN_LIFECYCLE',
            'email' => 'analyst@spectranox.com',
            'username' => 'analyst_lfc',
            'display_name' => 'L1 Analyst',
            'role' => 'analyst_l1',
            'status' => 'active',
        ]);
        
        $alert = AlertManager::createOrCorrelate([
            'tenant_id' => 'TSTN_LIFECYCLE',
            'title' => 'Test Lifecycle Alert',
            'severity' => 'HIGH',
            'risk_score' => 50,
            'confidence' => 80,
            'entities' => [],
            'event_ids' => [],
        ]);
        
        AlertManager::acknowledge('TSTN_LIFECYCLE', $alert['id'], 'USR_L1_ANALYST');
        
        // Corrupt/tamper with a transition record in database
        DB::run("UPDATE alert_status_history SET new_status = 'suppressed' WHERE alert_id = :aid AND old_status = 'new'", ['aid' => $alert['id']]);
        
        // Verify chain verification catches the break
        $verify = AlertManager::verifyHistoryChain('TSTN_LIFECYCLE', $alert['id']);
        assertEquals(1, count($verify['broken']), 'Tampering caught');
        
        _task2_cleanup();
    }
];
