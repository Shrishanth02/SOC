<?php
/**
 * Task 1 — Alert Forensic Telemetry & Investigation tests.
 */
declare(strict_types=1);

use Spectranox\Core\DB;
use Spectranox\Modules\Alerts\Manager as AlertManager;

function _task1_cleanup(): void {
    DB::run("DELETE FROM alerts WHERE tenant_id LIKE 'TSTN\\_%'");
    DB::run("DELETE FROM events WHERE tenant_id LIKE 'TSTN\\_%'");
    DB::run("DELETE FROM tenants WHERE id LIKE 'TSTN\\_%'");
}

return [
    'alert_forensic_data_serialization' => function (): void {
        _task1_cleanup();
        
        // Setup a tenant
        DB::insert('tenants', [
            'id' => 'TSTN_ALERT_TEST',
            'slug' => 'test-tenant-task1',
            'name' => 'Test Tenant Task1',
            'status' => 'active',
        ]);
        
        // Mock event data with raw HTTP info
        $rawEvent = [
            'http_method' => 'POST',
            'http_url' => 'https://example.com/api/v1/test?user=admin',
            'user_agent' => 'Mozilla/5.0 Test',
            'raw' => json_encode([
                'http_method' => 'POST',
                'http_url' => 'https://example.com/api/v1/test?user=admin',
                'request' => [
                    'query' => 'user=admin',
                    'body' => '{"payload": "test"}',
                    'cookies' => ['session' => '12345'],
                    'headers' => ['Host' => 'example.com', 'Content-Type' => 'application/json'],
                    'referer' => 'https://google.com',
                ],
                'response' => [
                    'code' => 403,
                    'length' => 125,
                    'waf_result' => 'blocked',
                ],
                'findings' => [
                    'SQLI-001' => ['category' => 'sqli', 'where' => 'body', 'weight' => 10],
                ]
            ]),
            'message' => 'WAF SQL Injection blocked',
        ];
        
        // Create an alert
        $alertData = [
            'tenant_id' => 'TSTN_ALERT_TEST',
            'title' => 'SQL Injection Detected',
            'description' => 'Test alert description',
            'severity' => 'HIGH',
            'risk_score' => 85,
            'confidence' => 90,
            'entities' => ['ips' => ['1.2.3.4']],
            'event_ids' => ['EV-123'],
            'triggering_event' => $rawEvent,
        ];
        
        $alert = AlertManager::createOrCorrelate($alertData);
        assertTrue(!empty($alert['id']), 'Alert created successfully');
        
        // Verify forensic_data in DB
        $stored = DB::first("SELECT forensic_data FROM alerts WHERE id = :id", ['id' => $alert['id']]);
        assertTrue(!empty($stored['forensic_data']), 'forensic_data is not empty');
        
        $forensics = json_decode($stored['forensic_data'], true);
        assertTrue(is_array($forensics), 'forensic_data is valid JSON');
        assertEquals('POST', $forensics['request']['method'] ?? null);
        assertEquals('https://example.com/api/v1/test?user=admin', $forensics['request']['url'] ?? null);
        assertEquals('Mozilla/5.0 Test', $forensics['request']['user_agent'] ?? null);
        assertEquals(403, $forensics['response']['response_code'] ?? null);
        assertEquals('blocked', $forensics['response']['blocked_allowed'] ?? null);
        assertEquals('SQLI-001', $forensics['payload'][0]['rule_id'] ?? null);
        
        _task1_cleanup();
    },
    
    'alert_manager_find_attaches_events' => function (): void {
        _task1_cleanup();
        
        // Setup a tenant
        DB::insert('tenants', [
            'id' => 'TSTN_ALERT_TEST',
            'slug' => 'test-tenant-task1',
            'name' => 'Test Tenant Task1',
            'status' => 'active',
        ]);
        
        // Insert a dummy event
        $eventId = DB::insert('events', [
            'tenant_id' => 'TSTN_ALERT_TEST',
            'source' => 'web_sensor',
            'category' => 'web',
            'action' => 'blocked',
            'src_ip' => '5.6.7.8',
            'message' => 'Blocked request',
            'occurred_at' => date('Y-m-d H:i:s'),
            'received_at' => date('Y-m-d H:i:s'),
        ]);
        
        // Create an alert linking to that event
        $alertData = [
            'tenant_id' => 'TSTN_ALERT_TEST',
            'title' => 'Test Event Linking',
            'severity' => 'LOW',
            'risk_score' => 20,
            'confidence' => 50,
            'entities' => ['ips' => ['5.6.7.8']],
            'event_ids' => [$eventId],
        ];
        
        $alert = AlertManager::createOrCorrelate($alertData);
        
        // Find alert using AlertManager::find
        $found = AlertManager::find('TSTN_ALERT_TEST', $alert['id']);
        assertTrue($found !== null, 'Alert found');
        assertTrue(!empty($found['events']), 'Linked events attached to the alert');
        assertEquals((int)$eventId, (int)($found['events'][0]['id'] ?? 0));
        assertEquals('5.6.7.8', $found['events'][0]['src_ip'] ?? null);
        
        _task1_cleanup();
    }
];
