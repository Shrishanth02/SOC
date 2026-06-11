<?php
/**
 * Task 15 — Enterprise Integrations unit tests (database-free).
 *
 * Validates the unified-ingestion normalizers map representative vendor records
 * to the ECS-lite event shape.
 */
declare(strict_types=1);

use Spectranox\Modules\Integrations\Normalizer;

return [
    'vendor_catalog' => function (): void {
        $v = Normalizer::vendors();
        foreach (['aws_cloudtrail', 'azure_signin', 'okta', 'crowdstrike', 'palo_alto', 'fortinet'] as $need) {
            assertTrue(in_array($need, $v, true), "catalog has $need");
        }
        assertNull(Normalizer::normalize('not_a_vendor', []), 'unknown vendor → null');
    },

    'aws_cloudtrail_normalize' => function (): void {
        $e = Normalizer::normalize('aws_cloudtrail', [
            'eventTime' => '2026-06-11T10:00:00Z', 'eventName' => 'ConsoleLogin',
            'sourceIPAddress' => '1.2.3.4', 'userIdentity' => ['userName' => 'alice'],
            'errorCode' => 'AccessDenied', 'eventSource' => 'signin.amazonaws.com',
        ]);
        assertEquals('cloud', $e['category'], 'category cloud');
        assertEquals('ConsoleLogin', $e['action'], 'action from eventName');
        assertEquals('1.2.3.4', $e['src_ip'], 'src ip');
        assertEquals('alice', $e['user_name'], 'user');
        assertEquals('failure', $e['outcome'], 'errorCode → failure');
    },

    'azure_signin_success_vs_failure' => function (): void {
        $ok = Normalizer::normalize('azure_signin', ['createdDateTime' => 'x', 'userPrincipalName' => 'a@b.c', 'ipAddress' => '9.9.9.9', 'status' => ['errorCode' => 0]]);
        assertEquals('success', $ok['outcome'], 'errorCode 0 → success');
        assertEquals('authentication', $ok['category'], 'category auth');
        $fail = Normalizer::normalize('azure_signin', ['status' => ['errorCode' => 50126]]);
        assertEquals('failure', $fail['outcome'], 'nonzero errorCode → failure');
    },

    'okta_outcome_mapping' => function (): void {
        $e = Normalizer::normalize('okta', [
            'published' => 'x', 'eventType' => 'user.session.start',
            'actor' => ['alternateId' => 'bob@x.io'], 'client' => ['ipAddress' => '8.8.8.8'],
            'outcome' => ['result' => 'FAILURE'],
        ]);
        assertEquals('failure', $e['outcome'], 'okta failure mapped');
        assertEquals('bob@x.io', $e['user_name'], 'actor alternateId');
    },

    'crowdstrike_severity_from_score' => function (): void {
        $e = Normalizer::normalize('crowdstrike', [
            'created_timestamp' => 'x', 'max_severity' => 85,
            'device' => ['hostname' => 'WS1'],
            'behaviors' => [['technique_id' => 'T1059', 'filename' => 'evil.exe', 'tactic' => 'Execution']],
        ]);
        assertEquals('CRITICAL', $e['severity'], 'score 85 → critical');
        assertEquals('T1059', $e['mitre_technique'], 'technique mapped');
        assertEquals('endpoint', $e['category'], 'category endpoint');
    },

    'firewall_network_category' => function (): void {
        $pa = Normalizer::normalize('palo_alto', ['src' => '10.0.0.1', 'dst' => '10.0.0.2', 'action' => 'deny', 'severity' => 'high']);
        assertEquals('network', $pa['category'], 'palo alto network');
        assertEquals('failure', $pa['outcome'], 'deny → failure');
        assertEquals('HIGH', $pa['severity'], 'severity mapped');
        $ft = Normalizer::normalize('fortinet', ['srcip' => '10.0.0.1', 'dstip' => '10.0.0.2', 'action' => 'accept', 'level' => 'warning']);
        assertEquals('success', $ft['outcome'], 'accept → success');
        assertEquals('MEDIUM', $ft['severity'], 'warning → medium');
    },
];
