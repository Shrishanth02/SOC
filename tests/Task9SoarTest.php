<?php
/**
 * Task 9 — SOAR Enterprise unit tests (database-free).
 *
 * Covers the action catalog (drives the visual builder palette) and the pure
 * Jira / ServiceNow ticket payload builders.
 */
declare(strict_types=1);

use Spectranox\Modules\Playbooks\Actions;
use Spectranox\Modules\Ticketing\{Jira, ServiceNow};

return [
    'action_catalog_includes_new_actions' => function (): void {
        $ids = array_column(Actions::catalog(), 'id');
        foreach (['block_ip', 'disable_user', 'isolate_endpoint', 'kill_process',
                  'quarantine_file', 'create_ticket', 'notify_slack', 'notify_teams'] as $need) {
            assertTrue(in_array($need, $ids, true), "catalog has $need");
        }
        // Every catalog entry maps to an implemented a_* method.
        foreach (Actions::catalog() as $a) {
            assertTrue(method_exists(Actions::class, 'a_' . $a['id']), "implemented: {$a['id']}");
            assertTrue(isset($a['label'], $a['category'], $a['inputs']), 'catalog entry shape');
        }
    },

    'jira_payload_shape' => function (): void {
        if (!function_exists('mb_substr')) return; // ext-mbstring required (prod dep)
        $p = Jira::buildIssue('SEC', 'Phishing alert', 'Details here', 'Task');
        assertEquals('SEC', $p['fields']['project']['key'], 'project key');
        assertEquals('Task', $p['fields']['issuetype']['name'], 'issue type');
        assertEquals('doc', $p['fields']['description']['type'], 'ADF description');
        assertEquals('Phishing alert', $p['fields']['summary'], 'summary');
    },

    'servicenow_incident_shape_and_severity' => function (): void {
        if (!function_exists('mb_substr')) return; // ext-mbstring required (prod dep)
        assertEquals(1, ServiceNow::severityToImpact('CRITICAL'), 'critical → impact 1');
        assertEquals(2, ServiceNow::severityToImpact('MEDIUM'), 'medium → impact 2');
        assertEquals(3, ServiceNow::severityToImpact('LOW'), 'low → impact 3');
        $inc = ServiceNow::buildIncident('Malware on WEB01', 'desc', 'HIGH');
        assertEquals('Malware on WEB01', $inc['short_description'], 'short description');
        assertEquals('1', $inc['impact'], 'high → impact 1');
        assertEquals('security', $inc['category'], 'security category');
    },
];
