<?php
/**
 * Task 6 — Endpoint Agent 2.0 detection-content tests.
 *
 * Validates that the built-in Sigma rules shipped for the new endpoint
 * telemetry (service install, unsigned/new driver, WMI persistence, Linux
 * privilege escalation) compile and fire on representative agent events — and
 * don't fire on benign ones.
 *
 * Requires ext-mbstring (used by the Sigma matcher); self-skips without it.
 */
declare(strict_types=1);

use Spectranox\Core\Sigma;

function _ruleMatches(string $file, array $event): bool {
    $rule = Sigma::parseYaml((string)file_get_contents(BASE_PATH . '/data_detections/builtin/' . $file));
    $matcher = Sigma::compile($rule);
    return Sigma::logsourceMatches($rule, $event) && $matcher($event);
}

return [
    'builtin_rules_compile' => function (): void {
        foreach (glob(BASE_PATH . '/data_detections/builtin/*.yml') as $f) {
            $rule = Sigma::parseYaml((string)file_get_contents($f));
            Sigma::compile($rule); // throws on bad rule
        }
        assertTrue(true, 'all built-in rules compile');
    },

    'service_install_fires' => function (): void {
        if (!function_exists('mb_strtolower')) return;
        assertTrue(_ruleMatches('win_service_install.yml', [
            'category' => 'service', 'action' => 'service_installed', 'service_name' => 'EvilSvc',
        ]), 'service install matches');
        assertTrue(!_ruleMatches('win_service_install.yml', [
            'category' => 'service', 'action' => 'service_started',
        ]), 'benign service action does not match');
    },

    'driver_rule_unsigned_and_new' => function (): void {
        if (!function_exists('mb_strtolower')) return;
        assertTrue(_ruleMatches('win_driver_load_unsigned.yml', [
            'category' => 'driver', 'action' => 'driver_loaded', 'message' => 'unsigned driver',
        ]), 'unsigned driver matches');
        assertTrue(_ruleMatches('win_driver_load_unsigned.yml', [
            'category' => 'driver', 'action' => 'driver_loaded_new',
        ]), 'new driver matches');
        assertTrue(!_ruleMatches('win_driver_load_unsigned.yml', [
            'category' => 'driver', 'action' => 'driver_loaded', 'message' => 'microsoft signed',
        ]), 'signed known driver does not match');
    },

    'wmi_persistence_fires' => function (): void {
        if (!function_exists('mb_strtolower')) return;
        assertTrue(_ruleMatches('win_wmi_persistence.yml', [
            'category' => 'wmi', 'action' => 'wmi_persistence',
        ]), 'wmi persistence matches');
    },

    'linux_privesc_fires' => function (): void {
        if (!function_exists('mb_strtolower')) return;
        assertTrue(_ruleMatches('linux_privesc_setuid.yml', [
            'product' => 'linux', 'category' => 'file', 'action' => 'setuid_binary_recent',
        ]), 'setuid binary matches');
        assertTrue(_ruleMatches('linux_privesc_setuid.yml', [
            'product' => 'linux', 'category' => 'authentication', 'action' => 'privilege_escalation_sudo',
        ]), 'sudo privesc matches');
    },
];
