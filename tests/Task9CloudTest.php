<?php
/**
 * Task 9 — Cloud Security detections (end-to-end: Normalizer → Sigma rule).
 *
 * Each cloud record is normalized exactly as the ingestion endpoint would, then
 * matched against the real builtin cloud rule. Validates the new Kubernetes
 * normalizer and every cloud rule fires on a malicious record / stays quiet on
 * a benign one. No parallel engine — same Detection pipeline as web/endpoint.
 */
declare(strict_types=1);

use Spectranox\Modules\Integrations\Normalizer;
use Spectranox\Modules\Detection\RuleTester;

$dir = __DIR__ . '/../data_detections/builtin/';
$load = fn(string $f): string => (string)file_get_contents($dir . $f);

/** Normalize a vendor record then test it against a rule file. */
$fires = function (string $ruleFile, string $vendor, array $record) use ($dir): bool {
    $ev = Normalizer::normalize($vendor, $record);
    if ($ev === null) return false;
    $r = RuleTester::evaluate((string)file_get_contents($dir . $ruleFile), $ev);
    return (bool)($r['matched'] ?? false);
};

return [
    'k8s_normalizer_shapes_event' => function (): void {
        $ev = Normalizer::normalize('k8s_audit', [
            'verb' => 'create',
            'objectRef' => ['resource' => 'pods', 'subresource' => 'exec', 'namespace' => 'default'],
            'user' => ['username' => 'attacker'],
            'sourceIPs' => ['10.1.2.3'],
            'responseStatus' => ['code' => 101],
            'requestReceivedTimestamp' => '2026-06-13T00:00:00Z',
        ]);
        assertEquals('cloud', $ev['category'], 'k8s events are category cloud');
        assertEquals('create:exec', $ev['action'], 'verb:subresource action');
        assertEquals('attacker', $ev['user_name']);
        assertEquals('10.1.2.3', $ev['src_ip']);
    },

    'aws_root_usage' => function () use ($fires): void {
        if (!function_exists('mb_strtolower')) return;
        assertTrue($fires('cloud_aws_root_usage.yml', 'aws_cloudtrail', ['eventName' => 'RunInstances', 'eventTime' => 't', 'sourceIPAddress' => '1.2.3.4', 'userIdentity' => ['type' => 'Root']]), 'root activity fires');
        assertTrue(!$fires('cloud_aws_root_usage.yml', 'aws_cloudtrail', ['eventName' => 'RunInstances', 'userIdentity' => ['type' => 'IAMUser']]), 'IAM user does not fire');
    },
    'aws_console_login_no_mfa' => function () use ($fires): void {
        if (!function_exists('mb_strtolower')) return;
        assertTrue($fires('cloud_aws_console_login_no_mfa.yml', 'aws_cloudtrail', ['eventName' => 'ConsoleLogin', 'responseElements' => ['ConsoleLogin' => 'Success'], 'additionalEventData' => ['MFAUsed' => 'No'], 'userIdentity' => ['type' => 'IAMUser']]), 'login without MFA fires');
        assertTrue(!$fires('cloud_aws_console_login_no_mfa.yml', 'aws_cloudtrail', ['eventName' => 'ConsoleLogin', 'responseElements' => ['ConsoleLogin' => 'Success'], 'additionalEventData' => ['MFAUsed' => 'Yes']]), 'login with MFA does not fire');
    },
    'aws_iam_priv_esc' => function () use ($fires): void {
        if (!function_exists('mb_strtolower')) return;
        assertTrue($fires('cloud_aws_iam_priv_esc.yml', 'aws_cloudtrail', ['eventName' => 'AttachUserPolicy', 'userIdentity' => ['type' => 'IAMUser']]), 'AttachUserPolicy fires');
        assertTrue(!$fires('cloud_aws_iam_priv_esc.yml', 'aws_cloudtrail', ['eventName' => 'GetUser', 'userIdentity' => ['type' => 'IAMUser']]), 'GetUser does not fire');
    },
    'aws_logging_disabled' => function () use ($fires): void {
        if (!function_exists('mb_strtolower')) return;
        assertTrue($fires('cloud_aws_logging_disabled.yml', 'aws_cloudtrail', ['eventName' => 'StopLogging']), 'StopLogging fires');
        assertTrue(!$fires('cloud_aws_logging_disabled.yml', 'aws_cloudtrail', ['eventName' => 'DescribeTrails']), 'DescribeTrails does not fire');
    },
    'aws_security_group_open' => function () use ($fires): void {
        if (!function_exists('mb_strtolower')) return;
        assertTrue($fires('cloud_aws_security_group_open.yml', 'aws_cloudtrail', ['eventName' => 'AuthorizeSecurityGroupIngress', 'requestParameters' => ['ipPermissions' => ['items' => [['ipRanges' => ['items' => [['cidrIp' => '0.0.0.0/0']]]]]]]]), 'open ingress fires');
        assertTrue(!$fires('cloud_aws_security_group_open.yml', 'aws_cloudtrail', ['eventName' => 'AuthorizeSecurityGroupIngress', 'requestParameters' => ['ipPermissions' => ['items' => [['ipRanges' => ['items' => [['cidrIp' => '10.0.0.0/8']]]]]]]]), 'internal cidr does not fire');
    },
    'gcp_iam_owner_grant' => function () use ($fires): void {
        if (!function_exists('mb_strtolower')) return;
        assertTrue($fires('cloud_gcp_iam_grant.yml', 'gcp_audit', ['timestamp' => 't', 'protoPayload' => ['methodName' => 'SetIamPolicy', 'serviceName' => 'crm', 'requestMetadata' => ['callerIp' => '1.2.3.4'], 'authenticationInfo' => ['principalEmail' => 'x@y'], 'request' => ['policy' => ['bindings' => [['role' => 'roles/owner']]]]]]), 'owner grant fires');
        assertTrue(!$fires('cloud_gcp_iam_grant.yml', 'gcp_audit', ['protoPayload' => ['methodName' => 'SetIamPolicy', 'request' => ['policy' => ['bindings' => [['role' => 'roles/viewer']]]]]]), 'viewer grant does not fire');
    },
    'azure_risky_signin' => function () use ($fires): void {
        if (!function_exists('mb_strtolower')) return;
        assertTrue($fires('cloud_azure_risky_signin.yml', 'azure_signin', ['createdDateTime' => 't', 'userPrincipalName' => 'a@b', 'ipAddress' => '1.2.3.4', 'status' => ['errorCode' => 0], 'riskState' => 'atRisk']), 'risky signin fires');
        assertTrue(!$fires('cloud_azure_risky_signin.yml', 'azure_signin', ['userPrincipalName' => 'a@b', 'status' => ['errorCode' => 0], 'riskState' => 'none', 'riskLevelAggregated' => 'none', 'clientAppUsed' => 'Browser']), 'clean signin does not fire');
    },
    'k8s_exec_into_pod' => function () use ($fires): void {
        if (!function_exists('mb_strtolower')) return;
        assertTrue($fires('cloud_k8s_exec.yml', 'k8s_audit', ['verb' => 'create', 'objectRef' => ['resource' => 'pods', 'subresource' => 'exec'], 'user' => ['username' => 'bad'], 'requestReceivedTimestamp' => 't']), 'pod exec fires');
        assertTrue(!$fires('cloud_k8s_exec.yml', 'k8s_audit', ['verb' => 'get', 'objectRef' => ['resource' => 'pods'], 'user' => ['username' => 'ok'], 'requestReceivedTimestamp' => 't']), 'pod get does not fire');
    },
];
