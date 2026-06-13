<?php
declare(strict_types=1);

namespace Spectranox\Modules\Integrations;

/**
 * Unified ingestion framework.
 *
 * Each enterprise source (AWS, Azure, GCP, M365, Defender, CrowdStrike, Okta,
 * Duo, Cisco, Palo Alto, Fortinet, Check Point) emits records in its own
 * format. The Normalizer maps a vendor record to the platform's ECS-lite event
 * shape so everything downstream (detection, correlation, UEBA, hunting) works
 * uniformly. Parsers are pure and unit-tested; the ingestion endpoint feeds
 * their output straight into the events pipeline.
 */
final class Normalizer
{
    /** @return array<int,string> supported vendor ids */
    public static function vendors(): array
    {
        return ['aws_cloudtrail', 'azure_signin', 'gcp_audit', 'm365', 'k8s_audit', 'llm_app', 'defender',
                'crowdstrike', 'okta', 'duo', 'palo_alto', 'fortinet', 'checkpoint', 'cisco_asa'];
    }

    /** Normalize one vendor record into an ECS-lite event, or null if unknown. */
    public static function normalize(string $vendor, array $r): ?array
    {
        $base = ['source' => $vendor, 'category' => 'other', 'outcome' => 'unknown', 'severity' => 'INFO'];
        $event = match ($vendor) {
            'aws_cloudtrail' => self::awsCloudTrail($r),
            'azure_signin'   => self::azureSignin($r),
            'gcp_audit'      => self::gcpAudit($r),
            'm365'           => self::m365($r),
            'k8s_audit'      => self::k8sAudit($r),
            'llm_app'        => self::llmApp($r),
            'defender'       => self::defender($r),
            'crowdstrike'    => self::crowdstrike($r),
            'okta'           => self::okta($r),
            'duo'            => self::duo($r),
            'palo_alto'      => self::paloAlto($r),
            'fortinet'       => self::fortinet($r),
            'checkpoint'     => self::checkpoint($r),
            'cisco_asa'      => self::ciscoAsa($r),
            default          => null,
        };
        if ($event === null) return null;
        $event = array_merge($base, array_filter($event, fn($v) => $v !== null && $v !== ''));
        $event['raw'] = $r;
        return $event;
    }

    // ---------------- Cloud ----------------
    private static function awsCloudTrail(array $r): array
    {
        $err = $r['errorCode'] ?? null;
        return [
            'occurred_at' => $r['eventTime'] ?? null,
            'category'    => 'cloud',
            'action'      => $r['eventName'] ?? null,
            'src_ip'      => $r['sourceIPAddress'] ?? null,
            'user_name'   => $r['userIdentity']['userName'] ?? ($r['userIdentity']['arn'] ?? null),
            'outcome'     => $err ? 'failure' : 'success',
            'severity'    => $err ? 'MEDIUM' : 'INFO',
            'message'     => trim(($r['eventSource'] ?? '') . ' ' . ($r['eventName'] ?? '') . ($err ? " ($err)" : '')),
        ];
    }

    private static function azureSignin(array $r): array
    {
        $errCode = $r['status']['errorCode'] ?? 0;
        return [
            'occurred_at' => $r['createdDateTime'] ?? null,
            'category'    => 'authentication',
            'action'      => 'signin',
            'src_ip'      => $r['ipAddress'] ?? null,
            'user_name'   => $r['userPrincipalName'] ?? ($r['userDisplayName'] ?? null),
            'outcome'     => (int)$errCode === 0 ? 'success' : 'failure',
            'severity'    => (int)$errCode === 0 ? 'INFO' : 'MEDIUM',
            'message'     => $r['appDisplayName'] ?? 'Azure AD sign-in',
        ];
    }

    private static function gcpAudit(array $r): array
    {
        $proto = $r['protoPayload'] ?? [];
        return [
            'occurred_at' => $r['timestamp'] ?? null,
            'category'    => 'cloud',
            'action'      => $proto['methodName'] ?? null,
            'src_ip'      => $proto['requestMetadata']['callerIp'] ?? null,
            'user_name'   => $proto['authenticationInfo']['principalEmail'] ?? null,
            'outcome'     => isset($proto['status']['code']) && (int)$proto['status']['code'] !== 0 ? 'failure' : 'success',
            'message'     => $proto['serviceName'] ?? 'GCP audit',
        ];
    }

    private static function m365(array $r): array
    {
        return [
            'occurred_at' => $r['CreationTime'] ?? null,
            'category'    => 'cloud',
            'action'      => $r['Operation'] ?? null,
            'src_ip'      => $r['ClientIP'] ?? ($r['ActorIpAddress'] ?? null),
            'user_name'   => $r['UserId'] ?? null,
            'outcome'     => strtolower((string)($r['ResultStatus'] ?? '')) === 'success' ? 'success' : 'unknown',
            'message'     => $r['Workload'] ?? 'Microsoft 365',
        ];
    }

    private static function k8sAudit(array $r): array
    {
        $obj  = $r['objectRef'] ?? [];
        $verb = $r['verb'] ?? null;
        $res  = $obj['resource'] ?? null;
        $sub  = $obj['subresource'] ?? null;
        $code = $r['responseStatus']['code'] ?? null;
        $act  = $verb !== null ? $verb . ($sub ? ":$sub" : ($res ? ":$res" : '')) : null;
        return [
            'occurred_at' => $r['requestReceivedTimestamp'] ?? ($r['stageTimestamp'] ?? null),
            'category'    => 'cloud',
            'action'      => $act,
            'src_ip'      => $r['sourceIPs'][0] ?? null,
            'user_name'   => $r['user']['username'] ?? null,
            'outcome'     => ($code !== null && (int)$code >= 400) ? 'failure' : 'success',
            'message'     => trim('k8s ' . ($verb ?? '') . ' ' . ($res ?? '') . ($sub ? "/$sub" : '')
                                  . (isset($obj['namespace']) ? " ns={$obj['namespace']}" : '')),
        ];
    }

    private static function llmApp(array $r): array
    {
        // LLM-application telemetry: prompt/response/tool-call records from a
        // GenAI app or gateway. The full record (prompt, messages, tool_calls,
        // response) is preserved in `raw` for AI-security Sigma rules.
        $blocked = !empty($r['blocked']) || in_array(strtolower((string)($r['status'] ?? '')), ['blocked', 'rejected', 'error'], true);
        return [
            'occurred_at' => $r['timestamp'] ?? ($r['time'] ?? null),
            'category'    => 'llm',
            'action'      => $r['event_type'] ?? ($r['type'] ?? 'llm_prompt'),
            'src_ip'      => $r['src_ip'] ?? ($r['ip'] ?? null),
            'user_name'   => $r['user_id'] ?? ($r['user'] ?? null),
            'severity'    => self::sev((string)($r['severity'] ?? 'info')),
            'outcome'     => $blocked ? 'failure' : 'success',
            'message'     => 'LLM ' . ($r['model'] ?? 'app') . (isset($r['app']) ? " ({$r['app']})" : ''),
        ];
    }

    // ---------------- EDR ----------------
    private static function defender(array $r): array
    {
        return [
            'occurred_at' => $r['alertCreationTime'] ?? ($r['createdDateTime'] ?? null),
            'category'    => 'endpoint',
            'action'      => $r['category'] ?? 'defender_alert',
            'host_name'   => $r['computerDnsName'] ?? ($r['deviceDnsName'] ?? null),
            'user_name'   => $r['userPrincipalName'] ?? null,
            'severity'    => self::sev($r['severity'] ?? 'medium'),
            'outcome'     => 'unknown',
            'message'     => $r['title'] ?? 'Defender alert',
            'mitre_technique' => is_array($r['mitreTechniques'] ?? null) ? ($r['mitreTechniques'][0] ?? null) : null,
        ];
    }

    private static function crowdstrike(array $r): array
    {
        $behavior = $r['behaviors'][0] ?? [];
        return [
            'occurred_at' => $r['created_timestamp'] ?? null,
            'category'    => 'endpoint',
            'action'      => $behavior['tactic'] ?? 'falcon_detection',
            'host_name'   => $r['device']['hostname'] ?? null,
            'user_name'   => $behavior['user_name'] ?? null,
            'process_name'=> $behavior['filename'] ?? null,
            'command_line'=> $behavior['cmdline'] ?? null,
            'severity'    => self::sevFromScore((int)($r['max_severity'] ?? 50)),
            'mitre_technique' => $behavior['technique_id'] ?? null,
            'message'     => $behavior['description'] ?? 'CrowdStrike detection',
        ];
    }

    // ---------------- Identity ----------------
    private static function okta(array $r): array
    {
        $result = strtolower((string)($r['outcome']['result'] ?? ''));
        return [
            'occurred_at' => $r['published'] ?? null,
            'category'    => 'authentication',
            'action'      => $r['eventType'] ?? null,
            'src_ip'      => $r['client']['ipAddress'] ?? null,
            'user_name'   => $r['actor']['alternateId'] ?? ($r['actor']['displayName'] ?? null),
            'outcome'     => $result === 'success' ? 'success' : ($result === 'failure' ? 'failure' : 'unknown'),
            'severity'    => str_contains((string)($r['eventType'] ?? ''), 'deny') ? 'MEDIUM' : 'INFO',
            'message'     => $r['displayMessage'] ?? 'Okta event',
        ];
    }

    private static function duo(array $r): array
    {
        $result = strtolower((string)($r['result'] ?? ''));
        return [
            'occurred_at' => isset($r['timestamp']) ? date('c', (int)$r['timestamp']) : ($r['isotimestamp'] ?? null),
            'category'    => 'authentication',
            'action'      => 'mfa_' . ($r['factor'] ?? 'auth'),
            'src_ip'      => $r['ip'] ?? null,
            'user_name'   => $r['username'] ?? null,
            'outcome'     => $result === 'success' ? 'success' : 'failure',
            'severity'    => $result === 'success' ? 'INFO' : 'MEDIUM',
            'message'     => $r['reason'] ?? 'Duo authentication',
        ];
    }

    // ---------------- Network / firewall ----------------
    private static function paloAlto(array $r): array
    {
        return [
            'occurred_at' => $r['time_generated'] ?? ($r['receive_time'] ?? null),
            'category'    => 'network',
            'action'      => $r['action'] ?? null,
            'src_ip'      => $r['src'] ?? ($r['source'] ?? null),
            'dst_ip'      => $r['dst'] ?? ($r['destination'] ?? null),
            'dst_port'    => isset($r['dport']) ? (int)$r['dport'] : null,
            'severity'    => self::sev($r['severity'] ?? ($r['threat_severity'] ?? 'low')),
            'outcome'     => strtolower((string)($r['action'] ?? '')) === 'allow' ? 'success' : 'failure',
            'message'     => $r['threat_name'] ?? ($r['app'] ?? 'Palo Alto traffic'),
        ];
    }

    private static function fortinet(array $r): array
    {
        return [
            'occurred_at' => isset($r['eventtime']) ? date('c', (int)($r['eventtime'] / 1e9 ?: $r['eventtime'])) : null,
            'category'    => 'network',
            'action'      => $r['action'] ?? null,
            'src_ip'      => $r['srcip'] ?? null,
            'dst_ip'      => $r['dstip'] ?? null,
            'dst_port'    => isset($r['dstport']) ? (int)$r['dstport'] : null,
            'severity'    => self::sev($r['level'] ?? 'notice'),
            'outcome'     => strtolower((string)($r['action'] ?? '')) === 'accept' ? 'success' : 'failure',
            'message'     => $r['msg'] ?? ($r['attack'] ?? 'FortiGate event'),
        ];
    }

    private static function checkpoint(array $r): array
    {
        return [
            'occurred_at' => $r['time'] ?? null,
            'category'    => 'network',
            'action'      => $r['action'] ?? null,
            'src_ip'      => $r['src'] ?? null,
            'dst_ip'      => $r['dst'] ?? null,
            'dst_port'    => isset($r['service']) ? (int)$r['service'] : null,
            'severity'    => self::sev($r['severity'] ?? 'low'),
            'outcome'     => strtolower((string)($r['action'] ?? '')) === 'accept' ? 'success' : 'failure',
            'message'     => $r['rule_name'] ?? 'Check Point event',
        ];
    }

    private static function ciscoAsa(array $r): array
    {
        return [
            'occurred_at' => $r['timestamp'] ?? null,
            'category'    => 'network',
            'action'      => $r['action'] ?? ($r['message_id'] ?? null),
            'src_ip'      => $r['src_ip'] ?? ($r['src'] ?? null),
            'dst_ip'      => $r['dst_ip'] ?? ($r['dst'] ?? null),
            'severity'    => self::sev($r['severity'] ?? 'info'),
            'message'     => $r['message'] ?? 'Cisco ASA',
        ];
    }

    // ---------------- helpers ----------------
    private static function sev(string $s): string
    {
        return match (strtolower(trim($s))) {
            'critical', 'emergency', 'alert', '4' => 'CRITICAL',
            'high', 'error', '3'                  => 'HIGH',
            'medium', 'warning', 'notice', '2'    => 'MEDIUM',
            'low', '1'                            => 'LOW',
            default                               => 'INFO',
        };
    }

    private static function sevFromScore(int $score): string
    {
        return $score >= 80 ? 'CRITICAL' : ($score >= 60 ? 'HIGH' : ($score >= 40 ? 'MEDIUM' : 'LOW'));
    }
}
