<?php
declare(strict_types=1);

namespace Spectranox\Modules\Ticketing;

use Spectranox\Core\Logger;

/**
 * ServiceNow Table API connector. Creates incidents from playbook actions.
 * Config: instance (https://dev12345.service-now.com), user, password,
 * table (default 'incident'). Payload builder is pure for testability.
 */
final class ServiceNow
{
    /** Map a Spectranox severity to a ServiceNow impact/urgency (1=high..3=low). */
    public static function severityToImpact(string $severity): int
    {
        return match (strtoupper($severity)) {
            'CRITICAL', 'HIGH' => 1,
            'MEDIUM'           => 2,
            default            => 3,
        };
    }

    /** @return array incident record (pure). */
    public static function buildIncident(string $shortDesc, string $description, string $severity): array
    {
        $impact = self::severityToImpact($severity);
        return [
            'short_description' => mb_substr($shortDesc, 0, 160),
            'description'       => $description,
            'impact'           => (string)$impact,
            'urgency'          => (string)$impact,
            'category'         => 'security',
            'caller_id'        => 'spectranox',
        ];
    }

    /** @return array{ok:bool, number?:string, sys_id?:string, error?:string} */
    public static function create(array $config, string $shortDesc, string $description, string $severity = 'MEDIUM'): array
    {
        $instance = rtrim((string)($config['instance'] ?? ''), '/');
        $user = (string)($config['user'] ?? '');
        $pass = (string)($config['password'] ?? '');
        $table = (string)($config['table'] ?? 'incident');
        if ($instance === '' || $user === '' || $pass === '') {
            return ['ok' => false, 'error' => 'servicenow_not_configured'];
        }

        $payload = self::buildIncident($shortDesc, $description, $severity);
        $ch = curl_init("$instance/api/now/table/$table");
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true, CURLOPT_POST => true, CURLOPT_TIMEOUT => 15,
            CURLOPT_POSTFIELDS => json_encode($payload),
            CURLOPT_USERPWD => "$user:$pass",
            CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'Accept: application/json'],
            CURLOPT_SSL_VERIFYPEER => true,
        ]);
        $body = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($body === false || $code >= 300) { Logger::warn('servicenow_create_failed', ['code' => $code]); return ['ok' => false, 'error' => "http_$code"]; }
        $j = json_decode((string)$body, true)['result'] ?? [];
        return ['ok' => !empty($j['number']), 'number' => $j['number'] ?? null, 'sys_id' => $j['sys_id'] ?? null];
    }
}
