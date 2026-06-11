<?php
declare(strict_types=1);

namespace Spectranox\Modules\Ticketing;

use Spectranox\Core\Logger;

/**
 * Jira Cloud REST v3 connector. Creates issues from playbook actions.
 * Config: base (https://your.atlassian.net), email, api_token, project_key.
 * The payload builder is pure for testability.
 */
final class Jira
{
    /** @return array Jira issue create payload (pure). */
    public static function buildIssue(string $projectKey, string $summary, string $description, string $issueType = 'Task'): array
    {
        return [
            'fields' => [
                'project'     => ['key' => $projectKey],
                'summary'     => mb_substr($summary, 0, 250),
                'issuetype'   => ['name' => $issueType],
                'description' => [
                    'type' => 'doc', 'version' => 1,
                    'content' => [[
                        'type' => 'paragraph',
                        'content' => [['type' => 'text', 'text' => $description]],
                    ]],
                ],
            ],
        ];
    }

    /** @return array{ok:bool, key?:string, url?:string, error?:string} */
    public static function create(array $config, string $summary, string $description, string $issueType = 'Task'): array
    {
        $base = rtrim((string)($config['base'] ?? ''), '/');
        $email = (string)($config['email'] ?? '');
        $token = (string)($config['api_token'] ?? '');
        $project = (string)($config['project_key'] ?? '');
        if ($base === '' || $email === '' || $token === '' || $project === '') {
            return ['ok' => false, 'error' => 'jira_not_configured'];
        }

        $payload = self::buildIssue($project, $summary, $description, $issueType);
        $ch = curl_init("$base/rest/api/3/issue");
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true, CURLOPT_POST => true, CURLOPT_TIMEOUT => 15,
            CURLOPT_POSTFIELDS => json_encode($payload),
            CURLOPT_USERPWD => "$email:$token",
            CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'Accept: application/json'],
            CURLOPT_SSL_VERIFYPEER => true,
        ]);
        $body = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if ($body === false || $code >= 300) { Logger::warn('jira_create_failed', ['code' => $code]); return ['ok' => false, 'error' => "http_$code"]; }
        $j = json_decode((string)$body, true) ?: [];
        $key = $j['key'] ?? null;
        return ['ok' => (bool)$key, 'key' => $key, 'url' => $key ? "$base/browse/$key" : null];
    }
}
