<?php
declare(strict_types=1);

namespace Spectranox\Core;

/** Generic HTTPS webhook sender with retries + Slack/Teams shortcuts. */
final class Webhook
{
    public static function post(string $url, array $payload, array $headers = [], int $retries = 3): array
    {
        // SSRF guard (Task 16): webhook URLs are user-supplied.
        $v = Ssrf::validate($url);
        if (!$v['ok']) {
            Logger::warn('webhook_ssrf_blocked', ['url' => $url, 'reason' => $v['reason'] ?? '']);
            return ['ok' => false, 'status' => 0, 'body' => '', 'error' => 'ssrf_blocked'];
        }

        $hdrs = array_merge(['Content-Type' => 'application/json'], $headers);
        $hList = [];
        foreach ($hdrs as $k => $v2) $hList[] = "$k: $v2";

        for ($i = 0; $i < $retries; $i++) {
            $ch = curl_init($url);
            curl_setopt_array($ch, [
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_POST           => true,
                CURLOPT_POSTFIELDS     => json_encode($payload, JSON_UNESCAPED_SLASHES),
                CURLOPT_HTTPHEADER     => $hList,
                CURLOPT_TIMEOUT        => 10,
                CURLOPT_CONNECTTIMEOUT => 5,
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_SSL_VERIFYPEER => true,
                CURLOPT_SSL_VERIFYHOST => 2,
                CURLOPT_PROTOCOLS      => CURLPROTO_HTTP | CURLPROTO_HTTPS,
                CURLOPT_USERAGENT      => 'Spectranox-Webhook/1.0',
            ]);
            $body = curl_exec($ch);
            $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
            $err  = curl_error($ch);
            curl_close($ch);

            if ($body !== false && $code >= 200 && $code < 300) {
                return ['ok' => true, 'status' => $code, 'body' => $body];
            }
            Logger::warn('webhook_retry', ['url' => $url, 'code' => $code, 'attempt' => $i + 1, 'err' => $err]);
            usleep((int)pow(2, $i) * 200_000);
        }
        return ['ok' => false, 'status' => 0, 'body' => '', 'error' => 'max_retries'];
    }

    public static function slack(string $webhook, string $text, array $blocks = []): array
    {
        $payload = ['text' => $text];
        if ($blocks) $payload['blocks'] = $blocks;
        return self::post($webhook, $payload);
    }

    public static function teams(string $webhook, string $title, string $text, string $color = 'CC0000'): array
    {
        return self::post($webhook, [
            '@type' => 'MessageCard',
            '@context' => 'https://schema.org/extensions',
            'summary' => $title,
            'themeColor' => $color,
            'title' => $title,
            'text'  => $text,
        ]);
    }
}
