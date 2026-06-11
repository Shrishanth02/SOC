<?php
declare(strict_types=1);

namespace Spectranox\Core;

/**
 * Claude (Anthropic) integration with PII redaction + per-tenant budget.
 *
 * Calls Messages API. Tracks token spend in `ai_usage` for billing/visibility.
 */
final class AI
{
    public const PURPOSE_SUMMARIZE   = 'alert_summary';
    public const PURPOSE_NL_HUNT     = 'nl_hunt';
    public const PURPOSE_EXPLAIN     = 'explain';
    public const PURPOSE_GENRULE     = 'generate_rule';
    public const PURPOSE_TRIAGE      = 'auto_triage';

    /** Approximate per-1M-token prices (USD). Update when official rates change. */
    public const PRICING = [
        'claude-haiku-4-5-20251001' => ['in' => 1.0, 'out' =>  5.0],
        'claude-sonnet-4-6'         => ['in' => 3.0, 'out' => 15.0],
        'claude-opus-4-7'           => ['in' => 15.0, 'out' => 75.0],
    ];

    public static function complete(string $purpose, string $userPrompt, ?string $systemPrompt = null, string $model = null): array
    {
        $apiKey = env('ANTHROPIC_API_KEY', '');
        if (!$apiKey) return ['ok' => false, 'error' => 'ai_not_configured'];

        $model ??= match ($purpose) {
            self::PURPOSE_NL_HUNT, self::PURPOSE_GENRULE, self::PURPOSE_EXPLAIN => env('ANTHROPIC_MODEL_SMART', 'claude-sonnet-4-6'),
            default => env('ANTHROPIC_MODEL_FAST', 'claude-haiku-4-5-20251001'),
        };

        $tenantId = Tenant::current();
        if ($tenantId && !self::withinBudget($tenantId)) {
            return ['ok' => false, 'error' => 'budget_exceeded'];
        }

        $redact = env('AI_REDACT_PII', 'true') === 'true';
        $promptOut = $redact ? self::redactPii($userPrompt) : $userPrompt;
        $sysOut    = $redact && $systemPrompt ? self::redactPii($systemPrompt) : $systemPrompt;

        $payload = [
            'model'      => $model,
            'max_tokens' => 2048,
            'messages'   => [['role' => 'user', 'content' => $promptOut]],
        ];
        if ($sysOut) $payload['system'] = $sysOut;

        $ch = curl_init('https://api.anthropic.com/v1/messages');
        curl_setopt_array($ch, [
            CURLOPT_POST           => true,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT        => 60,
            CURLOPT_HTTPHEADER     => [
                'Content-Type: application/json',
                'x-api-key: ' . $apiKey,
                'anthropic-version: 2023-06-01',
            ],
            CURLOPT_POSTFIELDS     => json_encode($payload),
            CURLOPT_SSL_VERIFYPEER => true,
        ]);
        $body = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($body === false || $code >= 400) {
            Logger::error('ai_api_failed', ['code' => $code, 'body' => substr((string)$body, 0, 500)]);
            return ['ok' => false, 'error' => 'api_failed', 'http' => $code];
        }
        $resp = json_decode((string)$body, true);
        $text = $resp['content'][0]['text'] ?? '';
        $inT  = (int)($resp['usage']['input_tokens']  ?? 0);
        $outT = (int)($resp['usage']['output_tokens'] ?? 0);

        $cost = self::costFor($model, $inT, $outT);
        DB::insert('ai_usage', [
            'tenant_id' => $tenantId ?? '00000000000000000000000000',
            'user_id'   => Auth::user()['id'] ?? null,
            'purpose'   => $purpose,
            'model'     => $model,
            'input_tokens'  => $inT,
            'output_tokens' => $outT,
            'cost_usd'  => $cost,
            'redacted'  => $redact ? 1 : 0,
        ]);

        Audit::log('ai.invoked', null, null, 'success', ['purpose' => $purpose, 'model' => $model, 'cost' => $cost, 'tokens' => $inT + $outT]);
        return ['ok' => true, 'text' => $text, 'model' => $model, 'tokens' => ['in' => $inT, 'out' => $outT], 'cost_usd' => $cost];
    }

    private static function costFor(string $model, int $in, int $out): float
    {
        $p = self::PRICING[$model] ?? ['in' => 1, 'out' => 5];
        return round(($in / 1_000_000) * $p['in'] + ($out / 1_000_000) * $p['out'], 6);
    }

    private static function withinBudget(string $tenantId): bool
    {
        $cap = (float)env('AI_DAILY_BUDGET_USD', '20');
        if ($cap <= 0) return true;
        $today = (float)DB::value("SELECT COALESCE(SUM(cost_usd),0) FROM ai_usage WHERE tenant_id = :t AND created_at >= CURDATE()", ['t' => $tenantId]);
        return $today < $cap;
    }

    /**
     * Best-effort PII redaction before sending to cloud LLM.
     * Replaces with stable placeholders so the LLM still receives shape/structure.
     */
    public static function redactPii(string $text): string
    {
        $patterns = [
            '/[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}/' => '<EMAIL>',
            '/\b(?:\d{1,3}\.){3}\d{1,3}\b/' => '<IP>',
            '/\b([0-9a-f]{40,64})\b/i' => '<HASH>',
            '/(?<![A-Za-z0-9])\+?\d{1,3}[ \-]?\(?\d{2,4}\)?[ \-]?\d{3,4}[ \-]?\d{3,4}/' => '<PHONE>',
            '/\b(?:4\d{12}(?:\d{3})?|5[1-5]\d{14}|3[47]\d{13})\b/' => '<CARD>',
            '/\b[A-Za-z]:\\\\[^\s"<>]+/' => '<PATH>',
            '/\b(?:[A-Z][A-Z0-9_-]{2,32})\\\\[A-Za-z0-9_.\-$]+/' => '<USER>',
        ];
        foreach ($patterns as $re => $rep) {
            $text = preg_replace($re, $rep, $text) ?? $text;
        }
        return $text;
    }
}
