<?php
declare(strict_types=1);

namespace Spectranox\Core;

/**
 * Minimal SMTP client (TLS via stream_socket_client).
 * No external deps. For high volume use a transactional ESP API.
 */
final class Mail
{
    public static function send(string $to, string $subject, string $html, ?string $text = null): bool
    {
        $host = env('MAIL_HOST', ''); $port = (int)env('MAIL_PORT', '587');
        $user = env('MAIL_USER', ''); $pass = env('MAIL_PASSWORD', '');
        $from = env('MAIL_FROM', 'noreply@example.com');
        $fromN= env('MAIL_FROM_NAME', 'Spectranox');
        $enc  = env('MAIL_ENCRYPTION', 'tls');

        if (!$host || !$user) {
            Logger::warn('mail_not_configured', ['to' => $to, 'subject' => $subject]);
            return false;
        }

        $errno = 0; $errstr = '';
        $transport = ($enc === 'ssl') ? "ssl://$host:$port" : "tcp://$host:$port";
        $fp = @stream_socket_client($transport, $errno, $errstr, 10);
        if (!$fp) { Logger::error('smtp_connect_failed', ['err' => $errstr]); return false; }
        stream_set_timeout($fp, 10);

        $read = function () use ($fp): string { $r = ''; while (($line = fgets($fp, 1024)) !== false) { $r .= $line; if (isset($line[3]) && $line[3] === ' ') break; } return $r; };
        $send = function (string $cmd) use ($fp): void { fwrite($fp, $cmd . "\r\n"); };

        $read();
        $send("EHLO spectranox"); $read();
        if ($enc === 'tls') {
            $send("STARTTLS"); $read();
            stream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
            $send("EHLO spectranox"); $read();
        }
        $send("AUTH LOGIN"); $read();
        $send(base64_encode($user)); $read();
        $send(base64_encode($pass)); $auth = $read();
        if (!str_starts_with(trim($auth), '235')) { Logger::error('smtp_auth_failed', ['resp' => $auth]); fclose($fp); return false; }

        $send("MAIL FROM:<$from>"); $read();
        $send("RCPT TO:<$to>"); $read();
        $send("DATA"); $read();

        $boundary = bin2hex(random_bytes(8));
        $text ??= strip_tags($html);
        $msg = [
            "From: $fromN <$from>",
            "To: <$to>",
            "Subject: =?UTF-8?B?" . base64_encode($subject) . "?=",
            "MIME-Version: 1.0",
            "Date: " . date('r'),
            "Message-ID: <" . bin2hex(random_bytes(8)) . "@spectranox>",
            "Content-Type: multipart/alternative; boundary=\"$boundary\"",
            "",
            "--$boundary",
            "Content-Type: text/plain; charset=UTF-8",
            "Content-Transfer-Encoding: 8bit",
            "",
            $text,
            "",
            "--$boundary",
            "Content-Type: text/html; charset=UTF-8",
            "Content-Transfer-Encoding: 8bit",
            "",
            $html,
            "",
            "--$boundary--",
            ".",
        ];
        fwrite($fp, implode("\r\n", $msg) . "\r\n");
        $resp = $read();
        $send("QUIT"); fclose($fp);

        $ok = str_starts_with(trim($resp), '250');
        Logger::info('mail_sent', ['to' => $to, 'ok' => $ok]);
        return $ok;
    }
}
