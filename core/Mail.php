<?php
declare(strict_types=1);

namespace Spectranox\Core;

/**
 * Minimal SMTP client (TLS via stream_socket_client).
 * No external deps. For high volume use a transactional ESP API.
 */
final class Mail
{
    /** Last failure reason (machine code) — read by the Send-Test-Email feature. */
    public static ?string $lastError = null;

    /**
     * Send a multipart (text+HTML) email over SMTP.
     * @param string|null $fromOverride  Send AS this address (must be the auth mailbox
     *                                   or one of its aliases) — used for role aliases
     *                                   (soc@, incident-response@). Defaults to MAIL_FROM.
     */
    public static function send(string $to, string $subject, string $html, ?string $text = null, ?string $fromOverride = null): bool
    {
        self::$lastError = null;
        $host = env('MAIL_HOST', ''); $port = (int)env('MAIL_PORT', '587');
        $user = env('MAIL_USER', ''); $pass = (string)env('MAIL_PASSWORD', '');
        $from = $fromOverride ?: env('MAIL_FROM', 'noreply@example.com');
        $fromN= env('MAIL_FROM_NAME', 'Spectranox');
        $enc  = strtolower((string)env('MAIL_ENCRYPTION', 'tls'));

        if (!$host || !$user) {
            self::$lastError = 'mail_not_configured';
            Logger::warn('mail_not_configured', ['to' => $to, 'subject' => $subject]);
            return false;
        }
        if ($pass === '') {
            self::$lastError = 'mail_password_not_set';
            Logger::warn('mail_password_not_set', ['user' => $user]);
            return false;
        }

        $errno = 0; $errstr = '';
        $transport = ($enc === 'ssl') ? "ssl://$host:$port" : "tcp://$host:$port";
        $fp = @stream_socket_client($transport, $errno, $errstr, 10);
        if (!$fp) { self::$lastError = 'smtp_connect_failed: ' . $errstr; Logger::error('smtp_connect_failed', ['err' => $errstr]); return false; }
        stream_set_timeout($fp, 10);

        $read = function () use ($fp): string { $r = ''; while (($line = fgets($fp, 1024)) !== false) { $r .= $line; if (isset($line[3]) && $line[3] === ' ') break; } return $r; };
        $send = function (string $cmd) use ($fp): void { fwrite($fp, $cmd . "\r\n"); };
        $expect = function (string $resp, string $code, string $stage) use ($fp): bool {
            if (!str_starts_with(trim($resp), $code)) {
                self::$lastError = "smtp_{$stage}_unexpected: " . trim(substr($resp, 0, 80));
                Logger::error('smtp_stage_failed', ['stage' => $stage, 'resp' => $resp]);
                fclose($fp); return false;
            }
            return true;
        };

        $read();
        $send("EHLO spectranox"); $read();
        if ($enc === 'tls') {
            $send("STARTTLS"); $read();
            if (!@stream_socket_enable_crypto($fp, true, STREAM_CRYPTO_METHOD_TLS_CLIENT)) {
                self::$lastError = 'smtp_starttls_failed'; Logger::error('smtp_starttls_failed', []); fclose($fp); return false;
            }
            $send("EHLO spectranox"); $read();
        }
        $send("AUTH LOGIN"); $read();
        $send(base64_encode($user)); $read();
        $send(base64_encode($pass)); $auth = $read();
        if (!str_starts_with(trim($auth), '235')) { self::$lastError = 'smtp_auth_failed'; Logger::error('smtp_auth_failed', ['resp' => $auth]); fclose($fp); return false; }

        $send("MAIL FROM:<$from>");  if (!$expect($read(), '250', 'mail_from')) return false;
        $send("RCPT TO:<$to>");      if (!$expect($read(), '25',  'rcpt_to'))   return false;  // 250/251
        $send("DATA");               if (!$expect($read(), '354', 'data'))      return false;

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
        if (!$ok) self::$lastError = 'smtp_data_rejected: ' . trim(substr($resp, 0, 80));
        Logger::info('mail_sent', ['to' => $to, 'ok' => $ok, 'from' => $from]);
        return $ok;
    }
}
