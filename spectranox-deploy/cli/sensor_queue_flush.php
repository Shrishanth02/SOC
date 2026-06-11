<?php
/**
 * Sensor-side queue flusher.
 *
 * Web sensor (agents/spectranox_sensor.php) queues events to a local file when
 * the SOC is unreachable. This worker reads that queue from the SAME server it
 * runs on and re-POSTs to the SOC. Intended to be installed on CLIENT servers
 * as a cron job alongside the sensor, NOT on the SOC server.
 *
 * Cron (on client server, every 5 minutes):
 *   *\/5 * * * * /usr/bin/php /home/client/spectra/cli/sensor_queue_flush.php >> /tmp/spectra_flush.log 2>&1
 *
 * Reads:
 *   /tmp/spectra_queue.log  (one JSON event per line)
 *
 * Env vars:
 *   SPECTRA_SOC_URL    same as sensor
 *   SPECTRA_API_KEY    same as sensor
 *   SPECTRA_TIMEOUT    seconds per POST (default 5)
 *   SPECTRA_BATCH_MAX  max events per flush run (default 500)
 */
declare(strict_types=1);

$queueFile = sys_get_temp_dir() . '/spectra_queue.log';
$socUrl    = getenv('SPECTRA_SOC_URL') ?: '';
$apiKey    = getenv('SPECTRA_API_KEY') ?: '';
$timeout   = (int)(getenv('SPECTRA_TIMEOUT') ?: 5);
$batchMax  = (int)(getenv('SPECTRA_BATCH_MAX') ?: 500);

if (!$socUrl || !$apiKey) {
    fwrite(STDERR, "SPECTRA_SOC_URL or SPECTRA_API_KEY not set\n");
    exit(1);
}
if (!is_file($queueFile)) {
    echo "[" . date('c') . "] queue empty, nothing to flush\n";
    exit(0);
}

// Move the queue file aside so the sensor can keep writing while we drain it
$workFile = $queueFile . '.flush.' . getmypid();
if (!@rename($queueFile, $workFile)) {
    fwrite(STDERR, "Could not lock queue file (another flush running?)\n");
    exit(2);
}

$start    = microtime(true);
$sent     = 0;
$failed   = 0;
$leftover = [];

$fh = @fopen($workFile, 'r');
if (!$fh) {
    fwrite(STDERR, "Could not open work file: $workFile\n");
    exit(3);
}

while (!feof($fh) && $sent < $batchMax) {
    $line = fgets($fh);
    if ($line === false || trim($line) === '') continue;
    $event = @json_decode($line, true);
    if (!is_array($event)) continue;

    if (post_event($socUrl, $apiKey, $event, $timeout)) {
        $sent++;
    } else {
        $failed++;
        $leftover[] = $line;
        // If we're failing a lot, the SOC is still down — stop, keep the rest
        if ($failed > 10 && $sent === 0) {
            // bail; keep everything
            while (!feof($fh)) {
                $rest = fgets($fh);
                if ($rest !== false) $leftover[] = $rest;
            }
            break;
        }
    }
}

// Read remaining lines if we hit batchMax
while (!feof($fh)) {
    $rest = fgets($fh);
    if ($rest !== false && trim($rest) !== '') $leftover[] = $rest;
}
fclose($fh);
@unlink($workFile);

// Re-queue what we couldn't send
if ($leftover) {
    @file_put_contents($queueFile, implode('', $leftover), FILE_APPEND | LOCK_EX);
}

$ms = (int)((microtime(true) - $start) * 1000);
printf("[%s] flush: sent=%d failed=%d leftover=%d duration_ms=%d\n",
    date('c'), $sent, $failed, count($leftover), $ms);

exit($failed > 0 && $sent === 0 ? 4 : 0);


function post_event(string $url, string $apiKey, array $event, int $timeout): bool {
    $body = json_encode($event, JSON_UNESCAPED_SLASHES);
    if ($body === false) return false;
    $secret = str_contains($apiKey, '.') ? substr($apiKey, strpos($apiKey, '.') + 1) : $apiKey;
    $ts  = (string)time();
    $sig = hash_hmac('sha256', $ts . "\n" . $body, $secret);

    $ch = curl_init($url);
    if (!$ch) return false;
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => $body,
        CURLOPT_HTTPHEADER     => [
            'Content-Type: application/json',
            'X-API-Key: ' . $apiKey,
            'X-Spectra-Timestamp: ' . $ts,
            'X-Spectra-Signature: sha256=' . $sig,
            'X-Spectra-Sensor: web/3.0/queued',
        ],
        CURLOPT_TIMEOUT        => $timeout,
        CURLOPT_CONNECTTIMEOUT => $timeout,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
    ]);
    $resp = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    return $resp !== false && $code < 400;
}
