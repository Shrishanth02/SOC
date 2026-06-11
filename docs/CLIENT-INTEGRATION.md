# Spectranox — Client Site Integration

How to wire your SOC into a client's website so every request gets analyzed.

This mirrors what you did with the old `spectranox_agent.php`, but cleaner, faster, and safer.

---

## Architecture

```
Visitor → Client Website (PHP)
            │
            │  auto_prepend_file
            ▼
         spectranox_sensor.php   ← runs BEFORE the client's PHP code
            │
            │  HTTPS POST (with X-API-Key)
            ▼
         Your Spectranox SOC ─→ stores event, runs detections, fires alerts
```

The sensor is **non-blocking by default** — even if the SOC is down, the client's site keeps working. The sensor has a 2-second timeout and queues to a local file if the SOC is unreachable.

---

## Step 1 — Get an API key per client

For each client site you want to monitor:

1. Log in to your Spectranox SOC → **Admin → API Keys → + Issue key**
2. Name it after the client (e.g. `acme-corp-prod`)
3. **Copy the key immediately** — it's shown once and looks like:
   `432a0875.44336e698637c104daecee013443e3a96a6cc4904ee5fc1699210020`

> **Best practice:** one API key per client per environment. If a key leaks, you can revoke just that one without affecting other clients.

---

## Step 2 — Upload the sensor file

Upload `agents/spectranox_sensor.php` to the client's server. Put it **outside** the web root if possible:

```
/home/clientuser/sensors/spectranox_sensor.php   ← preferred (not web-accessible)
/home/clientuser/public_html/spectranox_sensor.php ← acceptable if you must
```

Make it readable by PHP but **not** executable from a web URL.

---

## Step 3 — Wire it in (choose ONE method)

### Method A — Apache `.htaccess` (cleanest, no client code change)

In the client site's `public_html/.htaccess`:

```apache
php_value auto_prepend_file "/home/clientuser/sensors/spectranox_sensor.php"

SetEnv SPECTRA_SOC_URL "https://yoursoc.com/api/v1/events"
SetEnv SPECTRA_API_KEY "<paste-api-key-here>"
SetEnv SPECTRA_MODE   "detect"
```

`SPECTRA_MODE` can be:
- `detect` — only reports, never blocks (recommended for new deployments)
- `block` — also returns HTTP 403 to attackers when severity is HIGH or CRITICAL

### Method B — php.ini (works on hosts without `.htaccess`)

Add to the client's `php.ini` or `.user.ini`:

```ini
auto_prepend_file = "/home/clientuser/sensors/spectranox_sensor.php"
```

And set the env vars another way (host's environment panel, or hardcode them at the top of the sensor file).

### Method C — Manual include in `index.php`

If the host blocks the methods above, add this as the **very first line** of the client's entry file (e.g. `index.php`, `wp-config.php`):

```php
<?php
$_SERVER['SPECTRA_SOC_URL'] = 'https://yoursoc.com/api/v1/events';
$_SERVER['SPECTRA_API_KEY'] = '432a0875.44336e69...';
require_once '/home/clientuser/sensors/spectranox_sensor.php';
```

---

## Step 4 — Verify

1. Visit the client site once with a normal browser request.
2. In Spectranox: go to **Hunt** and search `host_name:<client-server-hostname>`.
3. You should see at least one `web` category event.

To force an alert, visit a URL like:
```
https://clientsite.com/?test=' OR 1=1--
```

In Spectranox: refresh **Dashboard** — you should see a new HIGH-severity SQLi alert within ~5 seconds. The "Block IP" button on the alert page can then quarantine the attacker.

---

## What the sensor detects

| Attack class | Rule |
|---|---|
| SQL Injection | UNION SELECT, OR 1=1, comment truncation, blind SQLi (sleep/benchmark) |
| XSS | `<script`, event handlers, `javascript:`, SVG/iframe injection |
| Command injection | `;\s*cat`, `\|\|`, backticks, `$( … )` |
| Path traversal / LFI | `../`, `/etc/passwd`, `php://filter`, `file://` |
| SSRF | localhost / 169.254 / metadata IPs in payload |
| Brute force | >8 login attempts per minute from one IP |
| DoS | >120 requests per minute from one IP |
| Vulnerability scanners | sqlmap / nikto / nuclei / nessus / burp UAs |

Plus everything your Spectranox detection rules add on the server side (Sigma rules, IOCs, correlations, UEBA).

---

## Response actions you can take from the SOC

From any alert page:
- **Close** — mark as resolved
- **Mark False Positive** — tunes the detection
- **AI Summarize** — Claude explains the alert in plain English
- **Open Case** — start an incident
- **Block Primary IP** — run the built-in "Block IP" playbook (TTL 60min default; populates the `blocklist` table)

> Note: the SOC's `blocklist` table is just a record. To actually block at the client edge, you'd need to either:
> - Have the sensor read from a blocklist API and 403 those IPs (see "Sensor block-list sync" below), or
> - Pipe the list to Cloudflare/AWS WAF/etc. via webhook playbook

---

## Sensor block-list sync (optional)

To make the sensor enforce the blocklist locally without round-tripping:

```php
// Add to your client's site, fetches once per hour, caches to local file
$cache = '/tmp/spectra_blocklist.json';
if (!is_file($cache) || (time() - filemtime($cache)) > 3600) {
    $r = @file_get_contents('https://yoursoc.com/api/v1/blocklist?key=YOUR_PUBLIC_FETCH_KEY');
    if ($r) file_put_contents($cache, $r);
}
$blocked = json_decode((string)@file_get_contents($cache), true) ?: [];
if (in_array($_SERVER['REMOTE_ADDR'] ?? '', $blocked, true)) {
    http_response_code(403); exit('Access denied');
}
```

(You'd need to add a `GET /api/v1/blocklist` endpoint returning the IPs for a tenant.)

---

## Multi-client management

Recommended directory layout on your management host:

```
/home/youruser/sensors/
├── acme-corp/
│   └── sensor.php       ← copy of spectranox_sensor.php
└── beta-inc/
    └── sensor.php
```

Why per-client copies? You can hardcode each client's API key at the top of their sensor file instead of relying on env vars (more robust on hosts that strip `SetEnv`).

---

## Privacy / data flow

The sensor sends to your SOC:
- Source IP, URL path, HTTP method, user agent
- Request body (first 8 KB, truncated)
- Detected attack pattern (e.g. "SQLi")
- Headers
- Time

The sensor does NOT send:
- Successful response body
- Database query results
- User session cookies (unless they appear in headers — consider stripping)

For GDPR-sensitive deployments, hash or omit `$_SERVER['REMOTE_ADDR']` in the sensor before transmission.

---

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| No events appearing in SOC | API key wrong, or SOC URL unreachable | `curl -X POST https://yoursoc.com/api/v1/events -H "X-API-Key: …"` from the client server |
| Client site became slow | Sensor timeout too high, or queue file growing | Confirm `$SOC_TIMEOUT = 2` in sensor; clear `/tmp/spectra_queue.log` |
| Events appear under wrong tenant | Wrong API key on client | Each API key is bound to one tenant; recreate the key under the right tenant |
| Sensor errors in PHP error log | Sensor is `error_reporting(0)` and fail-open; should be invisible | Check that no fatal errors are wrapping it; the sensor is designed to never break the host site |
