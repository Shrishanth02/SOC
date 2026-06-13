<?php
/**
 * Spectranox sensor configuration — RELIABLE credential source for shared hosting.
 *
 * WHY: on LiteSpeed/Apache shared hosting, shell environment variables are NOT
 * passed into the web PHP process, so getenv('SPECTRA_API_KEY') returns empty and
 * the sensor early-returns without shipping anything. This file is read directly
 * by the PHP process, so it always works.
 *
 * INSTALL (on the CLIENT server, next to spectranox_sensor.php):
 *   1. Copy this file to:  spectra_config.php
 *   2. Paste the FULL API key (prefix.secret) for THIS client's tenant.
 *   3. Protect it from the web — add to that directory's .htaccess:
 *        <FilesMatch "spectra_config\.php$">
 *            Require all denied
 *        </FilesMatch>
 *      (The sensor includes it server-side, so denial doesn't affect operation.)
 *
 * The key MUST be the 8-hex prefix + '.' + 56-hex secret shown once at creation
 * in the SOC (Admin -> API Keys), scoped to THIS client's tenant.
 */
return [
    'SPECTRA_API_KEY' => 'PASTE_PREFIX.PASTE_56_HEX_SECRET',
    'SPECTRA_SOC_URL' => 'https://socastra.spectranox.com/api/v1/events',
    'SPECTRA_MODE'    => 'block',   // 'block' = WAF + telemetry, 'detect' = telemetry only
];
