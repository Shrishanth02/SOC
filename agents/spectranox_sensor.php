<?php
/**
 * ╔══════════════════════════════════════════════════════════════════════════╗
 * ║                  Spectranox Web Sensor v3.4 — Enterprise                  ║
 * ╠══════════════════════════════════════════════════════════════════════════╣
 * ║  Drop-in WAF + telemetry agent for PHP web apps.                          ║
 * ║  Install via auto_prepend_file (.htaccess / php.ini / .user.ini):         ║
 * ║    php_value auto_prepend_file "/path/to/spectranox_sensor.php"           ║
 * ║                                                                          ║
 * ║  Credentials resolve from (first non-empty wins):                         ║
 * ║    getenv() -> $_SERVER (.htaccess SetEnv) -> $_ENV ->                     ║
 * ║    spectra_config.php (co-located) -> hardcoded fallback below.            ║
 * ║  On shared hosting shell env vars usually DON'T reach web PHP, so put the  ║
 * ║  key in spectra_config.php (and deny it via .htaccess) OR hardcode it.    ║
 * ║                                                                          ║
 * ║  Env / config keys:                                                       ║
 * ║    SPECTRA_SOC_URL   SPECTRA_API_KEY   SPECTRA_MODE (detect|block)         ║
 * ║    SPECTRA_BLOCK_THRESHOLD   SPECTRA_TRUSTED_PROXIES   SPECTRA_DISABLE_PATHS║
 * ║    SPECTRA_DEBUG (1=write spectra_debug.log)   SPECTRA_BLOCKLIST_URL        ║
 * ╚══════════════════════════════════════════════════════════════════════════╝
 */

declare(strict_types=1);

if (defined('SPECTRA_LOADED')) return;
define('SPECTRA_LOADED', true);

// ════════════════════════════════════════════════════════════════════════════
//  ⇩⇩⇩  EDIT THESE TWO LINES PER CLIENT  ⇩⇩⇩
//  No spectra_config.php needed when you include this file via the loader.
//  Paste THIS client's own ingest API key (unique per client — never share keys
//  between clients). Keep this file readable only by the web user (chmod 600).
// ════════════════════════════════════════════════════════════════════════════
const SPECTRA_HARDCODED_API_KEY = 'PASTE_THIS_CLIENT_INGEST_KEY_HERE';
const SPECTRA_HARDCODED_SOC_URL = 'https://socastra.spectranox.com/api/v1/events';
// ════════════════════════════════════════════════════════════════════════════

// ════════════════════════════════════════════════════════════════════════════
//  CONFIG  — resolution order: env → $_SERVER → $_ENV → spectra_config.php →
//  the hardcoded constants above (the loader path uses the hardcoded values).
// ════════════════════════════════════════════════════════════════════════════
$SPECTRA_FILECFG = is_file(__DIR__ . '/spectra_config.php') ? (include __DIR__ . '/spectra_config.php') : [];
if (!is_array($SPECTRA_FILECFG)) $SPECTRA_FILECFG = [];
$spectra_cfg = function (string $k, $default = null) use ($SPECTRA_FILECFG) {
    $v = getenv($k);
    if ($v === false || $v === '') $v = $_SERVER[$k] ?? $_ENV[$k] ?? ($SPECTRA_FILECFG[$k] ?? null);
    return ($v === false || $v === null || $v === '') ? $default : $v;
};

$SPECTRA = [
    'soc_url'           => $spectra_cfg('SPECTRA_SOC_URL', SPECTRA_HARDCODED_SOC_URL),
    // Loader deployments hardcode the key in the constant above; env/file override it.
    'api_key'           => $spectra_cfg('SPECTRA_API_KEY', SPECTRA_HARDCODED_API_KEY),
    'mode'              => $spectra_cfg('SPECTRA_MODE', 'detect'),   // 'detect' while validating; 'block' for WAF
    'block_threshold'   => (int)$spectra_cfg('SPECTRA_BLOCK_THRESHOLD', 12),
    // DoS / rate thresholds (requests per 60s window per client network). Tunable.
    'dos_per_min'       => (int)$spectra_cfg('SPECTRA_DOS_PER_MIN', 100),
    'dos_severe'        => (int)$spectra_cfg('SPECTRA_DOS_SEVERE', 500),
    'timeout'           => 8,
    'debug'             => (string)$spectra_cfg('SPECTRA_DEBUG', '1') === '1',  // set 0 in production
    'blocklist_url'     => (string)$spectra_cfg('SPECTRA_BLOCKLIST_URL', 'https://socastra.spectranox.com/api/v1/blocklist'),   // SOC blocklist enforcement on by default; override/empty to disable
    'block_ttl'         => (int)$spectra_cfg('SPECTRA_BLOCK_TTL', 60),
    'trusted_proxies'   => array_values(array_filter(array_map('trim', explode(',', (string)$spectra_cfg('SPECTRA_TRUSTED_PROXIES', ''))))),
    'disable_paths'     => array_values(array_filter(array_map('trim', explode(',', (string)$spectra_cfg('SPECTRA_DISABLE_PATHS', ''))))),
    'queue_file'        => sys_get_temp_dir() . '/spectra_queue.log',
    'state_dir'         => sys_get_temp_dir() . '/spectra_state',
    'queue_max_bytes'   => 50 * 1024 * 1024,
    'static_extensions' => ['css','js','png','jpg','jpeg','gif','svg','webp','woff','woff2','ttf','eot','ico','map','mp4','webm','pdf'],
];

// Unified debug logger — writes one line per stage so the whole pipeline is observable.
function spectra_dbg(bool $on, string $msg): void {
    if (!$on) return;
    @file_put_contents(__DIR__ . '/spectra_debug.log', date('c') . ' ' . $msg . "\n", FILE_APPEND | LOCK_EX);
}
spectra_dbg($SPECTRA['debug'], 'LOADED uri=' . ($_SERVER['REQUEST_URI'] ?? '') . ' key=' . ($SPECTRA['api_key'] ? 'set(len=' . strlen((string)$SPECTRA['api_key']) . ')' : 'MISSING'));

if (!$SPECTRA['api_key']) { spectra_dbg($SPECTRA['debug'], 'EARLY-RETURN: api_key missing (line ~60)'); return; }
$reqUri = (string)($_SERVER['REQUEST_URI'] ?? '/');
$reqPath = parse_url($reqUri, PHP_URL_PATH) ?: '/';
if (strpos($reqPath, basename(__FILE__)) !== false) return;

// Skip static assets (huge perf win; no attack surface)
$ext = strtolower((string)pathinfo($reqPath, PATHINFO_EXTENSION));
if (in_array($ext, $SPECTRA['static_extensions'], true)) return;

// Skip user-configured paths
foreach ($SPECTRA['disable_paths'] as $p) { if ($p && str_starts_with($reqPath, $p)) return; }

@mkdir($SPECTRA['state_dir'], 0700, true);
ob_start();


// ════════════════════════════════════════════════════════════════════════════
//  RULE LIBRARY  —  rule_id => [regex, weight, mitre_technique, category]
//  Weight scale: 2=info, 4=low, 6=medium, 8=high, 10=critical
// ════════════════════════════════════════════════════════════════════════════
$RULES = [

  // ────── SQL INJECTION ──────
  'sqli.union'        => ['~\b(union\s+(all\s+)?select)\b~i',                                    9,  'T1190', 'sqli'],
  'sqli.tautology'    => ['~(\bor\b|\band\b)\s+([\'"]?\w*[\'"]?\s*=\s*[\'"]?\w*[\'"]?|\d+\s*=\s*\d+)~i', 8, 'T1190', 'sqli'],
  'sqli.blind_time'   => ['~\b(sleep|benchmark|pg_sleep|waitfor\s+delay|dbms_pipe\.receive_message)\s*\(~i', 9, 'T1190', 'sqli'],
  'sqli.error_based'  => ['~\b(extractvalue|updatexml|exp|floor\s*\(\s*rand|geometrycollection|polygon)\s*\(~i', 9, 'T1190', 'sqli'],
  'sqli.schema'       => ['~\b(information_schema\.|pg_catalog\.|mysql\.user|sys\.databases|sysobjects)\b~i', 8, 'T1190', 'sqli'],
  'sqli.stack'        => ['~;\s*(drop|alter|create|truncate|insert|update|delete|shutdown|grant|revoke)\b~i', 10, 'T1190', 'sqli'],
  'sqli.comment'      => ['~(/\*!|/\*\*/|--\s|#\s*\w)~',                                          5,  'T1190', 'sqli'],
  'sqli.hex_blob'     => ['~0x[0-9a-f]{16,}~i',                                                   6,  'T1190', 'sqli'],
  'sqli.outfile'      => ['~\b(into\s+(outfile|dumpfile)|load_file\s*\()\b~i',                    10, 'T1190', 'sqli'],
  'sqli.xp_cmdshell'  => ['~\b(xp_cmdshell|sp_oacreate|openrowset)\b~i',                          10, 'T1190', 'sqli'],

  // ────── NOSQL INJECTION ──────
  'nosql.mongo_op'    => ['~\$(where|ne|gt|lt|gte|lte|in|nin|regex|exists|type|expr|jsonSchema)\b~', 8, 'T1190', 'nosql'],
  'nosql.js_eval'     => ['~\b(function\s*\(\s*\)|sleep\s*\(|return\s+true)~i',                   5,  'T1190', 'nosql'],

  // ────── LDAP INJECTION ──────
  'ldap.inject'       => ['~[*()\\\\]\s*[\|&!=]|\bobjectclass=\*~i',                              7,  'T1190', 'ldap'],

  // ────── XPATH INJECTION ──────
  'xpath.inject'      => ['~(\bor\s+[\'"]\d|\band\s+count\s*\(|\bsubstring\s*\(|\/\/(\*|comment|node)\(\))~i', 7, 'T1190', 'xpath'],

  // ────── XSS ──────
  'xss.script_tag'    => ['~<\s*script[\s>/]~i',                                                  8,  'T1059.007', 'xss'],
  'xss.event_attr'    => ['~\son(error|load|click|mouseover|focus|blur|change|submit|keypress|toggle|animationstart|wheel|drag|drop|pointerover)\s*=~i', 7, 'T1059.007', 'xss'],
  'xss.js_uri'        => ['~javascript\s*:|vbscript\s*:|data\s*:\s*text/html~i',                  8,  'T1059.007', 'xss'],
  'xss.dom_sinks'     => ['~\b(document\.(cookie|domain|write|location)|window\.(location|name)|innerHTML|outerHTML|insertAdjacentHTML)\b~i', 6, 'T1059.007', 'xss'],
  'xss.svg_payload'   => ['~<\s*svg[^>]*>\s*<\s*script|<\s*svg\s+onload~i',                       9,  'T1059.007', 'xss'],
  'xss.iframe_inject' => ['~<\s*iframe[\s>][^>]*src\s*=\s*[\'"]?(?:data|javascript):~i',          9,  'T1059.007', 'xss'],
  'xss.expression'    => ['~expression\s*\(|moz-binding\s*:|@import\b|behaviou?r\s*:~i',          7,  'T1059.007', 'xss'],
  'xss.polyglot'      => ['~jaVasCript:|\\\\u00[36][0-9a-f]|&\#x?[0-9a-f]+;~i',                   6,  'T1059.007', 'xss'],

  // ────── OS COMMAND INJECTION ──────
  'cmd.shell_chain'   => ['~([;&|`]\s*(cat|ls|id|whoami|uname|hostname|wget|curl|nc|netcat|bash|sh|zsh|ksh|dash|python|perl|ruby|php|chmod|chown))\b~i', 9, 'T1059', 'cmd'],
  'cmd.win_chain'     => ['~([;&|^]\s*(cmd|powershell|pwsh|net\s+user|netsh|reg\s+(add|query)|tasklist|whoami|systeminfo|certutil|bitsadmin|wmic))\b~i', 9, 'T1059.003', 'cmd'],
  'cmd.substitution'  => ['~\$\([^)]+\)|`[^`]+`|<\s*\(\s*\w+~',                                   8,  'T1059', 'cmd'],
  'cmd.eval_family'   => ['~\b(eval|exec|system|popen|proc_open|passthru|shell_exec|assert|preg_replace.*\/e|create_function)\s*\(~i', 9, 'T1059', 'cmd'],
  'cmd.reverse_shell' => ['~bash\s+-i\s*>&\s*/dev/tcp|mkfifo\s+/tmp/|python\s+-c\s+[\'"]\s*import\s+socket|nc\s+-[a-z]*e~i', 10, 'T1059.004', 'cmd'],
  'cmd.ps_encoded'    => ['~powershell(\.exe)?\s+(-enc|-encodedcommand|-e\s+[A-Za-z0-9+/=]{20,})~i', 9, 'T1059.001', 'cmd'],
  'cmd.iex'           => ['~\b(iex|invoke-expression|downloadstring|new-object\s+net\.webclient)\b~i', 9, 'T1059.001', 'cmd'],

  // ────── CODE / TEMPLATE INJECTION ──────
  'ssti.jinja'        => ['~\{\{.*(config|self|request|application|__class__|__mro__|__subclasses__|__globals__|__builtins__).*\}\}~i', 9, 'T1190', 'ssti'],
  'ssti.twig'         => ['~\{\{.*\b(_self|registerUndefinedFunctionCallback|system|exec|app\.request)\b.*\}\}~i', 9, 'T1190', 'ssti'],
  'ssti.freemarker'   => ['~\<#assign.*=.*\bnew\b|<#\s*assign\s+\w+\s*=\s*"freemarker~i',         9,  'T1190', 'ssti'],
  'ssti.velocity'     => ['~#set\s*\(\s*\$\w+\s*=.*\.class\.|#evaluate\s*\(~i',                   9,  'T1190', 'ssti'],
  'ssti.spel'         => ['~\#\{.*T\(java\.lang\.Runtime\)|T\(java\.lang\.ProcessBuilder\)~i',    10, 'T1190', 'ssti'],
  'code.php_tags'     => ['~<\?\s*(php|=)~i',                                                     8,  'T1190', 'code'],
  'code.serialized'   => ['~^[aOos]:\d+:"[^"]+"~',                                                7,  'T1190', 'code'],

  // ────── DESERIALIZATION ──────
  'deser.java'        => ['~rO0AB|aced0005|java\.lang\.Runtime|ysoserial|CommonsCollections~i',   10, 'T1190', 'deser'],
  'deser.python'      => ['~__reduce__|cPickle|pickle\.loads|cposix(\s|\\\\n)+system|c__builtin__(\s|\\\\n)+eval|cos(\s|\\\\n)+system~i', 9, 'T1190', 'deser'],
  'deser.dotnet'      => ['~System\.Windows\.Data\.ObjectDataProvider|TypeConfuseDelegate|ObjectDataProvider~i', 10, 'T1190', 'deser'],
  'deser.viewstate'   => ['~__VIEWSTATE=[A-Za-z0-9+/=]{50,}~',                                    5,  'T1190', 'deser'],

  // ────── XML / XXE ──────
  'xxe.entity'        => ['~<!ENTITY\s+\S+\s+SYSTEM|<!DOCTYPE\s+[^>]*\s+\[|file:///|expect://~i', 9,  'T1190', 'xxe'],
  'xxe.parameter'     => ['~<!ENTITY\s+%\s+\w+\s+SYSTEM~i',                                       10, 'T1190', 'xxe'],

  // ────── PATH TRAVERSAL ──────
  'path.traversal'    => ['~(\.\./|\.\.\\\\){1,}|%2e%2e[%2f%5c/\\\\]|\.\.%c0%af~i',               8,  'T1083', 'path'],
  'path.absolute_unix'=> ['~(/etc/(passwd|shadow|hosts|hostname|nginx|apache2)|/proc/self/(environ|cmdline|cwd|maps))~i', 9, 'T1083', 'path'],
  'path.absolute_win' => ['~\\\\windows\\\\(system32|win\.ini|sysnative)|c:\\\\windows~i',        9,  'T1083', 'path'],
  'path.null_byte'    => ['~%00|\\\\0~',                                                          7,  'T1083', 'path'],
  'path.lfi_wrapper'  => ['~php://(filter|input|expect|memory)|file://|data://text|expect://|zip://|phar://|glob://~i', 10, 'T1190', 'lfi'],
  'path.rfi'          => ['~=https?://[^&\s]+\.(php|txt|jsp|aspx|exe|bin)|=ftp://~i',             9,  'T1190', 'rfi'],
  'path.zip_slip'     => ['~filename\s*=\s*[\'"]?(\.\./|/\w)~i',                                  8,  'T1083', 'path'],

  // ────── FILE UPLOAD ABUSE ──────
  'upload.double_ext' => ['~filename\s*=\s*[\'"][^\'"]+\.(php|phtml|phar|pl|py|jsp|asp|aspx|sh|exe|dll|bat|cmd)\.~i', 9, 'T1505.003', 'upload'],
  'upload.shell_ext'  => ['~filename\s*=\s*[\'"][^\'"]+\.(phtml|phar|php[3457]?|jsp|jspx|aspx|cer|asa|war)[\'"]?~i', 9, 'T1505.003', 'upload'],
  'upload.htaccess'   => ['~filename\s*=\s*[\'"]\.?(htaccess|user\.ini|web\.config)[\'"]?~i',     10, 'T1505.003', 'upload'],
  'upload.polyglot'   => ['~^(GIF8|\xFF\xD8\xFF|\x89PNG).{0,200}<\?php~s',                        10, 'T1505.003', 'upload'],

  // ────── SSRF ──────
  'ssrf.cloud_meta'   => ['~169\.254\.169\.254|metadata\.google\.internal|metadata\.azure|169\.254\.170\.2|fd00:ec2::254~i', 10, 'T1190', 'ssrf'],
  'ssrf.localhost'    => ['~\b(127\.0\.0\.\d+|localhost|0\.0\.0\.0|::1|0177\.|2130706433|0x7f0+1)\b~i', 7, 'T1190', 'ssrf'],
  'ssrf.internal'     => ['~\b(10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+|169\.254\.\d+\.\d+|fc00::|fe80::)\b~i', 6, 'T1190', 'ssrf'],
  'ssrf.dns_rebind'   => ['~\b\d+\.\d+\.\d+\.\d+\.(nip\.io|sslip\.io|xip\.io|traefik\.me|localtest\.me)\b~i', 8, 'T1190', 'ssrf'],
  'ssrf.gopher'       => ['~\bgopher://|dict://|ldap://|jar:~i',                                   8,  'T1190', 'ssrf'],

  // ────── HEADER INJECTION ──────
  'header.crlf'       => ['~%0d%0a|\r\n|%0a%0d~i',                                                8,  'T1190', 'header'],
  'header.host_inj'   => ['~^(host|x-forwarded-host)\s*:.*?[\r\n]+\s*\w+\s*:~im',                 6,  'T1190', 'header'],

  // ────── OPEN REDIRECT ──────
  'redirect.open'     => ['~(\?|&)(redirect|url|next|return|returnto|continue|dest|destination|target|goto|forward|rurl|view|callback|out)=(https?:|//)~i', 5, 'T1204', 'redirect'],

  // ────── AUTH ATTACKS ──────
  'auth.jwt_none'     => ['~eyJ[A-Za-z0-9_-]*"alg":\s*"none"|"none"\.eyJ~i',                       9,  'T1552', 'auth'],
  'auth.default_creds'=> ['~(user(name)?|login)=(admin|root|administrator|test|guest)&\s*pass(word)?=(admin|root|password|123456|test|guest|toor|letmein)\b|\b(admin|root):(admin|root|password|123456|toor)\b~i', 7, 'T1078', 'auth'],

  // ────── KNOWN CVE SIGNATURES ──────
  'cve.log4shell'     => ['~\$\{(jndi|lower|upper|env|sys|date|java|web|main|hostName):~i',       10, 'T1190', 'cve_log4shell'],
  'cve.spring4shell'  => ['~class\.module\.classLoader|class\[\'?module\'?\]\[\'?classLoader\'?\]~i', 10, 'T1190', 'cve_spring4shell'],
  'cve.shellshock'    => ['~\(\s*\)\s*\{\s*[:_].*?;\s*\}\s*;~',                                   10, 'T1190', 'cve_shellshock'],
  'cve.proxyshell'    => ['~/autodiscover/autodiscover\.json|/owa/auth/|powershell-liveid|X-Rps-CAT~i', 10, 'T1190', 'cve_proxyshell'],
  'cve.confluence'    => ['~\$\{(\s*Class\.forName|new\s+javax\.script|T\(\w+\.Runtime\)|\(#\w+=)~i', 10, 'T1190', 'cve_confluence'],
  'cve.struts2'       => ['~%\{.*#_memberAccess.*\}|%\{\(#dm=@ognl|\$\{\(#~i',                    10, 'T1190', 'cve_struts2'],
  'cve.gitlab_pp'     => ['~/oauth/geo/callback\?state=|/api/v\d+/projects/\d+/import_url~i',     7,  'T1190', 'cve_gitlab'],
  'cve.fortinet'      => ['~/remote/fgt_lang\?lang=/|/api/v2/cmdb/system/admin~i',                10, 'T1190', 'cve_fortinet'],
  'cve.f5_bigip'      => ['~/tmui/login\.jsp/\.\./|/mgmt/shared/authn/login~i',                   10, 'T1190', 'cve_f5'],
  'cve.citrix_adc'    => ['~/vpns/cfg/smb\.conf|/newbm\.pl|/vpn/\.\./~i',                         10, 'T1190', 'cve_citrix'],
  'cve.movieit'       => ['~/moveitisapi/moveitisapi\.dll|/api/v1/folders~i',                     8,  'T1190', 'cve_moveit'],

  // ────── RECONNAISSANCE — sensitive paths ──────
  'recon.dotgit'      => ['~/\.(git|svn|hg|bzr|env|aws|ssh|docker|npmrc|pypirc|composer)(/|$)~i', 8,  'T1083', 'recon'],
  'recon.config_file' => ['~/(wp-config|configuration|settings|database|local|application)\.(php|yml|yaml|ini|conf|bak|old|backup|swp)~i', 8, 'T1083', 'recon'],
  'recon.backup_file' => ['~\.(bak|backup|old|orig|save|swp|tmp|copy|~)($|\?)|/backup(s)?/|/db\.sql~i', 6, 'T1083', 'recon'],
  'recon.admin_panel' => ['~/(phpmyadmin|adminer|pma|sqlbuddy|webmail|cpanel|whm|plesk|directadmin|webmin|kibana|grafana|jenkins|console)/~i', 6, 'T1083', 'recon'],
  'recon.dev_panel'   => ['~/(actuator|metrics|prometheus|debug|trace|env|heapdump|configprops|mappings|jolokia)/?~i', 7, 'T1083', 'recon'],
  'recon.aws_keys'    => ['~AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}~',                                  7,  'T1552', 'recon'],
  'recon.wp_xmlrpc'   => ['~/xmlrpc\.php~i',                                                      4,  'T1110', 'recon'],
  'recon.shell_paths' => ['~/(c99|r57|wso|b374k|webshell|cmd|shell)\.(php|asp|aspx|jsp|jspx)~i',  10, 'T1505.003', 'recon'],

  // ────── SCANNERS / BOTS ──────
  'bot.scanner_ua'    => ['~\b(sqlmap|nikto|nessus|nuclei|acunetix|burpsuite|burp|wpscan|fimap|dirbuster|gobuster|ffuf|wfuzz|masscan|zaproxy|owasp\s+zap|w3af|skipfish|grabber|netsparker|appscan|qualys|whatweb|joomscan|droopescan)\b~i', 8, 'T1595', 'recon'],
  'bot.suspicious_ua' => ['~^(curl|wget|python-requests|python-urllib|libwww-perl|java/\d|go-http-client|httpclient|okhttp|aiohttp|httpx|reqwest|axios)/~i', 3, 'T1595', 'recon'],
  'bot.empty_ua'      => ['~^(\s*|-|\?)$~',                                                       4,  'T1595', 'recon'],

  // ────── PARAMETER POLLUTION / ABUSE ──────
  'abuse.proto_pollute'=>['~__proto__|constructor\[prototype\]|prototype\[__proto__\]~i',         8,  'T1190', 'abuse'],
  'abuse.host_alt'    => ['~\$(\{|\(|HTTP_HOST|SERVER_NAME)|\#\{~',                               4,  'T1190', 'abuse'],

  // ────── OWASP API SECURITY TOP 10 (2023) ──────
  // API9 — Improper inventory: GraphQL schema introspection (recon of the API surface)
  'api.graphql_introspection' => ['~"query"\s*:\s*"[^"]*__schema\b|\bquery\s+IntrospectionQuery\b|__schema\s*[\{\(]|\b__type\s*\(\s*name\s*:~i', 5, 'T1592', 'api'],
  // API3 — Mass assignment: privilege/authorization fields set to a truthy value in the request
  'api.mass_assignment'       => ['~\b(is_?admin|isadmin|role_?id|is_?superuser|is_?staff|user_?role|is_?verified|email_?verified|is_?active)"?\s*[:=]\s*"?(1|true|admin|root|superuser|yes)\b~i', 6, 'T1068', 'api'],
  // API2 — JWT key-injection / alg-confusion (jku/x5u/kid header manipulation)
  'api.jwt_alg_confusion'     => ['~"(jku|x5u)"\s*:\s*"https?://|"kid"\s*:\s*"[^"]*(\.\./|/etc/|\bunion\b|sleep\(|;)~i', 8, 'T1552', 'api'],
  // API4 — Unrestricted resource consumption: batched GraphQL queries (>=2 query ops in one array)
  'api.graphql_batch'         => ['~^\s*\[\s*\{[^\]]*"query"\s*:.*"query"\s*:~is',                6,  'T1499', 'api'],
];

// ════════════════════════════════════════════════════════════════════════════
//  CAPTURE  —  request envelope
// ════════════════════════════════════════════════════════════════════════════

function spectra_headers(): array {
    if (function_exists('getallheaders')) { $h = getallheaders(); if (is_array($h)) return $h; }
    $h = [];
    foreach ($_SERVER as $k => $v) if (str_starts_with((string)$k, 'HTTP_')) {
        $h[str_replace('_', '-', substr($k, 5))] = (string)$v;
    }
    return $h;
}

function spectra_client_ip(array $trusted): string {
    $remote = (string)($_SERVER['REMOTE_ADDR'] ?? '');
    if (!$remote || !$trusted) return $remote;
    // Only honor XFF if the immediate peer is in the trusted list
    $proxyOk = false;
    foreach ($trusted as $t) {
        if ($t === $remote) { $proxyOk = true; break; }
        if (str_contains($t, '/') && spectra_ip_in_cidr($remote, $t)) { $proxyOk = true; break; }
    }
    if (!$proxyOk) return $remote;
    $xff = (string)($_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['HTTP_X_REAL_IP'] ?? '');
    if (!$xff) return $remote;
    $parts = array_map('trim', explode(',', $xff));
    foreach ($parts as $p) {
        if (filter_var($p, FILTER_VALIDATE_IP)) return $p;
    }
    return $remote;
}

function spectra_ip_in_cidr(string $ip, string $cidr): bool {
    [$net, $maskStr] = explode('/', $cidr, 2) + [null, '32'];
    $mask = (int)$maskStr;
    $ipBin = inet_pton($ip);
    $netBin = inet_pton((string)$net);
    if ($ipBin === false || $netBin === false || strlen($ipBin) !== strlen($netBin)) return false;
    $bytes = intdiv($mask, 8); $bits = $mask % 8;
    if ($bytes > 0 && substr($ipBin, 0, $bytes) !== substr($netBin, 0, $bytes)) return false;
    if ($bits === 0) return true;
    $b1 = ord($ipBin[$bytes]); $b2 = ord($netBin[$bytes]);
    $m  = (~((1 << (8 - $bits)) - 1)) & 0xFF;
    return ($b1 & $m) === ($b2 & $m);
}

// Rate-limit key: collapse IPv6 to its /64 network so privacy-extension address
// rotation (same device, changing low 64 bits every connection) can't evade the
// per-IP rate / brute-force / BOLA counters. IPv4 is used whole.
function spectra_rate_key(string $ip): string {
    if (strpos($ip, ':') !== false) {
        $bin = @inet_pton($ip);
        if ($bin !== false && strlen($bin) === 16) return 'v6/' . bin2hex(substr($bin, 0, 8));
    }
    return $ip;
}

$body = '';
$method = (string)($_SERVER['REQUEST_METHOD'] ?? 'GET');
if (in_array($method, ['POST', 'PUT', 'PATCH', 'DELETE'], true)) {
    $body = substr((string)@file_get_contents('php://input'), 0, 16384);
}

$clientIp = spectra_client_ip($SPECTRA['trusted_proxies']);

// ── Optional SOC blocklist enforcement (only if SPECTRA_BLOCKLIST_URL configured) ──
if ($SPECTRA['blocklist_url'] !== '' && $clientIp !== '' && function_exists('curl_init')) {
    $blFile = $SPECTRA['state_dir'] . '/blocklist.json';
    $fresh  = is_file($blFile) && (time() - (int)@filemtime($blFile) < $SPECTRA['block_ttl']);
    if (!$fresh) {
        $ch = curl_init($SPECTRA['blocklist_url']);
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 3, CURLOPT_CONNECTTIMEOUT => 2,
            CURLOPT_HTTPHEADER => ['X-API-Key: ' . $SPECTRA['api_key']]]);  // matches SOC API-key auth
        $resp = curl_exec($ch); $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE); curl_close($ch);
        if ($resp !== false && $code === 200) @file_put_contents($blFile, $resp, LOCK_EX);
        elseif (is_file($blFile))            @touch($blFile);
        else                                 @file_put_contents($blFile, '{"blocked":[]}', LOCK_EX);
    }
    $bl = is_file($blFile) ? (json_decode((string) @file_get_contents($blFile), true) ?: []) : [];
    // Match the client IP against the block list. Beyond an exact match we also
    // honour CIDR entries (e.g. 1.2.3.0/24) and — critically — collapse IPv6 to
    // its /64 network so a blocked IPv6 still matches after privacy-extension
    // address rotation (same device, changing low 64 bits). Mirrors the /64 logic
    // used for rate-limiting (spectra_rate_key).
    $blocked = (!empty($bl['blocked']) && is_array($bl['blocked'])) ? $bl['blocked'] : [];
    $clientV6 = (strpos($clientIp, ':') !== false) ? @inet_pton($clientIp) : false;
    $blockHit = false;
    foreach ($blocked as $b) {
        if (!is_string($b) || $b === '') continue;
        if ($b === $clientIp) { $blockHit = true; break; }                              // exact IPv4/IPv6
        if (strpos($b, '/') !== false && spectra_ip_in_cidr($clientIp, $b)) { $blockHit = true; break; } // CIDR entry
        if ($clientV6 !== false && strlen($clientV6) === 16 && strpos($b, ':') !== false && strpos($b, '/') === false) {
            $bb = @inet_pton($b);                                                        // IPv6 → same /64?
            if ($bb !== false && strlen($bb) === 16 && substr($bb, 0, 8) === substr($clientV6, 0, 8)) { $blockHit = true; break; }
        }
    }
    if ($blockHit) {
        // Log the local block event (always-on, independent of SPECTRA_DEBUG) so
        // every enforced 403 is recorded on the client server for audit.
        @file_put_contents($SPECTRA['state_dir'] . '/blocklist_hits.log',
            date('c') . ' BLOCK ip=' . $clientIp . ' uri=' . ($_SERVER['REQUEST_URI'] ?? '')
            . ' ua=' . substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 120) . "\n",
            FILE_APPEND | LOCK_EX);
        spectra_dbg($SPECTRA['debug'], 'LOCAL-BLOCK enforced ip=' . $clientIp);
        http_response_code(403);
        header('X-Spectra-Blocked: ip');
        echo "Request blocked by Spectranox SOC.\n";
        exit;
    }
}

$headers  = spectra_headers();
$ua       = (string)($headers['User-Agent'] ?? $headers['user-agent'] ?? '');
$ct       = strtolower((string)($headers['Content-Type'] ?? $headers['content-type'] ?? ''));

// JSON body — flatten so nested fields are scanned too
function spectra_flatten($v, string $prefix = '', array &$out = []): array {
    if (is_array($v)) {
        foreach ($v as $k => $vv) spectra_flatten($vv, $prefix === '' ? (string)$k : $prefix . '.' . $k, $out);
    } else {
        $out[$prefix] = (string)$v;
    }
    return $out;
}

// ── v3.2 evasion-resistant decoding ──
// Recursively URL-decode (defeats double/triple-encoding like %252e%252e) then
// HTML-entity decode (defeats &#x3c;/&lt; obfuscation). Returns the normalized form.
function spectra_decode_layers(string $s, int $max = 3): string {
    $prev = $s;
    for ($i = 0; $i < $max; $i++) {
        $dec = str_replace('+', ' ', rawurldecode($prev));
        if ($dec === $prev) break;
        $prev = $dec;
    }
    return html_entity_decode($prev, ENT_QUOTES | ENT_HTML5);
}
// Extract long base64 blobs and decode the printable ones (defeats base64-wrapped
// payloads: encoded PHP/webshells, serialized objects). Bounded to keep it cheap.
function spectra_b64_extract(string $s): string {
    $out = '';
    if (preg_match_all('~[A-Za-z0-9+/]{24,}={0,2}~', $s, $m)) {
        $n = 0;
        foreach ($m[0] as $tok) {
            if (++$n > 12) break;
            $d = base64_decode($tok, true);
            if ($d !== false && $d !== '' && !preg_match('~[\x00-\x08\x0e-\x1f]~', $d)) {
                $out .= ' ' . substr($d, 0, 2048);
            }
        }
    }
    return $out;
}
// HTTP request fingerprint (JA3/JA4 analogue at the application layer): a stable hash
// over method + header order + Accept/UA. Correlates bot infrastructure across rotating
// IPs. Passes through TLS JA3/JA4 hashes when a fronting proxy/CDN injects them.
function spectra_fingerprint(array $headers, string $method, string $ua): array {
    $order = [];
    $get = '';
    $h = [];
    foreach ($headers as $k => $v) { $lk = strtolower((string)$k); $order[] = $lk; $h[$lk] = (string)$v; }
    $sig = $method . '|' . implode(',', $order) . '|'
         . ($h['accept'] ?? '') . '|' . ($h['accept-language'] ?? '') . '|'
         . ($h['accept-encoding'] ?? '') . '|' . $ua;
    return [
        'client_fp'    => substr(hash('sha256', $sig), 0, 32),
        'header_order' => implode(',', array_slice($order, 0, 40)),
        'ja3'          => ($h['x-ja3-hash'] ?? $h['x-ja3'] ?? $h['cf-ja3-hash'] ?? '') ?: null,
        'ja4'          => ($h['x-ja4-hash'] ?? $h['x-ja4'] ?? '') ?: null,
    ];
}
$bodyHaystack = $body;
if (str_contains($ct, 'application/json') && $body !== '') {
    $j = @json_decode($body, true);
    if (is_array($j)) {
        $flat = [];
        spectra_flatten($j, '', $flat);
        $bodyHaystack = $body . ' ' . implode(' ', $flat);
    }
}

// ════════════════════════════════════════════════════════════════════════════
//  DETECT
// ════════════════════════════════════════════════════════════════════════════
$findings = [];   // [ rule_id => [score, tech] ]
$score    = 0;

$urlHay     = str_replace('+', ' ', rawurldecode($reqUri)) . ' ' . $reqUri;
$paramHay   = http_build_query($_GET) . ' ' . http_build_query($_POST);
$paramHay   = str_replace('+', ' ', rawurldecode($paramHay)) . ' ' . $paramHay;
$cookieHay  = http_build_query($_COOKIE);
$headerHay  = '';
foreach ($headers as $k => $v) {
    $lk = strtolower((string)$k);
    if (in_array($lk, ['cookie', 'authorization'], true)) continue; // contains secrets, scan only URL/body
    $headerHay .= $k . ': ' . $v . "\n";
}
// v3.2: aggressively-normalized view (multi-decode + base64) so encoding-based
// WAF evasion is caught by the same rule set without altering what gets shipped.
$decodedHay = spectra_decode_layers($urlHay) . ' ' . spectra_decode_layers($paramHay)
            . ' ' . spectra_decode_layers($bodyHaystack)
            . spectra_b64_extract($paramHay . ' ' . $bodyHaystack);
$decodedHay = substr($decodedHay, 0, 32768);

$haystacks = [
    'url'     => $urlHay,
    'param'   => $paramHay,
    'body'    => $bodyHaystack,
    'cookie'  => $cookieHay,
    'header'  => $headerHay,
    'ua'      => $ua,
    'decoded' => $decodedHay,
];

foreach ($RULES as $rid => [$re, $w, $tech, $cat]) {
    // UA-specific rules don't need full body scan
    if (str_starts_with($rid, 'bot.')) {
        if (@preg_match($re, $ua) === 1) { $findings[$rid] = [$w, $tech, 'ua', $cat]; $score += $w; }
        continue;
    }
    if (str_starts_with($rid, 'header.')) {
        if (@preg_match($re, $headerHay) === 1) { $findings[$rid] = [$w, $tech, 'header', $cat]; $score += $w; }
        continue;
    }
    // Most rules: try URL, then params, then body, then the decoded/normalized view
    foreach (['url', 'param', 'body', 'cookie', 'decoded'] as $where) {
        if (@preg_match($re, $haystacks[$where]) === 1) {
            $findings[$rid] = [$w, $tech, $where, $cat];
            $score += $w;
            break;
        }
    }
    // Early exit on critical accumulation to save CPU on huge payloads
    if ($score >= 30) break;
}

// ════════════════════════════════════════════════════════════════════════════
//  STATEFUL DETECTORS  —  rate / brute force / credential stuffing
// ════════════════════════════════════════════════════════════════════════════
$now = time();
$ipKey = hash('sha256', spectra_rate_key($clientIp));

// Global request rate per IP
$bucket = $SPECTRA['state_dir'] . "/r_$ipKey.dat";
$state = is_file($bucket) ? @json_decode((string)@file_get_contents($bucket), true) : null;
$state = is_array($state) ? $state : ['c' => 0, 'w' => $now];
if ($now - (int)$state['w'] > 60) $state = ['c' => 0, 'w' => $now];
$state['c']++;
@file_put_contents($bucket, json_encode($state), LOCK_EX);
if ($state['c'] > $SPECTRA['dos_per_min']) { $findings['abuse.dos'] = [7, 'T1498', 'rate', 'dos']; $score += 7; }
if ($state['c'] > $SPECTRA['dos_severe'])  { $findings['abuse.dos_severe'] = [10, 'T1498', 'rate', 'dos']; $score += 10; }

// Login endpoints: brute force + credential stuffing
$isAuthPath = (bool)preg_match('~/(login|signin|sign-in|wp-login|admin|auth|oauth/token|api/login|api/auth|sessions|account/sign)~i', $reqPath);
if ($isAuthPath && in_array($method, ['POST', 'PUT'], true)) {
    $username = (string)($_POST['username'] ?? $_POST['email'] ?? $_POST['user'] ?? $_POST['login'] ?? '');
    if (!$username && str_contains($ct, 'application/json') && $body) {
        $j = @json_decode($body, true);
        if (is_array($j)) {
            foreach (['username', 'email', 'user', 'login'] as $k) {
                if (isset($j[$k])) { $username = (string)$j[$k]; break; }
            }
        }
    }
    $loginState = $SPECTRA['state_dir'] . "/l_$ipKey.dat";
    $ls = is_file($loginState) ? @json_decode((string)@file_get_contents($loginState), true) : null;
    $ls = is_array($ls) ? $ls : ['c' => 0, 'w' => $now, 'users' => []];
    if ($now - (int)$ls['w'] > 600) $ls = ['c' => 0, 'w' => $now, 'users' => []];
    $ls['c']++;
    if ($username !== '') $ls['users'][$username] = $now;
    // prune
    foreach ($ls['users'] as $u => $t) if ($now - (int)$t > 600) unset($ls['users'][$u]);
    @file_put_contents($loginState, json_encode($ls), LOCK_EX);

    if ($ls['c'] > 8)                    { $findings['auth.brute_force']      = [7, 'T1110.001', 'rate', 'auth']; $score += 7; }
    if ($ls['c'] > 25)                   { $findings['auth.brute_force_high'] = [9, 'T1110.001', 'rate', 'auth']; $score += 9; }
    if (count($ls['users']) >= 5)        { $findings['auth.cred_stuffing']    = [9, 'T1110.004', 'rate', 'auth']; $score += 9; }
    if (count($ls['users']) >= 20)       { $findings['auth.cred_stuffing_hi'] = [10,'T1110.004', 'rate', 'auth']; $score += 10; }
}

// Bot heuristics — missing standard headers
$missingHeaders = 0;
if (empty($headers['Accept']) && empty($headers['accept']))                           $missingHeaders++;
if (empty($headers['Accept-Language']) && empty($headers['accept-language']))         $missingHeaders++;
if (empty($headers['Accept-Encoding']) && empty($headers['accept-encoding']))         $missingHeaders++;
if ($missingHeaders >= 2 && !empty($ua) && !preg_match('~Mozilla|Chrome|Safari|Firefox|Edge~i', $ua)) {
    $findings['bot.missing_browser_headers'] = [4, 'T1595', 'header', 'bot'];
    $score += 4;
}

// API1 (BOLA/IDOR) — object-id enumeration: many DISTINCT object ids on /api/*/{id}
// endpoints from one IP in a 10-min window indicates scripted authorization probing.
if (preg_match('~/api/~i', $reqPath)) {
    $objId = null;
    if (preg_match('~/(\d{1,12})(?:/|$)~', $reqPath, $m))        $objId = $m[1];   // /api/users/123
    elseif (preg_match('~[?&]id=(\d{1,12})\b~', $reqUri, $m))    $objId = $m[1];   // /api/item?id=123
    if ($objId !== null) {
        $bolaState = $SPECTRA['state_dir'] . "/b_$ipKey.dat";
        $bs = is_file($bolaState) ? @json_decode((string)@file_get_contents($bolaState), true) : null;
        $bs = is_array($bs) ? $bs : ['w' => $now, 'ids' => []];
        if ($now - (int)($bs['w'] ?? 0) > 600) $bs = ['w' => $now, 'ids' => []];
        $bs['ids'][$objId] = $now;
        foreach ($bs['ids'] as $k => $t) if ($now - (int)$t > 600) unset($bs['ids'][$k]);
        @file_put_contents($bolaState, json_encode($bs), LOCK_EX);
        $distinct = count($bs['ids']);
        if ($distinct > 40)  { $findings['api.bola_enum']      = [6, 'T1190', 'rate', 'api']; $score += 6; }
        if ($distinct > 120) { $findings['api.bola_enum_high'] = [9, 'T1190', 'rate', 'api']; $score += 9; }
    }
}

// ════════════════════════════════════════════════════════════════════════════
//  NO FINDINGS?  Emit a low-volume heartbeat for visibility (1-in-200)
// ════════════════════════════════════════════════════════════════════════════
if (!$findings) {
    spectra_dbg($SPECTRA['debug'], 'NO-FINDINGS (benign) — heartbeat-sampled (1/200), usually returns');
    if (mt_rand(1, 200) !== 1) return;
    $sev = 'INFO';
} else {
    $sev = $score >= 18 ? 'CRITICAL' : ($score >= 10 ? 'HIGH' : ($score >= 5 ? 'MEDIUM' : 'LOW'));
    spectra_dbg($SPECTRA['debug'], 'FINDINGS=' . implode(',', array_keys($findings)) . ' score=' . $score . ' sev=' . $sev);
}

// ════════════════════════════════════════════════════════════════════════════
//  EVENT BUILD
// ════════════════════════════════════════════════════════════════════════════
$primary = array_key_first($findings) ?? 'web.heartbeat';
$cats    = array_unique(array_column($findings, 3));
$techs   = array_values(array_unique(array_filter(array_column($findings, 1))));
$fp      = spectra_fingerprint($headers, $method, $ua);

$ev = [
    'occurred_at'      => date('c'),
    'source'           => 'web_sensor',
    'category'         => 'web',
    'action'           => $primary,
    'outcome'          => $findings ? 'failure' : 'success',
    'severity'         => $sev,
    'src_ip'           => $clientIp,
    'host_name'        => gethostname() ?: '',
    'http_method'      => $method,
    'http_url'         => substr($reqUri, 0, 1024),
    'http_status'      => 0,
    'user_agent'       => substr($ua, 0, 512),
    'user_name'        => $_POST['username'] ?? $_POST['email'] ?? $_REQUEST['username'] ?? null,
    'message'          => $findings ? ('Detected: ' . implode(', ', array_keys($findings))) : 'sampled web request',
    'mitre_technique'  => $techs[0] ?? null,
    'mitre_tactic'     => spectra_tactic_for($techs[0] ?? ''),
    'risk_score'       => $score,
    'findings'         => array_map(fn($f) => ['weight'=>$f[0],'tech'=>$f[1],'where'=>$f[2],'category'=>$f[3]], $findings),
    'categories'       => array_values($cats),
    'client_fp'        => $fp['client_fp'],
    'ja3'              => $fp['ja3'],
    'ja4'              => $fp['ja4'],
    'request'          => [
        'method'       => $method,
        'path'         => substr($reqPath, 0, 512),
        'query'        => substr((string)($_SERVER['QUERY_STRING'] ?? ''), 0, 2048),
        'referer'      => substr((string)($headers['Referer'] ?? $headers['referer'] ?? ''), 0, 512),
        'host'         => (string)($_SERVER['HTTP_HOST'] ?? ''),
        'fingerprint'  => $fp['client_fp'],
        'header_order' => $fp['header_order'],
    ],
    'nonce'            => bin2hex(random_bytes(8)),
    'event_ts'         => $now,
];

function spectra_tactic_for(string $tech): ?string {
    static $map = [
        'T1190' => 'Initial Access', 'T1059' => 'Execution', 'T1059.001' => 'Execution',
        'T1059.003' => 'Execution', 'T1059.004' => 'Execution', 'T1059.007' => 'Execution',
        'T1083' => 'Discovery', 'T1110' => 'Credential Access', 'T1110.001' => 'Credential Access',
        'T1110.003' => 'Credential Access', 'T1110.004' => 'Credential Access', 'T1078' => 'Initial Access',
        'T1498' => 'Impact', 'T1505.003' => 'Persistence', 'T1552' => 'Credential Access',
        'T1595' => 'Reconnaissance', 'T1204' => 'Initial Access',
    ];
    return $map[$tech] ?? null;
}

// ════════════════════════════════════════════════════════════════════════════
//  SHIP  —  signed POST (X-API-Key auth), local queue fallback
// ════════════════════════════════════════════════════════════════════════════
function spectra_post(string $url, string $apiKey, array $event, int $timeout, string $queueFile, int $maxQueue, bool $debug): bool {
    $body = json_encode($event, JSON_UNESCAPED_SLASHES);
    if ($body === false) return false;

    // HMAC over the SECRET portion (extra integrity header; SOC auth is the X-API-Key).
    $secret = str_contains($apiKey, '.') ? substr($apiKey, strpos($apiKey, '.') + 1) : $apiKey;
    $ts     = (string)time();
    $sig    = hash_hmac('sha256', $ts . "\n" . $body, $secret);

    if (!function_exists('curl_init')) {
        spectra_dbg($debug, 'SHIP: curl_init unavailable -> queue');
        return spectra_queue($queueFile, $event, $maxQueue);
    }
    $ch = curl_init($url);
    if (!$ch) return spectra_queue($queueFile, $event, $maxQueue);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => $body,
        CURLOPT_HTTPHEADER     => [
            'Content-Type: application/json',
            'X-API-Key: ' . $apiKey,
            'X-Spectra-Timestamp: ' . $ts,
            'X-Spectra-Signature: sha256=' . $sig,
            'X-Spectra-Sensor: web/3.4',
        ],
        CURLOPT_TIMEOUT        => $timeout,
        CURLOPT_CONNECTTIMEOUT => $timeout,
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
    ]);
    $resp = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
    $errno = curl_errno($ch); $err = curl_error($ch);
    curl_close($ch);

    spectra_dbg($debug, 'SHIP code=' . $code . ' errno=' . $errno . ' err=' . ($err ?: '-') . ' resp=' . substr((string)$resp, 0, 200));

    if ($resp === false || $code >= 400) {
        spectra_dbg($debug, 'SHIP failed -> queue');
        return spectra_queue($queueFile, $event, $maxQueue);
    }
    return true;
}

function spectra_queue(string $file, array $event, int $maxBytes): bool {
    clearstatcache(true, $file);
    if (is_file($file) && filesize($file) > $maxBytes) {
        @rename($file, $file . '.old');
    }
    return (bool)@file_put_contents($file, json_encode($event) . "\n", FILE_APPEND | LOCK_EX);
}

$ev['request']['headers'] = $headers;
$ev['request']['cookies'] = $_COOKIE;
$ev['request']['body'] = $body;

register_shutdown_function(function() use ($SPECTRA, $ev, $score, $sev) {
    $status = http_response_code();
    $blocked = ($SPECTRA['mode'] === 'block' && $score >= $SPECTRA['block_threshold']);
    $length = ob_get_length() ?: 0;
    
    $ev['http_status'] = $status;
    $ev['response'] = [
        'code' => $status,
        'length' => $length,
        'blocked' => $blocked,
        'waf_result' => $blocked ? 'blocked' : 'allowed',
    ];
    
    spectra_post(
        $SPECTRA['soc_url'],
        $SPECTRA['api_key'],
        $ev,
        $SPECTRA['timeout'],
        $SPECTRA['queue_file'],
        $SPECTRA['queue_max_bytes'],
        $SPECTRA['debug']
    );
});


// ════════════════════════════════════════════════════════════════════════════
//  BLOCK  —  optional WAF mode
// ════════════════════════════════════════════════════════════════════════════
if ($SPECTRA['mode'] === 'block' && $score >= $SPECTRA['block_threshold']) {
    http_response_code(403);
    header('Content-Type: text/plain; charset=utf-8');
    header('X-Spectra-Blocked: 1');
    $id = bin2hex(random_bytes(6));
    echo "Request blocked by Spectranox SOC.\n";
    echo "Reference: $id  |  Severity: $sev  |  Score: $score\n";
    echo "If you believe this is in error, contact the site administrator.\n";
    exit;
}
