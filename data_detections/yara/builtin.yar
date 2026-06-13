// Spectranox built-in YARA content rules (Task 1, Detection Engine 3.0).
// Pure-PHP YARA-lite engine — text/regex/hex strings + boolean conditions.
// Scanned against event content (command line, file path, URL, UA, message).
// meta.severity / meta.mitre drive alert severity + ATT&CK mapping on match.

rule PHP_Webshell_Eval
{
    meta:
        severity = "CRITICAL"
        mitre = "T1505.003"
        category = "webshell"
        description = "PHP eval/assert on attacker-controlled superglobal"
    strings:
        $eval  = /\b(eval|assert|create_function)\s*\(/ nocase
        $super = /\$_(GET|POST|REQUEST|COOKIE|SERVER)\s*\[/ nocase
    condition:
        $eval and $super
}

rule PHP_Webshell_CmdExec
{
    meta:
        severity = "CRITICAL"
        mitre = "T1059"
        category = "webshell"
        description = "PHP command execution sink fed by request input"
    strings:
        $sink  = /\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\(/ nocase
        $input = /\$_(GET|POST|REQUEST)\s*\[/ nocase
    condition:
        $sink and $input
}

rule Known_Webshell_Names
{
    meta:
        severity = "CRITICAL"
        mitre = "T1505.003"
        category = "webshell"
        description = "Request/path references a known webshell filename"
    strings:
        $a = "c99.php" nocase
        $b = "r57.php" nocase
        $c = "wso.php" nocase
        $d = "b374k" nocase
        $e = "webshell" nocase
    condition:
        any of them
}

rule Mimikatz_Strings
{
    meta:
        severity = "CRITICAL"
        mitre = "T1003"
        category = "credential_access"
        description = "Mimikatz module/command strings"
    strings:
        $a = "sekurlsa" nocase
        $b = "logonpasswords" nocase
        $c = "kerberos::" nocase
        $d = "privilege::debug" nocase
        $e = "lsadump::" nocase
    condition:
        2 of them
}

rule PowerShell_Download_Cradle
{
    meta:
        severity = "HIGH"
        mitre = "T1059.001"
        category = "execution"
        description = "PowerShell download/execute cradle or encoded command"
    strings:
        $enc = /-e(nc|ncodedcommand)?\s+[A-Za-z0-9+\/=]{24,}/ nocase
        $dl  = "downloadstring" nocase
        $iex = /\b(iex|invoke-expression)\b/ nocase
        $wc  = "new-object net.webclient" nocase
    condition:
        $enc or ($iex and ($dl or $wc))
}

rule LOLBin_Certutil_Bitsadmin
{
    meta:
        severity = "HIGH"
        mitre = "T1105"
        category = "execution"
        description = "Living-off-the-land download via certutil/bitsadmin"
    strings:
        $cu = /certutil(\.exe)?\s+.*-urlcache/ nocase
        $cd = /certutil(\.exe)?\s+.*-decode/ nocase
        $bt = /bitsadmin(\.exe)?\s+.*\/transfer/ nocase
    condition:
        any of them
}

rule Reverse_Shell_Patterns
{
    meta:
        severity = "CRITICAL"
        mitre = "T1059.004"
        category = "execution"
        description = "Common reverse-shell one-liners"
    strings:
        $bash = "bash -i" nocase
        $tcp  = "/dev/tcp/"
        $nc   = /\bnc\s+-[a-z]*e\b/ nocase
        $py   = /python[0-9]?\s+-c\s+['"]?\s*import\s+socket/ nocase
    condition:
        ($bash and $tcp) or $nc or $py
}

rule Encoded_PHP_Payload
{
    meta:
        severity = "HIGH"
        mitre = "T1027"
        category = "obfuscation"
        description = "Obfuscated PHP via base64_decode/gzinflate eval chain"
    strings:
        $b64 = "base64_decode" nocase
        $gz  = "gzinflate" nocase
        $rot = "str_rot13" nocase
        $ev  = /\beval\s*\(/ nocase
    condition:
        $ev and ($b64 or $gz or $rot)
}
