# Alert & Detection Verification

_Spectranox Security Operations · 2026-06-12_

## Question
"Remove the fake alerts; verify the alerts and detections are real — if not,
remove/fix them."

## Finding: the data is REAL, not seeded fakes
Investigated all 15 alerts, 343 events, and 398 detections against the live DB.

### Alerts (15) — real
Each alert links to a real `detection_id`, a MITRE technique, and concrete
`event_ids`. Example — the **"SQL Injection Detected"** alert traces to genuine
attacker payloads from a single real IP (`2401:4900:889d:…`, Jio India):
```
GET /auth/getUser.php?id=1' UNION SELECT 1,2,3-- -     (sqli.union)
GET /auth/getUser.php?id=1 OR 1=1                       (sqli.tautology)
GET /auth/getUser.php?id=1;SELECT SLEEP(5)--            (sqli.blind_time)
```

### Events (343) — real
From **10 distinct public IPs** hitting real jobifypl.pl endpoints
(`/auth/getUser.php`, `/job/candidate/…`). Real attack-type spread:
`auth.brute_force` (236), `bot.suspicious_ua` (73), `sqli.*`, `xss.*`,
`xxe.entity`, `ldap.inject`, `path.traversal`, `ssrf.gopher`, `cmd.shell_chain`.

### Detections (398) — real
32 production + 366 shadow Sigma rules with full `rule_yaml`, MITRE mappings, and
logsource gating. The engine (`Detection\Engine`) parses `rule_yaml` at runtime.

### Why nothing is "fake"
`cli/seed.php` seeds only the tenant, admin user, API key, built-in **detections**
and **playbooks** — it does **not** create alerts or events. So the alerts/events
could only have come from real web-sensor ingestion.

**Decision (per owner):** *do not purge* — fix genuine misconfigurations only.

## Issue found & fixed: catch-all mislabelled recon as exploitation
The **"Web Sensor Attack (Uncategorized)"** catch-all
(`01HF000000SENSORCATCHALL01`, T1190 / initial-access, HIGH) was firing on
`bot.suspicious_ua` traffic (73 events) — i.e. **reconnaissance/scanner** activity
was being labelled as **exploitation**. The catch-all's `filter_covered` excluded
sqli/xss/cmd/path/auth but **not** `bot`/`recon`/`scan`, so recon fell through.

### Fix (validated, reversible)
1. **New rule** `data_detections/builtin/sensor_recon_bot.yml`
   (`01HF000000SENSORRECONBOT01`) — matches `action|startswith: bot|recon|scan` →
   **T1595 Active Scanning, severity LOW**.
2. **Catch-all updated** (`sensor_catchall.yml`) — added `bot`/`recon`/`scan` to
   `filter_covered`, so it now catches only genuine *un-covered exploitation*
   (XXE, SSRF, LDAPi, open-redirect, CVE probes).
3. Applied to the **live DB** (engine reads `rule_yaml` directly) **and** the
   built-in source files (so fresh installs inherit the fix). The previous
   catch-all YAML is backed up at `storage/exports/catchall_rule_yaml.bak`.

### Validation — routing dry-run against real events
Compiled both rules with `Sigma::compile` and tested real samples:
```
sample      action               recon-rule   catch-all
bot         bot.suspicious_ua    MATCH        -
xxe         xxe.entity           -            MATCH
ssrf        ssrf.gopher          -            MATCH
sqli        sqli.union           -            -      (own rule)
heartbeat   web.heartbeat        -            -      (benign)
```
Exactly as intended: recon → LOW/T1595; real un-covered attacks → catch-all;
specific attacks → their own rules; benign → nothing.

### Effect
Forward-looking (the engine evaluates on ingest; existing alerts are unchanged
history). New bot/scanner traffic now raises a correct **LOW recon (T1595)** alert
instead of a misleading **HIGH exploitation (T1190)** "Uncategorized" alert —
reducing severity inflation and noise.

## Mandatory artifacts
- **Impact Analysis:** alerts/detections confirmed real (kept); one detection
  misclassification corrected (recon vs exploitation). No data purged.
- **Compatibility Report:** additive new rule + a `filter_covered` extension to
  the catch-all. No schema change. Existing alerts untouched.
- **Regression Risk:** Low — both rules compile; routing dry-run verified; only
  forward detection behaviour changes.
- **Migration Notes:** none.
- **Rollback:** restore the catch-all from `storage/exports/catchall_rule_yaml.bak`
  and delete the `01HF000000SENSORRECONBOT01` detection (+ remove
  `data_detections/builtin/sensor_recon_bot.yml`).
