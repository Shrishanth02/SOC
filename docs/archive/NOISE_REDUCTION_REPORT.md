# Noise Reduction Report — P0 Tuning

_Spectranox SOC · 2026-06-11 · safe, reversible detection tuning only_

**Scope:** detection **status/severity** changes only. **No** changes to the web
sensor, event ingestion, logging, correlation, UEBA, or threat-intel. No rules
deleted. All changes are reversible and snapshotted to `detection_versions`.

---

## Rules changed

### A) Shadowed — 4 genuine duplicate rules
Each fired on the **same `web` logsource** with the **same ATT&CK technique** as
a kept "primary" rule, so it produced a **second alert for the same attack**.
Set to `status='shadow'` → they **still evaluate and count hits (visibility
preserved) but no longer raise alerts**.

| Shadowed rule (id) | Tech | Kept primary (still production) |
|---|---|---|
| SQL Injection Pattern in HTTP Request `01KT6DY2GH4JK8SK6FTZZ7WHTQ` | T1190 | SQL Injection Detected |
| Cross-Site Scripting (XSS) Pattern in HTTP Request `01KT6DY2GJR2RDEC00XD58P7HW` | T1059.007 | Cross-Site Scripting (XSS) Detected |
| Path Traversal / Local File Inclusion in HTTP Request `01KT6DY2GHP7FSJM2Y0N7J774K` | T1190 | Path Traversal / File Inclusion Detected |
| Command Injection Pattern in HTTP Request `01KT6DY2GJHEXW8MGD9Z8H301V` | T1059 | Command / Code Injection Detected |

### B) Downgraded — catch-all severity HIGH → MEDIUM
| Rule (id) | Change | Status |
|---|---|---|
| Web Sensor Attack (Uncategorized) `01KT1E0EH0XT1JEECSA84YAA3J` | severity **HIGH → MEDIUM** | **production** (kept as gap-filler) |

This rule fires on **every** non-benign sensor event (`hit_count=73`) and was
forcing HIGH on everything. As MEDIUM it remains a backstop for attacks not
caught by a specific rule, without dominating the HIGH-priority queue.

### Marking & audit
- All 5 tuned rules carry a visible `[NOISE-TUNED 2026-06-11]` prefix in their
  description (shown in the Detections list).
- Pre-change state snapshotted to `detection_versions` (`change_note`).
- Audit events written: `detection.tuned_shadow` ×4, `detection.tuned_severity` ×1.

### Correction to WEB_SENSOR_ANALYSIS.md (5th "pair")
The review listed an **auth** duplicate pair. On inspection these are **NOT**
duplicates: "Authentication Brute Force" is `logsource: authentication`
(SSH/auth-category) while "Authentication Attack (Brute Force / Credential
Stuffing)" is `logsource: web` (sensor). Logsource gating means they never
double-fire on one event, so **the auth rule was left untouched** to preserve
SSH/auth coverage. Only **4** genuine web duplicates were shadowed.

---

## Expected alert reduction

| Driver | Effect |
|---|---|
| **Catch-all → MEDIUM** | **~33% of the current HIGH queue** reclassified. The catch-all drives **5 of 15** current alerts at HIGH; future catch-all alerts become **MEDIUM**, dropping off the "act-now" view. _(Biggest immediate win.)_ |
| **4 duplicates shadowed** | Eliminates **double-alerting on URL-payload attacks** (GET-based SQLi/XSS/path/cmd). Verified: a SQLi event now raises **1 alert** (was up to 2–3). ~0 immediate change on this tenant's current data (these rules had `hit_count=0`), but removes the **structural** duplication going forward. |

**Combined:** for the live data, the HIGH-severity queue effectively shrinks by
~⅓ (catch-all reclassification); for any GET-payload attack, alerts halve
(duplicate removed). **Zero loss of detection or telemetry.**

---

## Coverage impact — **none**

| Metric | Before | After |
|---|---|---|
| Production rules | 36 | 32 |
| Shadow rules | 362 | 366 |
| **Distinct ATT&CK techniques (production)** | **24** | **24** ✅ |

Every shadowed rule's technique (T1190, T1059, T1059.007) is still covered by its
kept primary, and the catch-all (T1190) remains in production. **No technique,
log source, or attack class lost coverage.** Shadowed rules still evaluate and
count hits, so analysts retain full visibility for re-promotion decisions.

**Preserved unchanged:** web-sensor telemetry collection, all event generation,
all audit/logging, correlation logic, UEBA logic, threat-intel functionality.

---

## Rollback instructions

**Option 1 — one SQL block (full revert):**
```sql
-- Re-promote the 4 shadowed duplicates + strip the marker
UPDATE detections
   SET status='production',
       description = REPLACE(description, '[NOISE-TUNED 2026-06-11] ', '')
 WHERE id IN ('01KT6DY2GH4JK8SK6FTZZ7WHTQ','01KT6DY2GJR2RDEC00XD58P7HW',
              '01KT6DY2GHP7FSJM2Y0N7J774K','01KT6DY2GJHEXW8MGD9Z8H301V');

-- Restore the catch-all to HIGH + strip the marker
UPDATE detections
   SET severity='HIGH',
       description = REPLACE(description, '[NOISE-TUNED 2026-06-11] HIGH->MEDIUM ', '')
 WHERE id = '01KT1E0EH0XT1JEECSA84YAA3J';
```
Changes take effect on the next event (engine reloads rules per request).

**Option 2 — per-rule via UI:** open each rule in the Detections editor and set
status back to `production` (or severity back to `HIGH`).

**Option 3 — version history:** each rule's pre-tuning state is in
`detection_versions` (`change_note` = "P0 noise-…") for reference/restore.

_No data migration or restart required to roll back._
