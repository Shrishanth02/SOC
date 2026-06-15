# Alert Status Truncation Error Report

_Spectranox Security Operations · 2026-06-12_

## Error
```
SQLSTATE[01000]: Warning: 1265 Data truncated for column 'status' at row 1
  core/DB.php(80): PDOStatement->execute()
  modules/Alerts/Manager.php(113): DB::update()
  api/v1/alerts.php(96): Alerts\Manager::update()
```
Observed in `app-2026-06-12.log` at 04:05–04:21 UTC.

## Source table & expected enum
- **Table/column:** `alerts.status`
- **Enum values:** `open`, `triaged`, `in_progress`, `suppressed`, `closed`,
  `false_positive` (default `open`).
- **Severity column** (also an enum, same class of risk):
  `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`.

## Root cause
`AlertManager::update()` whitelisted which **keys** could be written
(`status, assignee_id, notes, severity, risk_score`) but never validated the
**value**. It passed the value straight to `DB::update('alerts', …)`.

The offending value was `status = 'ack'`, sent by the **old** Alerts-list
Acknowledge button (`PATCH {status:'ack'}`). `'ack'` is **not** a member of the
`alerts.status` enum, so MySQL raised error **1265 “Data truncated”**, which the
app's error handler surfaced as an unhandled exception — the update silently
failed.

> The original Acknowledge defect was already fixed in Task 4 (the button now
> calls the dedicated `POST /api/v1/alerts/{id}/ack` endpoint). **This report
> hardens the generic `update()` path** so *any* out-of-enum value — from a
> legacy client, a script, or a future bug — can never truncate/abort again.

## Impact
- **Functional:** any `update` carrying an invalid `status` (or `severity`)
  threw and wrote nothing — the user's change appeared to do nothing.
- **Data integrity:** **none.** MySQL rejected the bad value; no row was
  corrupted. Distinct live statuses remained valid (`open`, `triaged`).
- **Scope:** the generic alert update endpoint only. Acknowledge/close/the
  dedicated paths were unaffected.

## Fix
Hardened `modules/Alerts/Manager.php::update()` to validate enum columns
**before** writing (no data-semantics change for valid values):
- `status`: validated against the enum; legacy aliases `ack`/`acknowledged`
  mapped → `triaged` (the equivalent acknowledged state); unknown values
  **dropped** from the update instead of being written.
- `severity`: validated against its enum; unknown values dropped.

Also corrected the stale Alerts-list filter UI (`views/alerts/index.php`): the
“Acknowledged” filter option value `ack` → `triaged` (so it actually matches),
added `In progress`/`Suppressed`, and updated `statusClass()` keys
(`ack`→`triaged`, added `suppressed`). These are display/filter only.

## Validation (against live data, reverted)
```
send 'ack'   -> status now 'triaged'     PASS   (alias mapped, no truncation)
send bogus   -> status stayed 'triaged'  PASS   (dropped, no exception)
send valid   -> status now 'in_progress' PASS   (normal path intact)
reverted to original 'triaged'
```
No production alert state was left changed.

## Regression analysis
- **Valid statuses/severities:** behavior unchanged — still written exactly as
  before.
- **Acknowledge / close / ack-endpoint:** untouched and still working.
- **Audit:** `alert.updated` still logged with the cleaned change set.
- **Risk:** Low. Pure input-validation guard + a UI label/value correction; all
  edited files `php -l` clean and unit-validated.

## Rollback
Restore the `.bak.fix` backups:
- `modules/Alerts/Manager.php.bak.fix`
- `views/alerts/index.php.bak.fix`
(Or revert the validation block and the filter option values.)

## Mandatory artifacts
- **Impact Analysis / Compatibility / Regression / Rollback:** above. Additive
  validation; backward compatible (legacy `ack` still works via alias).
- **Migration Notes:** none — no schema change.
