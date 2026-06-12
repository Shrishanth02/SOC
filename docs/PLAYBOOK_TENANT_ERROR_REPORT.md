# Playbook Run Tenant Error Report

_Spectranox Security Operations · 2026-06-12_

## Error
```
SQLSTATE[23000]: Integrity constraint violation: 1048
  Column 'tenant_id' cannot be null
  core/DB.php(80): PDOStatement->execute()
  modules/Playbooks/Engine.php(39): DB::insert()
  api/v1/playbooks.php(102): Playbooks\Engine::enqueueRun()
```
Observed in `app-2026-06-12.log` at 05:48 UTC.

## Source table & constraint
- **Table/column:** `playbook_runs.tenant_id` — `char(26) NOT NULL` (no default).
- Every playbook run must be owned by a tenant for isolation/RBAC.

## Execution path (traced)
1. User clicks **Run** on a playbook → `POST /api/v1/playbooks/{id}/run`.
2. `api/v1/playbooks.php` (`case 'run'`) loads the playbook with
   `WHERE id=:i AND (tenant_id IS NULL OR tenant_id=:t)` — i.e. it intentionally
   allows **GLOBAL/shared** playbooks (`tenant_id IS NULL`) to be run by any
   tenant.
3. It called `Engine::enqueueRun($pb, $ctx ?: [], 'manual')`.
4. `Engine::enqueueRun` set the run's tenant via:
   ```php
   'tenant_id' => $playbook['tenant_id'] ?? ($context['alert']['tenant_id'] ?? null)
   ```

## Root cause — where tenant context is lost
For a **global playbook run manually**:
- `$playbook['tenant_id']` is **NULL** (global), and
- there is **no `alert` in `$context`** (manual run, not alert-triggered),

so both `??` fallbacks yield **null** → the `NOT NULL` insert fails. The request
**did** have a tenant (`$tid = Tenant::require()` at the top of
`api/v1/playbooks.php`), but that scope was **never passed into `enqueueRun`**.
The tenant context existed; it just wasn't propagated to the run insert.

> Alert-triggered runs were unaffected because `$context['alert']['tenant_id']`
> supplied the tenant. Tenant-owned playbooks were unaffected because
> `$playbook['tenant_id']` was set. Only **global playbook + manual run** broke.

## Impact
- **Functional:** running a shared/global playbook from the UI failed with a 500;
  no run was created.
- **Data integrity:** **none** — the insert was rejected, nothing partial was
  written. No cross-tenant leakage (the bug *prevented* a write, not mis-scoped
  one).
- **Scope:** manual runs of `tenant_id IS NULL` playbooks only.

## Fix (backward compatible)
`modules/Playbooks/Engine.php::enqueueRun` now takes an optional
`?string $tenantId = null` and resolves the owner in priority order:
```php
$tenant = $playbook['tenant_id']
    ?? ($context['alert']['tenant_id'] ?? null)
    ?? $tenantId            // NEW: explicit request scope
    ?? Tenant::current();   // NEW: ambient fallback (worker/CLI)
if ($tenant === null) throw new RuntimeException('… no tenant context resolved.');
```
`api/v1/playbooks.php` now passes the request tenant:
`Engine::enqueueRun($pb, $ctx ?: [], 'manual', $tid)`.

**Backward compatibility:**
- The new parameter is optional → **existing callers are unchanged**
  (`triggerForAlert()` still works via the alert-context tenant).
- Valid resolutions are unchanged; only the previously-null case is now filled.
- A hard `RuntimeException` replaces the cryptic DB error if *no* tenant can be
  resolved anywhere — fail fast and clearly, never insert null.

## Validation (against live data, reverted)
```
global playbook + request tenant -> run inserted, tenant_id = request tenant   PASS
   (test run deleted afterward)
no tenant anywhere               -> throws RuntimeException cleanly             PASS
```
Tenant isolation preserved (the run is stamped with the running tenant's id).

## Regression analysis
- **Alert-triggered runs:** unchanged (tenant from alert context).
- **Tenant-owned playbooks:** unchanged (tenant from playbook).
- **Global playbooks, manual run:** now succeed, correctly tenant-scoped.
- **Worker/CLI callers:** covered by the `Tenant::current()` fallback.
- **Risk:** Low — additive optional parameter + ordered fallback; all edited
  files `php -l` clean and unit-validated.

## Rollback
Restore the `.bak.fix` backups:
- `modules/Playbooks/Engine.php.bak.fix`
- `api/v1/playbooks.php.bak.fix`
(Or remove the `$tenantId` parameter + fallback and the call-site argument.)

## Mandatory artifacts
- **Impact Analysis / Compatibility / Regression / Rollback:** above.
- **Migration Notes:** none — no schema change; relies on existing
  `playbook_runs.tenant_id` column.
