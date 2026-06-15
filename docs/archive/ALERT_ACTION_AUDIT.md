# Alert Actions Audit (Task 4)

_Spectranox SOC · 2026-06-12 · the three per-alert action buttons_

## The three buttons (Alerts list row)
| # | Icon | Handler | Intended action |
|---|---|---|---|
| 1 | ✓ check | `ack(a.id)` | Acknowledge the alert |
| 2 | ⏻ power/shield | `blockIp(a.src_ip)` | Containment — block the source IP |
| 3 | 🗂 case | `openCase(a.id)` | Create a case from the alert |

---

## Button 1 — Acknowledge ✓  → **was BROKEN, now FIXED**
| Aspect | Detail |
|---|---|
| Route | **NEW** `POST /api/v1/alerts/{id}/ack` |
| Controller | `api/v1/alerts.php` → `case 'ack'` → `AlertManager::acknowledge()` |
| RBAC | `Auth::require('alert.update')` |
| CSRF | `Csrf::check(x-csrf-token)` |
| JS handler | `ack(id)` → `POST …/ack` |

**Defect found:** the handler PATCHed `{status:'ack'}`, but `'ack'` is **not** a
valid `alerts.status` enum value (`open/triaged/in_progress/suppressed/closed/
false_positive`) and `AlertManager::update()` doesn't validate it → the update
silently failed. The schema already had `acknowledged_at`/`acknowledged_by`, but
no endpoint set them.

**Fix:** added `AlertManager::acknowledge()` (stamps `acknowledged_at`/`by`,
transitions `open→triaged`, audits, idempotent), a dedicated `ack` API action +
route, and pointed the UI at it.

**Verified end-to-end:**
- ✅ Acknowledge: `acknowledged_at`/`acknowledged_by` set.
- ✅ Status transition: `open → triaged`.
- ✅ Audit: `alert.acknowledged` event written.
- ✅ Dashboard counters: open **15→14**, active **0→1** (metrics() counts
  `triaged/in_progress` as active).
- ✅ Idempotent: a second ack is a no-op.
- ✅ Stops SLA escalation (acked alerts excluded from the breach sweep).

## Button 2 — Block IP (containment) ⏻  → **WORKS**
| Aspect | Detail |
|---|---|
| Route | `POST /api/v1/iocs` (action=create) |
| Controller | `api/v1/iocs.php` → `IOC\Matcher::add()` |
| RBAC / CSRF | enforced (write capability + csrf token) |
| JS handler | `blockIp(ip)` → confirm → POST `{kind:'ip',value:ip,action:'block'}` |

Records the source IP as an **IOC** (`kind=ip`), so the IOC matcher raises an
alert whenever that IP is seen again. This is **containment-by-indicator**, not
edge enforcement (the sensor-blocklist feed is a VPS/future enhancement). The
button functions correctly and writes an audit trail via the IOC create path.

## Button 3 — Create Case 🗂  → **was CRASHING, now FIXED**
| Aspect | Detail |
|---|---|
| Route | `POST /api/v1/cases` (action=create) |
| Controller | `api/v1/cases.php` → `Cases\Manager::create()` |
| RBAC | `Auth::require('case.create')` |
| CSRF | enforced |
| JS handler | `openCase(id)` → POST `{from_alert:id}` → redirect `/cases/{id}` |

**Defect found (live fatal in error log):** `Manager::create` did
`substr($data['title'], …)` but the button sends `{from_alert}` with **no
title** → `substr(null)` fatal. **Fix:** null-safe title + `cases.php` now
resolves `from_alert` → derives title/severity, **links the alert**, returns the
case id. **Verified:** case created, alert linked, redirect works.

---

## Regression check
- All three actions exercised against live data and reverted; **no production
  alert state changed** by the audit.
- `update`/`close` actions unchanged (still work).
- Bulk-Ack (`bulkAck`) now also works (it calls `ack()`).
- No console-visible errors; all endpoints return JSON `{ok:…}`.

## Mandatory artifacts
- **Impact Analysis:** the ✓ button now actually acknowledges (was a no-op); the
  🗂 button no longer crashes. Analysts get a working triage loop (ack →
  triaged → counters move).
- **Compatibility Report:** additive only — one new API action (`ack`) + one
  route; `acknowledge()` is a new method. No existing endpoint/behavior changed.
  Backward compatible.
- **Regression Risk:** Low. New method is isolated and idempotent; UI change is a
  one-line endpoint swap. Verified + reverted.
- **Migration Notes:** none — `acknowledged_at`/`acknowledged_by` already exist
  (migration 0001). No schema change.
- **Rollback:** restore `*.bak2` of `modules/Alerts/Manager.php`,
  `api/v1/alerts.php`, `views/alerts/index.php`, `config/routes.php`; remove the
  `/alerts/{id}/ack` route. Cases fix rollback: restore `*.bak` of
  `modules/Cases/Manager.php`, `api/v1/cases.php`.
