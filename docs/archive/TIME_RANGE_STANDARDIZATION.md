# Time Range Standardization (Task 3)

_Spectranox SOC · 2026-06-12_

## Goal
Standardize every interactive time-range selector on one option set and add a
**Custom Range** picker, with backend query support, tenant scoping preserved,
and no performance regression.

## Standard option set (hours-based values)
| Label | Value (hours) |
|---|---|
| Last 1h | `1` |
| Last 6h | `6` |
| Last 12h | `12` |
| Last 24h | `24` |
| Last 7d | `168` |
| Last 30d | `720` |
| Last 60d | `1440` |
| Last 90d | `2160` |
| Last 180d | `4320` |
| Custom Range… | `custom` → `from`/`to` |
| All _(audit only)_ | `0` |

**Custom Range** reveals two `datetime-local` inputs (from → to). The frontend
sends explicit `from`/`to` (`YYYY-MM-DD HH:MM:SS`). For hours-only engines it
also derives `hours = ceil((now − from)/3600)` so the lower bound is always
honored even where an upper bound isn't supported.

## Views with an interactive time-range selector — standardized
| View | Selector (Alpine model) | Backend | Custom Range |
|---|---|---|---|
| **Threat Hunting** `views/hunt.php` | `timeRange` | `POST /api/v1/hunt` (`hours`, capped `min(8760)`) | ✅ lower-bound (hours) |
| **Audit Log** `views/admin/audit.php` | `filterWindow` | `GET /api/v1/admin/audit` (`window`/`from`/`to`) | ✅ from–to |
| **Network Graph / Threat Map** `views/network.php` | `window` | `GET /api/v1/assets?graph=1` (`window`/`from`/`to`) | ✅ from–to |

### Backend changes (additive, backward compatible)
- **`api/v1/admin.php` → `case 'audit'`** — previously returned the latest 500
  rows and **ignored the window dropdown entirely** (the selector was
  non-functional). Now filters by `window` hours, or `from`/`to` when supplied,
  with a clamped `limit` (≤2000). Default (no params) still returns recent rows.
- **`api/v1/assets.php` → graph branch** — added optional `from`/`to`; when both
  are present uses `occurred_at BETWEEN :from AND :to`, otherwise keeps the
  rolling `INTERVAL <window> HOUR`.
- **`api/v1/hunt.php`** — unchanged; already accepted `hours` up to `min(8760)`
  (365 d), so 60/90/180-day windows work without modification.

All time bounds are bound parameters or integer-cast; **tenant scoping
(`tenant_id = :t`) is preserved unchanged** on every query.

## Views with FIXED (non-interactive) time windows — reviewed, intentionally unchanged
These render fixed-window KPI cards/trends, not selectors. Converting them to
dropdowns is a UX feature, not part of standardizing existing selectors, and
several map to precomputed analytics columns (`*_24h`, `*_7d`, `*_30d`):

| View | Fixed window | Reason left as-is |
|---|---|---|
| `views/dashboard.php` / `views/dashboards.php` | 24h cards, 30d trend | Maps to precomputed metric columns; changing needs new aggregates |
| `views/detections/index.php` | Hits 24h / 7d columns | Backed by `hits_24h`/`hits_7d` rollups |
| `views/geomap.php` (`api/v1/geo.php`) | 30 d | Geo aggregation window; documented constant |
| `views/reports.php` | prompt (`7d/30d/quarter/year`) | Report period picker, separate model |
| `views/fleet.php` | Events 24h | Fleet KPI cards |

> These are listed for transparency. None were regressed. A future enhancement
> could promote them to the standard selector once matching aggregates exist.

## Pagination / performance
- No query lost its `LIMIT` (hunt `500`, audit `≤2000`, graph `80` talkers).
- `occurred_at` range predicates are sargable; the `events`/`audit_log` tables
  are indexed on `(tenant_id, occurred_at)`, so 180-day windows scan by index
  rather than full table. No N+1 introduced; one query per load as before.
- Custom Range with both bounds is **narrower** than an open-ended window, so it
  is never slower than the equivalent rolling window.

## Mandatory artifacts
- **Impact Analysis:** Hunt/Audit/Network selectors now offer 1h→180d + Custom
  Range. The Audit selector, which silently did nothing before, now actually
  filters server-side — a latent bug fix.
- **Compatibility Report:** Additive only. New option values and optional
  `from`/`to` params; every endpoint preserves its prior default behavior when
  the new params are absent. No schema change.
- **Regression Risk:** Low. Three view edits + two additive backend filters,
  all bound-parameterized and tenant-scoped; all five files `php -l` clean.
- **Migration Notes:** None — no DB migration; relies on existing
  `(tenant_id, occurred_at)` indexes.
- **Rollback:** restore the `*.bak.tr` backups of `views/hunt.php`,
  `views/admin/audit.php`, `views/network.php`, `api/v1/admin.php`,
  `api/v1/assets.php`.
