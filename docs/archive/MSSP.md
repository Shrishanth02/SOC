# MSSP Multi-Tenant Platform (Task 14)

Completes the MSSP feature set on top of the existing tenant isolation, per-
tenant data segregation, and per-tenant RBAC with **branding, quotas, and
billing**. Backward compatible — single-tenant deployments default to the
Spectranox brand and unlimited quotas.

## Per-tenant branding
`TenantManager::branding(tenantId)` returns `{product_name, primary_color,
logo_url}` (defaults applied). The app layout applies them live: page title,
sidebar product name + accent color (`--brand` CSS var), and logo. Set via
`POST /api/v1/mssp/branding`.

## Quotas + enforcement
`tenants.quotas` = `{max_events_day, max_users, max_assets, max_ai_usd_day}`
(0 = unlimited). `TenantManager::checkQuota` is a pure, unit-tested decision;
`enforce(tenantId, resource)` measures current usage and decides. The events
ingestion path enforces `events_day` (HTTP 429 `quota_exceeded` when exceeded)
and records usage. Set quotas via `POST /api/v1/mssp/quotas` (super_admin).

## Billing + usage metering
`tenants.billing_plan` + `tenants.billing` (`{customer_id, status, mrr,
currency}`). `tenant_usage` tracks per-day `events`, `alerts`, `ai_cost_usd`,
`storage_mb` — the basis for usage-based billing. `TenantManager::recordUsage`
is called on ingestion; `usage(tenantId, days)` returns the series. Set via
`POST /api/v1/mssp/billing`.

## API
| Method | Path | Purpose |
|--------|------|---------|
| GET | `/api/v1/mssp/overview[?tenant=]` | branding + quotas + billing + 30d usage |
| POST | `/api/v1/mssp/branding` | set branding |
| POST | `/api/v1/mssp/quotas` | set quotas (super_admin) |
| POST | `/api/v1/mssp/billing` | set billing plan/details (super_admin) |

super_admin may target any tenant with `?tenant=<id>`; a tenant_admin manages
their own. The MSSP rollup dashboard (Task 13, `/dashboards` → MSSP) shows
per-tenant alerts/cases/assets/risk.

## Migration
`0008_task14_mssp.sql` (additive): `tenants` columns (`branding`, `quotas`,
`billing_plan`, `billing`) + `tenant_usage` table.

## Tests
`php tests/run.php Task14Mssp` — quota check (unlimited/within/over) and
branding/quota defaults.
