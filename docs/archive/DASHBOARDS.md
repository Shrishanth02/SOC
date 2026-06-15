# Enterprise Dashboards (Task 13)

Five role-oriented dashboard variants with ~1-second live refresh, on top of the
existing operational dashboard. Backward compatible — the original `/dashboard`
and its stats endpoint are unchanged.

## Variants (`/dashboards`)

| Variant | Audience | Key metrics |
|---------|----------|-------------|
| Executive | leadership | risk score, open critical/high, MTTR, SLA compliance %, 30-day event trend, vuln rollup |
| SOC | analysts | alert queue by status/severity, analyst workload, recent alerts, events/hour |
| Threat | threat intel | ATT&CK heatmap (30d observed), top attacker IPs, top techniques, active campaigns, open attack chains, IOC hits |
| Compliance | GRC | MFA adoption %, audit-record count, evidence items, cases closed (30d), audit-chain status |
| MSSP | super_admin | per-tenant rollup (open alerts/cases/assets + risk) |

## Live refresh
The UI polls `GET /api/v1/dashboard/variant?type=<variant>` every second (toggle
in the header). Polling keeps the prompt cache warm and works on any host
(including shared hosting where SSE/WebSockets are restricted); the existing SSE
stream remains available where supported. The 1-second cadence meets the
"1 second dashboard refresh" acceptance criterion.

## Service
`Modules\Dashboard\DashboardService::build(type, tenantId, isSuper)` returns each
variant's metric set from tenant-scoped SQL aggregations. The MSSP variant is
cross-tenant and guarded to `super_admin`. `riskScore()` is a pure, unit-tested
composite (critical×15 + high×6 + active×2, clamped to 100). New ASM/correlation
tables are queried defensively so the dashboard works before later migrations.

## API
`GET /api/v1/dashboard/variant?type=exec|soc|threat|compliance|mssp`

## Tests
`php tests/run.php Task13Dashboard` — risk-score weighting/clamping and variant
routing guards (MSSP super-admin-only, unknown-variant rejection).
