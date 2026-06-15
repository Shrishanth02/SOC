# Compliance & Governance (Task 18)

A compliance reporting engine that maps five frameworks — ISO 27001, SOC 2,
PCI DSS, HIPAA, NIST CSF — to Spectranox capabilities and auto-assesses each
control against live platform state. Builds on the existing signed audit chain,
evidence store, and report generator.

## Control mappings
`Modules\Compliance\Frameworks` is a static map: each framework → representative
controls → the `signal` that satisfies it. Signals include `mfa`, `rbac`,
`encryption`, `audit_chain`, `logging`, `detection`, `retention`, `vuln_mgmt`,
`ioc`, and `incident_mgmt`.

## Reporting engine
`Modules\Compliance\ReportEngine` evaluates each signal once per tenant from
live data:

| Signal | Assessed from |
|--------|---------------|
| mfa | % of active users with MFA (≥90% = met) |
| rbac | capability model enforced (`Auth::CAPABILITIES`) |
| encryption | `APP_KEY` set → AES-256-GCM at rest + Argon2id + TLS |
| audit_chain | `Audit::verifyChain()` integrity |
| logging | audit record count |
| detection | production detection rule count |
| retention | `RETENTION_AUDIT` configured |
| vuln_mgmt | tracked vulnerabilities (Task 11) |
| ioc | active IOC count |
| incident_mgmt | cases (lifecycle + SLA) |

Each control gets a status (`met` / `partial` / `gap`); coverage % =
weighted mean (met=1, partial=0.5, gap=0). Both `weight()` and `coverage()`
are pure and unit-tested.

## API
| Method | Path | Purpose |
|--------|------|---------|
| GET | `/api/v1/compliance/frameworks` | frameworks + control counts |
| GET | `/api/v1/compliance/report?framework=ISO 27001` | per-control status + coverage |
| GET | `/api/v1/compliance/summary` | coverage across all frameworks |

UI: `/compliance` renders live per-framework scorecards and a per-control
drill-down (replacing the previous static placeholder). Evidence exports use the
existing report generator.

## Tests
`php tests/run.php Task18Compliance` — framework mappings (every control has a
signal) and coverage scoring (met/partial/gap weighting).
