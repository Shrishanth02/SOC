# Documentation Index

_Spectranox SOC · 2026-06-12 · complete inventory of all `.md` files_

**Nothing is deleted.** This index categorizes every document and flags
**archive candidates** (point-in-time reports that could later move to
`docs/reports/`). Archiving is a suggestion only — no file is removed or moved
without explicit instruction.

## 1. Core Documentation
| File | Purpose | Living? |
|---|---|---|
| `README.md` | Project overview, features, install, API, deployment | Living |
| `CHANGELOG.md` | Chronological change record | Living |
| `PROJECT_STATE.md` | Current execution state | Living |
| `ROADMAP_STATUS.md` | Per-task completion vs `tasks.txt` | Living |
| `docs/SPECTRANOX_ROADMAP.md` | Competitive roadmap / gap analysis | Living |
| `migrations/README.md` | Migration runner usage + index | Living |

## 2. User Documentation (analysts)
| File | Purpose |
|---|---|
| `docs/DASHBOARDS.md` | Dashboards usage |
| `docs/CASE-MANAGEMENT.md` | Case lifecycle / evidence / SLA |
| `docs/THREAT-HUNTING.md` | Hunting queries / workflow |
| `docs/THREAT-INTEL.md` | IOC enrichment / feeds usage |

## 3. Admin Documentation
| File | Purpose |
|---|---|
| `docs/INSTALL.md` | Installation |
| `docs/HOSTINGER.md` · `deploy/hostinger-business.md` | Shared-hosting deploy |
| `docs/UPGRADING.md` | Backup → migrate → verify → rollback |
| `docs/MSSP.md` | Multi-tenant operations |
| `docs/CLIENT-INTEGRATION.md` | Onboarding a client + sensor |
| `docs/SECURITY-HARDENING.md` · `docs/SECURITY-AUTH.md` | Security configuration |

## 4. Technical Documentation
| File | Purpose |
|---|---|
| `docs/API.md` | REST API reference |
| `docs/DETECTION-ENGINE.md` | Sigma engine internals |
| `docs/CORRELATION-ENGINE.md` | Multi-stage correlation |
| `docs/UEBA.md` | Behavioral analytics / ML |
| `docs/SOAR.md` | Playbooks / automation |
| `docs/ENDPOINT-AGENT.md` | Agent telemetry |
| `docs/DATA-LAKE.md` | Storage (MySQL / OpenSearch) |
| `docs/ASSET-ASM.md` | Attack-surface management |
| `docs/INTEGRATIONS.md` | Connector framework |
| `docs/PERFORMANCE-SCALE.md` | Queue / scaling |
| `docs/COMPLIANCE.md` | Framework mappings |
| `DATABASE_MIGRATION_SUMMARY.md` | Schema migration summary |
| `DEPLOYMENT_TEST_PLAN.md` | Deployment test plan |

## 5. Audit Reports (point-in-time) — **archive candidates**
| File | Date | Suggested action |
|---|---|---|
| `docs/SECURITY_AUDIT_FINAL.md` | 2026-06-11 | keep; archive after next audit supersedes it |
| `docs/THREAT_MAP_AUDIT.md` | 2026-06-11 | archive (fix applied; informational) |
| `docs/WEB_SENSOR_ANALYSIS.md` | 2026-06-11 | keep (reference) |
| `docs/SOC_QUALITY_REVIEW.md` | 2026-06-11 | keep until P0–P3 actions closed |
| `docs/NOISE_REDUCTION_REPORT.md` | 2026-06-11 | archive after tuning validated |
| `docs/GIT_SECURITY_REVIEW.md` | 2026-06-12 | archive after history/secret follow-up |
| `docs/ALERT_ACTION_AUDIT.md` | 2026-06-12 | archive after verification cycle |
| `docs/PLATFORM_HEALTH_REVIEW.md` | 2026-06-12 | keep until issues resolved |
| `FINAL_PROJECT_REPORT.md` | 2026-06-11 | archive (roadmap snapshot) |

## 6. Temporary / Living-Operational Reports
| File | Purpose | Note |
|---|---|---|
| `docs/OPERATIONAL_STATUS.md` | Cron/worker health | **Living** — re-verified per ops cycle, not archived |
| `docs/DOCUMENTATION_INDEX.md` | This index | Living |
| `docs/BRANDING_UPDATE.md` | Branding change record | Archive candidate after rollout |
| `docs/TIME_RANGE_STANDARDIZATION.md` | Time-range change record | Archive candidate after rollout |
| `docs/FINAL_UX_AUDIT.md` | UX audit | Archive candidate after fixes |
| `docs/PRODUCT_WALKTHROUGH.md` | Full module walkthrough | **Living** (user-facing) |

## Recommended (NOT executed)
- Create `docs/reports/` and move the **archive candidates** there to keep the
  top-level `docs/` focused on living reference docs. **No file removed.**
- Keep all "Living" docs in place.

> Per instruction: **no `.md` file is deleted or moved.** This index only
> classifies them and proposes future archiving.
