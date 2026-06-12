# Documentation Consolidation (Task 1)

_Spectranox Security Operations · 2026-06-12_

A master map of the documentation set: the **canonical** docs (the living
reference) vs. **point-in-time audit/report** docs (archive candidates). This
**deletes nothing** — per instruction, it only organizes and identifies what
could later be moved to `docs/archive/`. Complements `DOCUMENTATION_INDEX.md`.

## Canonical reference set (keep at top level — the living docs)
| Doc | Scope | Canonical for |
|---|---|---|
| `README.md` | Project overview / quickstart | Entry point |
| `INSTALL.md` · `HOSTINGER.md` · `UPGRADING.md` | Deploy/ops | Installation & hosting |
| `API.md` · `INTEGRATIONS.md` · `CLIENT-INTEGRATION.md` | Interfaces | API & integrations |
| `DASHBOARDS.md` · `DETECTION-ENGINE.md` · `CORRELATION-ENGINE.md` · `UEBA.md` · `THREAT-HUNTING.md` · `THREAT-INTEL.md` · `SOAR.md` · `CASE-MANAGEMENT.md` · `ENDPOINT-AGENT.md` · `DATA-LAKE.md` · `ASSET-ASM.md` · `COMPLIANCE.md` · `MSSP.md` | Per-module reference | Each module |
| `SECURITY-AUTH.md` · `SECURITY-HARDENING.md` · `PERFORMANCE-SCALE.md` | Cross-cutting | Security & scale |
| **`PRODUCT_WALKTHROUGH.md`** | All-module narrative guide | **New master walkthrough (Task 11)** |
| `OPERATIONAL_STATUS.md` | Live ops/cron state | Operational truth (living) |
| `SPECTRANOX_ROADMAP.md` · `CHANGELOG.md` · `PROJECT_STATE.md` · `ROADMAP_STATUS.md` | Project state | Roadmap/changelog (living) |
| `DOCUMENTATION_INDEX.md` · `DOCUMENTATION_CONSOLIDATION.md` | Meta | Doc catalog/map |

## Point-in-time audit & report docs (archive candidates — keep, do not delete)
These captured a specific review/fix on a date. They remain valuable as an audit
trail but are **not living references** — candidates for a future `docs/archive/`.
| Doc | Date | Superseded/rolled into |
|---|---|---|
| `GIT_SECURITY_REVIEW.md` | 2026-06-12 | one-time git hygiene record |
| `ALERT_ACTION_AUDIT.md` | 2026-06-12 | folded into `PRODUCT_WALKTHROUGH.md` §4 |
| `BRANDING_UPDATE.md` | 2026-06-12 | branding note (stable) |
| `TIME_RANGE_STANDARDIZATION.md` | 2026-06-12 | feature record |
| `ENDPOINT_REVIEW.md` · `DATALAKE_REVIEW.md` · `ATTACK_SURFACE_GUIDE.md` | 2026-06-12 | summarized in walkthrough §12–14 |
| `PLATFORM_HEALTH_REVIEW.md` | 2026-06-12 | current health (living until cron added) |
| `FINAL_UX_AUDIT.md` | 2026-06-12 | UX snapshot |
| `NOISE_REDUCTION_REPORT.md` · `SOC_QUALITY_REVIEW.md` · `WEB_SENSOR_ANALYSIS.md` · `THREAT_MAP_AUDIT.md` · `SECURITY_AUDIT_FINAL.md` | 2026-06-11/12 | earlier review reports |
| `DATABASE_MIGRATION_SUMMARY.md` · `DEPLOYMENT_TEST_PLAN.md` · `FINAL_PROJECT_REPORT.md` (root) | various | milestone artifacts |

## Recommended consolidation actions (proposed — not executed)
1. **Create `docs/archive/`** and move the dated audit/report docs there once the
   owner approves (keeps the top level to living references). _No deletion._
2. **Cross-link** each module reference doc to its `PRODUCT_WALKTHROUGH.md`
   section so there is one narrative entry point. _Additive._
3. **Single source of operational truth:** keep `OPERATIONAL_STATUS.md` +
   `PLATFORM_HEALTH_REVIEW.md` as the only "is it working?" docs; other reports
   link to them rather than restating status.
4. **Index maintenance:** update `DOCUMENTATION_INDEX.md` whenever a doc is added
   (this session added 9 docs).

## What was NOT done (by instruction)
- **No `.md` file was deleted or moved.** All 47 markdown files remain in place.
- Archive is a *recommendation* pending owner approval.

## Mandatory artifacts
- **Impact Analysis:** gives the docs a clear canonical-vs-archive structure and
  a single master walkthrough, reducing duplication confusion.
- **Compatibility Report:** documentation only; nothing removed or renamed.
- **Regression Risk:** none.
- **Migration Notes:** none.
- **Rollback:** delete `docs/DOCUMENTATION_CONSOLIDATION.md`.
