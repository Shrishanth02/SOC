# Spectranox — Final Documentation Inventory

**Date:** 2026-06-15 · **Supersedes:** `DOCUMENTATION_INDEX.md` + `DOCUMENTATION_CONSOLIDATION.md` (removed).
**Standard:** evidence-only. This is the authoritative map of the documentation set
**after** the Phase 5/6 cleanup. Every count below was verified from source or the
live database — no estimates, no placeholders.

---

## 1. Verified platform metric totals (2026-06-15)

| Metric | Total | Source of truth (verification) |
|--------|-------|--------------------------------|
| **Modules** | **19 code dirs** / **26 documented surfaces** | `modules/` (19) · `docs/modules/*.docx` (26) |
| **Routes** | **183** | `config/routes.php` — GET 107, POST 67, DELETE 5, PATCH 2, PUT 2 |
| **Detections** | **423** (57 production, 366 shadow) | `detections` table (live DB) |
| **Sigma rules** | **41** builtin files | `data_detections/builtin/*.yml` (each has `title:`) |
| **YARA rules** | **8** | `yara_rules` table = 8; `data_detections/yara/builtin.yar` = 8 `rule` blocks |
| **Playbooks** | **4** builtin (6 DB rows incl. 2 `__approval_smoke__` test artifacts) | `data_playbooks/builtin/` · `playbooks` table |
| **Hunt packs** | **9** | `data_hunts/builtin/*.json` · `saved_hunts` table = 9 |
| **Tests** | **151 passed / 0 failed / 609 assertions** | `php tests/run.php` (33 test files) |
| **Migrations** | **19** | `migrations/*.sql` = `schema_migrations` applied |
| **Tables** | **49 application + `schema_migrations` = 50** | `schema.sql` (25) + `migrations/` (24) distinct; live `information_schema` = 50 |

*Supporting figures:* IOCs loaded **289,574**; intel feeds **4**; tenants **2**.

---

## 2. Active documentation (canonical — keep)

### 2.1 Top-level (root)

| File | Purpose |
|------|---------|
| `README.md` | Product front door (links updated to module guides + this inventory). |
| `CHANGELOG.md` | Roadmap-wide change log. |
| `PROJECT_STATE.md` | Living execution state. |
| `ROADMAP_STATUS.md` | Roadmap completion tracker. |
| `FINAL_PROJECT_REPORT.md` | Project-level final report. |
| `DATABASE_MIGRATION_SUMMARY.md` | Additive-migration summary. |
| `migrations/README.md` | Migration runner notes. |
| `deploy/opensearch/README.md` | Optional OpenSearch provisioning. |

### 2.2 `docs/` — reference & current reports (23 `.md`)

| File | Purpose |
|------|---------|
| `API.md` | API reference (`/api/v1`). |
| `INSTALL.md` | Installation guide. |
| `UPGRADING.md` | Upgrade / compatibility guide. |
| `HOSTINGER.md` | Hostinger deployment guide (Hostinger Business runbook merged in — see archive). |
| `CLIENT-INTEGRATION.md` | Wiring a client site to the SOC. |
| `WEB_SENSOR_ANALYSIS.md` | Web sensor architecture/analysis. |
| `GAP_ANALYSIS.md` | Capability gap analysis. |
| `COMPETITOR_ANALYSIS.md` | Competitive positioning. |
| `GIT_SECURITY_REVIEW.md` | Git secret-exposure review (open item F-SEC-01). |
| `CAPABILITY_MATRIX.md` | Verified capability matrix. |
| `FEATURE_INVENTORY.md` | Verified feature inventory. |
| `DETECTION_COVERAGE_MATRIX.md` | Detection coverage matrix. |
| `SECURITY_COVERAGE_REPORT.md` | Security detection coverage. |
| `CODE_QUALITY_REPORT.md` | Verified code-quality review. |
| `SECURITY_REVIEW_FINAL.md` | Final security review (older audits merged in — see archive). |
| `PERFORMANCE_REVIEW_FINAL.md` | Final performance review. |
| `DEPLOYMENT_READINESS_SCORE.md` | Readiness scoring. |
| `PRODUCTION_DEPLOYMENT_CHECKLIST.md` | Go-live checklist. |
| `PRODUCTION_READINESS_REPORT.md` | Production readiness (updated Phase 6 with verified totals). |
| `VERIFICATION_EVIDENCE.md` | Phase 1 DoS evidence. |
| `DOS_ASSESSMENT_REPORT.md` | **Phase 6** — DoS/DDoS assessment. |
| `SECURITY_FINDINGS_REPORT.md` | **Phase 6** — consolidated security findings. |
| `DOCUMENTATION_CLEANUP_REPORT.md` | Phase 5 cleanup classification. |
| `FINAL_DOCUMENTATION_INVENTORY.md` | **This document.** |

### 2.3 Word deliverables (`.docx`)

| File | Purpose |
|------|---------|
| `docs/SOC_ANALYST_RUNBOOK.docx` | Phase 3 — 13-phase alert-to-incident runbook. |
| `docs/ARCHITECTURE_REFERENCE_GUIDE.docx` | **Phase 6** — architecture, components, data flow. |
| `docs/OPERATIONAL_PROCEDURES_GUIDE.docx` | **Phase 6** — run-the-platform SOPs. |
| `docs/modules/01..26_Spectranox_*.docx` | Phase 4 — 26 per-module guides (13 sections each). |

### 2.4 Generators (`docs/build/`)

| File | Purpose |
|------|---------|
| `ooxml_lib.php` | Reusable pure-PHP OOXML (.docx) engine. |
| `build_runbook.php` | Builds the SOC Analyst Runbook. |
| `build_module_docs.php` + `modules_data_*.php` | Builds the 26 module guides. |
| `build_phase6_docx.php` | Builds the architecture + operations guides. |

---

## 3. Archived documentation (`docs/archive/` — preserved, not canonical)

41 historical files were moved here (full content retained). Mapping to the current
canonical source:

### 3.1 Per-task design notes → superseded by module guides in `docs/modules/`

| Archived file | Superseded by |
|---------------|---------------|
| `SECURITY-AUTH.md` | Users / RBAC / AI Security guides |
| `DETECTION-ENGINE.md` | Detections guide |
| `CORRELATION-ENGINE.md` | Correlation guide |
| `UEBA.md` | UEBA guide |
| `DATA-LAKE.md` (+ `DATALAKE_REVIEW.md`) | Data Lake guide |
| `ENDPOINT-AGENT.md` (+ `ENDPOINT_REVIEW.md`) | Endpoint Security guide |
| `THREAT-INTEL.md` | Threat Intelligence guide |
| `THREAT-HUNTING.md` | Threat Hunting guide |
| `SOAR.md` | SOAR / Playbooks guides |
| `CASE-MANAGEMENT.md` | Cases / Incidents guides |
| `ASSET-ASM.md` (+ `ATTACK_SURFACE_GUIDE.md`) | Attack Surface Management guide |
| `DASHBOARDS.md` | Dashboard guide |
| `MSSP.md` | Clients guide |
| `INTEGRATIONS.md` | Integrations / Cloud Security guides |
| `SECURITY-HARDENING.md` | Security Findings report + Platform Administration guide |
| `PERFORMANCE-SCALE.md` | `PERFORMANCE_REVIEW_FINAL.md` |
| `COMPLIANCE.md` | Compliance guide |
| `BRANDING_UPDATE.md`, `TIME_RANGE_STANDARDIZATION.md`, `ALERT_ACTION_AUDIT.md` | One-off change records (no successor) |
| `PRODUCT_WALKTHROUGH.md` | The 26 module guides |
| `SPECTRANOX_ROADMAP.md` | `ROADMAP_STATUS.md` |

### 3.2 Point-in-time reviews / incident & error reports (historical)

`CRON_VERIFICATION_REPORT.md`, `OPERATIONAL_STATUS.md`, `PLATFORM_HEALTH_REVIEW.md`,
`SOC_QUALITY_REVIEW.md`, `NOISE_REDUCTION_REPORT.md`, `THREAT_MAP_AUDIT.md`,
`FINAL_UX_AUDIT.md`, `ALERT_STATUS_ERROR_REPORT.md`, `PLAYBOOK_TENANT_ERROR_REPORT.md`,
`ALERT_DETECTION_VERIFICATION.md`, `ENTERPRISE_READINESS_REPORT.md`,
`FINAL_TRANSFORMATION_REPORT.md`, `SECURITY_AUDIT_FINAL.md`, `SECURITY_TEST_REPORT.md`,
`DEPLOYMENT_TEST_PLAN.md`, `deploy_hostinger-business.md`.

> Open operational items referenced by some archived reports remain tracked in
> `SECURITY_FINDINGS_REPORT.md` (cron scheduling, secret rotation, orphan playbooks).

---

## 4. Removed (replaced; content preserved elsewhere)

| Removed | Replaced by |
|---------|-------------|
| `docs/DOCUMENTATION_INDEX.md` | This inventory. |
| `docs/DOCUMENTATION_CONSOLIDATION.md` | This inventory. |
| `./-files  findstr FINAL_PROJECT_REPORT` | Stray non-`.md` junk file (accidental shell redirect). |

---

## 5. Out of scope

`./.claude/worktrees/keen-mccarthy-fb96e9/**` — a stale Claude **git worktree** (a
separate checkout containing 40 older `.md` copies). Not part of the live project
documentation; left untouched. If no longer needed, remove via worktree tooling.

---

## 6. Net result

- `docs/` active `.md`: **60+ → 24** (this inventory included).
- Historical preserved under `docs/archive/`: **41** files (+ archive README).
- Removed: **2** redundant index files + **1** junk file.
- Word deliverables: **29** (`.docx`) — 26 module guides + runbook + architecture + operations.
- **No information lost**: every removed/merged file's content is either preserved in
  `docs/archive/` or captured in a current canonical document mapped above.
