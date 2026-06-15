# Spectranox — Documentation Cleanup Report (Phase 5)

**Date:** 2026-06-15
**Scope:** every Markdown (`.md`) file in the live project tree.
**Standard:** analysis only. **Nothing has been removed, merged, or moved.** All
destructive/merge actions are listed as *recommendations* and will be executed
**only after explicit approval**, preserving 100% of information.

---

## 1. Method

- Enumerated all `.md` files: `find . -name '*.md'` → **111 files**.
- **40** of those live under `./.claude/worktrees/keen-mccarthy-fb96e9/` — a stale
  Claude git **worktree** (a second checkout), not the live project. These are
  **out of scope** for documentation cleanup (see §7).
- **71 files are in scope** (root + `docs/` + `deploy/` + `migrations/`).
- Each file was classified by reading its title and lead content, and cross-checking
  overlap against (a) the Phase 4 module guides in `docs/modules/*.docx`, (b) the
  recent verified reports, and (c) other docs covering the same topic.

## 2. Classification key

| Status | Meaning |
|--------|---------|
| **KEEP** | Canonical / current / still authoritative. No change. |
| **MERGE** | Content overlaps another doc; fold into a canonical target, then archive the source. |
| **ARCHIVE** | Historical (build-time design note, or point-in-time review/incident). Move to `docs/archive/` — preserved, not deleted. |
| **REMOVE** | Function fully replaced by another doc. Remove **only after** its information is merged into the replacement. |

## 3. Summary counts

| Status | Count |
|--------|-------|
| KEEP | 27 |
| MERGE | 12 |
| ARCHIVE | 30 |
| REMOVE (after merge) | 2 |
| **In-scope total** | **71** |
| Out-of-scope (worktree copies) | 40 |

> Note: a MERGE source is also archived after its content is folded in, so the
> "where it ends up" is given per row. Net effect after approval: a lean canonical
> set in `docs/` + module guides in `docs/modules/`, with everything else preserved
> under `docs/archive/`.

---

## 4. KEEP — canonical & current (27)

### 4.1 Living project / reference docs (15)

| File | Purpose | Status | Recommendation | Dependencies |
|------|---------|--------|----------------|--------------|
| `README.md` | Top-level product README. | KEEP | Keep as project front door; update doc links after cleanup. | Links to many `docs/*`. |
| `CHANGELOG.md` | Roadmap-wide change log. | KEEP | Keep; continue appending. | Mirrors `ROADMAP_STATUS.md`. |
| `PROJECT_STATE.md` | Living execution state. | KEEP | Keep as living state file. | Pairs with `ROADMAP_STATUS.md`. |
| `ROADMAP_STATUS.md` | Roadmap completion tracker. | KEEP | Keep; merge target for `SPECTRANOX_ROADMAP.md`. | Receives `docs/SPECTRANOX_ROADMAP.md`. |
| `docs/API.md` | API reference (`/api/v1`). | KEEP | Keep as canonical API doc. | Referenced by README, client docs. |
| `docs/INSTALL.md` | Installation guide. | KEEP | Keep. | Pairs with `UPGRADING.md`, `HOSTINGER.md`. |
| `docs/UPGRADING.md` | Upgrade/compat guide. | KEEP | Keep. | Pairs with `migrations/README.md`. |
| `docs/HOSTINGER.md` | Hostinger deployment guide. | KEEP | Keep as canonical deploy guide; **merge** `deploy/hostinger-business.md` in. | Absorbs `deploy/hostinger-business.md`. |
| `docs/CLIENT-INTEGRATION.md` | Wiring a client site to the SOC. | KEEP | Keep. | Pairs with `WEB_SENSOR_ANALYSIS.md`, `API.md`. |
| `docs/WEB_SENSOR_ANALYSIS.md` | Web sensor architecture/analysis. | KEEP | Keep as sensor reference. | Pairs with `CLIENT-INTEGRATION.md`. |
| `migrations/README.md` | Migration runner notes. | KEEP | Keep. | Pairs with `DATABASE_MIGRATION_SUMMARY.md`. |
| `deploy/opensearch/README.md` | OpenSearch provisioning (optional). | KEEP | Keep. | Referenced by Data Lake docs. |
| `DATABASE_MIGRATION_SUMMARY.md` | Additive-migration summary (Tasks 1–5). | KEEP | Keep as schema-change reference. | Pairs with `migrations/README.md`. |
| `docs/GAP_ANALYSIS.md` | Comprehensive capability gap analysis. | KEEP | Keep as strategic reference (largest analysis doc). | Cross-refs roadmap. |
| `docs/COMPETITOR_ANALYSIS.md` | Competitive positioning. | KEEP | Keep as strategic reference. | Cross-refs `GAP_ANALYSIS.md`. |

### 4.2 Current verified reports (recent, evidence-based) (12)

| File | Purpose | Status | Recommendation | Dependencies |
|------|---------|--------|----------------|--------------|
| `docs/CAPABILITY_MATRIX.md` | Verified capability matrix (06-13). | KEEP | Keep (current verification artifact). | Phase 1/2 evidence set. |
| `docs/DETECTION_COVERAGE_MATRIX.md` | Detection coverage (verified 06-13). | KEEP | Keep. | Pairs with `SECURITY_COVERAGE_REPORT.md`. |
| `docs/FEATURE_INVENTORY.md` | Verified feature inventory (06-13). | KEEP | Keep. | Basis for module guides. |
| `docs/CODE_QUALITY_REPORT.md` | Verified code-quality review (06-13). | KEEP | Keep. | Final review set. |
| `docs/SECURITY_REVIEW_FINAL.md` | Final security review (06-13). | KEEP | Keep; **merge** older security audits in. | Absorbs `SECURITY_AUDIT_FINAL.md`, `SECURITY_TEST_REPORT.md`. |
| `docs/PERFORMANCE_REVIEW_FINAL.md` | Final performance review (06-13). | KEEP | Keep. | Supersedes `PERFORMANCE-SCALE.md` (design). |
| `docs/DEPLOYMENT_READINESS_SCORE.md` | Readiness scoring (06-13). | KEEP | Keep. | Pairs with readiness reports. |
| `docs/PRODUCTION_DEPLOYMENT_CHECKLIST.md` | Production go-live checklist (06-13). | KEEP | Keep. | Pairs with `HOSTINGER.md`. |
| `docs/PRODUCTION_READINESS_REPORT.md` | Phase 2 readiness report (06-15). | KEEP | Keep; **merge** `ENTERPRISE_READINESS_REPORT.md` in. | Absorbs `ENTERPRISE_READINESS_REPORT.md`. |
| `docs/VERIFICATION_EVIDENCE.md` | Phase 1 DoS evidence (06-15). | KEEP | Keep. | Phase 1 deliverable. |
| `docs/SECURITY_COVERAGE_REPORT.md` | Security detection coverage (06-13). | KEEP | Keep. | Pairs with `DETECTION_COVERAGE_MATRIX.md`. |
| `FINAL_PROJECT_REPORT.md` | Project-level final report. | KEEP | Keep; **merge** `FINAL_TRANSFORMATION_REPORT.md` in. | Absorbs `docs/FINAL_TRANSFORMATION_REPORT.md`. |

---

## 5. MERGE — overlapping content to consolidate (12)

| File | Purpose | Status | Recommendation (target) | Dependencies |
|------|---------|--------|--------------------------|--------------|
| `deploy/hostinger-business.md` | Hostinger Business runbook. | MERGE | Fold into `docs/HOSTINGER.md`; archive source. | Overlaps `HOSTINGER.md`. |
| `docs/SPECTRANOX_ROADMAP.md` | Competitive review + build roadmap. | MERGE | Fold unique parts into `ROADMAP_STATUS.md`; archive source. | Overlaps `ROADMAP_STATUS.md`, `GAP_ANALYSIS.md`. |
| `docs/DATALAKE_REVIEW.md` | Data Lake review (Task 8). | MERGE | Fold into `docs/DATA-LAKE.md`, then archive combined. | Overlaps `DATA-LAKE.md`. |
| `docs/ATTACK_SURFACE_GUIDE.md` | ASM review (Task 9). | MERGE | Fold into `docs/ASSET-ASM.md`, then archive combined. | Overlaps `ASSET-ASM.md`. |
| `docs/ENDPOINT_REVIEW.md` | EDR review (Task 7). | MERGE | Fold into `docs/ENDPOINT-AGENT.md`, then archive combined. | Overlaps `ENDPOINT-AGENT.md`. |
| `docs/ENTERPRISE_READINESS_REPORT.md` | Enterprise readiness (06-13). | MERGE | Fold into `docs/PRODUCTION_READINESS_REPORT.md`; archive source. | Overlaps readiness reports. |
| `docs/FINAL_TRANSFORMATION_REPORT.md` | Transformation summary. | MERGE | Fold into `FINAL_PROJECT_REPORT.md`; archive source. | Overlaps `FINAL_PROJECT_REPORT.md`. |
| `docs/SECURITY_AUDIT_FINAL.md` | Security audit (06-11). | MERGE | Fold into `docs/SECURITY_REVIEW_FINAL.md`; archive source. | Superseded by 06-13 review. |
| `docs/SECURITY_TEST_REPORT.md` | Security test results (06-12). | MERGE | Fold into `docs/SECURITY_REVIEW_FINAL.md`; archive source. | Superseded by 06-13 review. |
| `docs/PRODUCT_WALKTHROUGH.md` | Module-by-module walkthrough (Task 11). | MERGE | Superseded by Phase 4 module guides; fold any unique tips, then archive. | Overlaps `docs/modules/*.docx`. |
| `docs/DOCUMENTATION_INDEX.md` | Index of all docs. | MERGE | Fold into new `FINAL_DOCUMENTATION_INVENTORY.md`, then **REMOVE**. | Replaced by inventory. |
| `docs/DOCUMENTATION_CONSOLIDATION.md` | Doc consolidation map (Task 1). | MERGE | Fold into new `FINAL_DOCUMENTATION_INVENTORY.md`, then **REMOVE**. | Replaced by inventory. |

---

## 6. ARCHIVE — historical, preserve in `docs/archive/` (30)

### 6.1 Per-task feature/design notes — superseded as *usage* docs by Phase 4 module guides (19)

| File | Purpose | Status | Recommendation | Dependencies |
|------|---------|--------|----------------|--------------|
| `docs/SECURITY-AUTH.md` | Auth/session hardening design (Task 1). | ARCHIVE | Move to `docs/archive/`. | Usage now in module guides. |
| `docs/DETECTION-ENGINE.md` | Detection engine design (Task 2). | ARCHIVE | Move to `docs/archive/`. | Superseded by Detections guide. |
| `docs/BRANDING_UPDATE.md` | Tagline rebrand note (Task 2). | ARCHIVE | Move to `docs/archive/`. | One-off change record. |
| `docs/CORRELATION-ENGINE.md` | Correlation design (Task 3). | ARCHIVE | Move to `docs/archive/`. | Superseded by Correlation guide. |
| `docs/TIME_RANGE_STANDARDIZATION.md` | Time-range UX change (Task 3). | ARCHIVE | Move to `docs/archive/`. | One-off change record. |
| `docs/UEBA.md` | UEBA 2.0 design (Task 4). | ARCHIVE | Move to `docs/archive/`. | Superseded by UEBA guide. |
| `docs/ALERT_ACTION_AUDIT.md` | Alert-actions audit (Task 4). | ARCHIVE | Move to `docs/archive/`. | Point-in-time. |
| `docs/DATA-LAKE.md` | Data Lake design (Task 5). | ARCHIVE | Receive `DATALAKE_REVIEW.md`, then archive. | Superseded by Data Lake guide. |
| `docs/ENDPOINT-AGENT.md` | Endpoint agent design (Task 6). | ARCHIVE | Receive `ENDPOINT_REVIEW.md`, then archive. | Superseded by Endpoint guide. |
| `docs/THREAT-INTEL.md` | TIP design (Task 7). | ARCHIVE | Move to `docs/archive/`. | Superseded by Threat Intel guide. |
| `docs/THREAT-HUNTING.md` | Hunting design (Task 8). | ARCHIVE | Move to `docs/archive/`. | Superseded by Threat Hunting guide. |
| `docs/SOAR.md` | SOAR design (Task 9). | ARCHIVE | Move to `docs/archive/`. | Superseded by SOAR/Playbooks guides. |
| `docs/CASE-MANAGEMENT.md` | Case workflow design (Task 10). | ARCHIVE | Move to `docs/archive/`. | Superseded by Cases guide. |
| `docs/ASSET-ASM.md` | ASM design (Task 11). | ARCHIVE | Receive `ATTACK_SURFACE_GUIDE.md`, then archive. | Superseded by ASM guide. |
| `docs/DASHBOARDS.md` | Dashboards design (Task 13). | ARCHIVE | Move to `docs/archive/`. | Superseded by Dashboard guide. |
| `docs/MSSP.md` | MSSP design (Task 14). | ARCHIVE | Move to `docs/archive/`. | Superseded by Clients guide. |
| `docs/INTEGRATIONS.md` | Integrations design (Task 15). | ARCHIVE | Move to `docs/archive/`. | Superseded by Integrations guide. |
| `docs/SECURITY-HARDENING.md` | Hardening design (Task 16). | ARCHIVE | Move to `docs/archive/`. | Cross-ref `SECURITY_REVIEW_FINAL.md`. |
| `docs/PERFORMANCE-SCALE.md` | Perf/scale design (Task 17). | ARCHIVE | Move to `docs/archive/`. | Superseded by `PERFORMANCE_REVIEW_FINAL.md`. |

> `docs/COMPLIANCE.md` (Task 18 design) is also a per-task note → **ARCHIVE** (same rationale; superseded by the Compliance module guide).

### 6.2 Point-in-time reviews, audits & incident/error reports (11)

| File | Purpose | Status | Recommendation | Dependencies |
|------|---------|--------|----------------|--------------|
| `docs/COMPLIANCE.md` | Compliance engine design (Task 18). | ARCHIVE | Move to `docs/archive/`. | Superseded by Compliance guide. |
| `docs/CRON_VERIFICATION_REPORT.md` | Cron-not-firing finding (06-12). | ARCHIVE | Move to `docs/archive/`; **open item** (worker cron). | Cross-ref `OPERATIONAL_STATUS.md`. |
| `docs/OPERATIONAL_STATUS.md` | Cron/worker status (06-12). | ARCHIVE | Move to `docs/archive/`; **open item**. | Cross-ref `CRON_VERIFICATION_REPORT.md`. |
| `docs/PLATFORM_HEALTH_REVIEW.md` | Live DB health snapshot (06-12). | ARCHIVE | Move to `docs/archive/`. | Point-in-time. |
| `docs/SOC_QUALITY_REVIEW.md` | Early SOC quality review (06-11). | ARCHIVE | Move to `docs/archive/`. | Superseded by final reviews. |
| `docs/NOISE_REDUCTION_REPORT.md` | Detection tuning record (06-11). | ARCHIVE | Move to `docs/archive/`. | Cross-ref detection content. |
| `docs/THREAT_MAP_AUDIT.md` | Threat-map audit (06-11). | ARCHIVE | Move to `docs/archive/`. | Point-in-time. |
| `docs/FINAL_UX_AUDIT.md` | UX audit (Task 10). | ARCHIVE | Move to `docs/archive/`. | Point-in-time. |
| `docs/ALERT_STATUS_ERROR_REPORT.md` | Fixed bug: status truncation. | ARCHIVE | Move to `docs/archive/`. | Resolved; keep for history. |
| `docs/PLAYBOOK_TENANT_ERROR_REPORT.md` | Fixed bug: playbook tenant FK. | ARCHIVE | Move to `docs/archive/`. | Resolved; keep for history. |
| `docs/ALERT_DETECTION_VERIFICATION.md` | Alert/detection verification (06-12). | ARCHIVE | Move to `docs/archive/`. | Superseded by `VERIFICATION_EVIDENCE.md`. |

> `DEPLOYMENT_TEST_PLAN.md` (root, Tasks 1–5 test plan) is also point-in-time → **ARCHIVE** to `docs/archive/` (kept for history; superseded by current checklists).

---

## 7. Out of scope (not part of this cleanup)

| Item | Note | Recommendation |
|------|------|----------------|
| `./.claude/worktrees/keen-mccarthy-fb96e9/**` (40 `.md`) | Stale Claude **git worktree** (a second checkout from 06-11). Duplicates of older root/`docs` files. | Do **not** edit. If the worktree is no longer needed, remove it with the worktree tooling (separate from doc cleanup), not by deleting files. |
| `./-files  findstr FINAL_PROJECT_REPORT` | **Stray non-`.md` junk file** (a mistyped shell redirect left a file with this literal name; 1.4 KB). | Recommend deletion (it is accidental), but flagged here for visibility — **not** auto-removed. |

---

## 8. Proposed post-approval plan (no action taken yet)

If you approve, the execution order will be:

1. **Create `docs/archive/`** (and a short `docs/archive/README.md` explaining it holds historical build notes and point-in-time reports).
2. **MERGE** each source into its canonical target (§5), preserving all unique content; add a provenance line ("merged from X on 2026-06-15") to each target.
3. **ARCHIVE** (move) the §6 files and the merged-away §5 sources into `docs/archive/` (git `mv`, so history follows).
4. **REMOVE** only `DOCUMENTATION_INDEX.md` and `DOCUMENTATION_CONSOLIDATION.md`, *after* their content is captured in the new inventory.
5. **Update references**: fix links in `README.md` and any doc that points at moved files.
6. **Generate `FINAL_DOCUMENTATION_INVENTORY.md`** — the authoritative post-cleanup index (canonical `docs/`, module guides in `docs/modules/`, and `docs/archive/`).

**Nothing in steps 1–6 will run until you approve.** No information is lost: MERGE
preserves content in the target, ARCHIVE preserves the file under `docs/archive/`,
and REMOVE applies only to two index files whose content is first folded into the
inventory.

---

## 9. Approval

Please confirm one of:

- **"Approve full plan"** — execute steps 1–6 above.
- **"Approve archive only"** — create `docs/archive/` and move §6 files, but do **not** merge or remove anything.
- **Custom** — tell me which statuses/files to change before I proceed.
