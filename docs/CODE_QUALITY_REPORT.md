# Spectranox — Code Quality Report (Verified 2026-06-13)

Method: static inspection of `modules/`, `core/`, `api/`, `views/`, `config/routes.php`, migrations + live DB.

## Summary
| Dimension | Finding |
|---|---|
| TODO/FIXME/HACK markers | **0** in modules/core/api |
| Parallel implementations | **None** — single `Detection\Engine`; single `Integrations\Normalizer`; scoring builds on UEBA/RiskEngine |
| Test suite | 151 passed / 0 failed / 603 assertions; 33 test files |
| `php -l` | clean across all changed modules |

## Duplicate code
- No duplicate detection/correlation/scoring engines. The audit-first rule was enforced every task: web/API/endpoint/cloud/AI detections all flow through the same Sigma+IOC+YARA+UEBA pipeline; cloud/identity/AI logs all normalize through one adapter framework; risk reuses `UEBA\EntityRisk`/`RiskEngine`/`TrustScore` rather than re-scoring.
- Minor intentional repetition: each `cloud_*`/`llm_*` Sigma YAML repeats boilerplate (title/tags/logsource) — this is data, not code, and is the established detection-content pattern.

## Dead code / unused
- **Views without routes:** only `404.php`, `500.php` — these are error pages included directly by the router, **not orphans** (expected).
- **Unused tables:** none identified; every table maps to an active module (see FEATURE_INVENTORY). `tenant_usage.storage_mb` column is defined but not yet populated (forward-looking, harmless).
- **Unused APIs/routes:** all 171 routes resolve to existing handlers; no orphaned route targets found.
- **Unused UI pages:** all non-error views are reachable via nav/routes.

## Technical debt (tracked, low)
1. **One production detection with blank `category`** — `linux_privesc_setuid` uses `logsource: product:linux` (no `category`). Cosmetic; matches correctly. Could add `category: process` for consistency.
2. **`tenant_usage.storage_mb`** metered column not yet written by ingestion (events/alerts/ai_cost are). Future metering hook.
3. **EntityRisk alert-pressure join** uses `alerts.entities LIKE '%key%'` (JSON substring) — structural on MySQL without generated columns; acceptable at current volume, worker-only, off hot path. Candidate for a generated-column index at scale.
4. **`acknowledged_by` on cases** — `acknowledged_at` present; a paired `acknowledged_by` column is not defined (minor; not referenced destructively). (`alerts.acknowledged_at` verified present.)

## Migrations
- 19 additive, guarded migrations with documented ROLLBACK; runner tolerates duplicate-column/key. Lesson captured: 0016 split a multi-column ADD into separate statements after 0015's combined ADD was skipped as a duplicate.

## Verdict
Codebase is clean, single-pipeline, well-tested, and free of parallel implementations or significant dead code.
Technical debt is minor and documented. No refactors required for production.
