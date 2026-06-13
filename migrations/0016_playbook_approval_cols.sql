-- =====================================================================
-- Migration 0016 — Task 10 (SOAR): complete the approval-gate columns.
-- The playbook_runs table already carried approval_state / approved_by from
-- earlier scaffolding (approval_state ENUM uses 'rejected'). 0015's combined
-- ADD was skipped as a duplicate, so awaiting_step / approved_at are still
-- missing. Add them as SEPARATE statements so neither blocks the other.
-- =====================================================================
-- Additive only — two NULLable columns on playbook_runs.
--
-- ROLLBACK:
--   ALTER TABLE playbook_runs DROP COLUMN awaiting_step, DROP COLUMN approved_at;
-- =====================================================================

ALTER TABLE playbook_runs ADD COLUMN awaiting_step VARCHAR(64) NULL AFTER approval_state;
ALTER TABLE playbook_runs ADD COLUMN approved_at   DATETIME(3) NULL AFTER approved_by;
