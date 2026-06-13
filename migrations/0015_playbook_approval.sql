-- =====================================================================
-- Migration 0015 — Task 10 (SOAR): human approval gates for destructive
-- playbook steps. A step with `requires_approval: true` pauses the run until
-- an authorized analyst approves; this adds the run state to support it.
-- =====================================================================
-- Additive only — extends the status ENUM and adds 4 NULLable columns on
-- playbook_runs. Backward-compatible: existing playbooks (no requires_approval)
-- run exactly as before.
--
-- ROLLBACK:
--   ALTER TABLE playbook_runs
--     DROP COLUMN approval_state, DROP COLUMN awaiting_step,
--     DROP COLUMN approved_by, DROP COLUMN approved_at,
--     MODIFY status ENUM('queued','running','succeeded','failed','cancelled') NOT NULL DEFAULT 'queued';
-- =====================================================================

ALTER TABLE playbook_runs
  MODIFY status ENUM('queued','running','succeeded','failed','cancelled','awaiting_approval') NOT NULL DEFAULT 'queued';

ALTER TABLE playbook_runs
  ADD COLUMN approval_state ENUM('none','pending','approved','denied') NOT NULL DEFAULT 'none' AFTER status,
  ADD COLUMN awaiting_step  VARCHAR(64)  NULL AFTER approval_state,
  ADD COLUMN approved_by    CHAR(26)     NULL AFTER awaiting_step,
  ADD COLUMN approved_at    DATETIME(3)  NULL AFTER approved_by;
