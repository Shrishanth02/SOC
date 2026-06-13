-- =====================================================================
-- Migration 0019 — Task 18 (Performance & Scale): hot-path indexes.
-- Adds composite indexes (all trailing columns on existing tenant-scoped
-- patterns) that back the queries added across this upgrade — TrustScore /
-- RiskEngine login lookups, KillChain tactic correlation, technique hunts,
-- UEBA category baselines, and severity/time dashboard aggregations.
-- =====================================================================
-- Additive only — index creation. Idempotent: the migration runner tolerates
-- "Duplicate key" errors, and each ALTER is a SEPARATE statement so one
-- pre-existing index never skips the others. InnoDB builds these in-place.
--
-- ROLLBACK:
--   ALTER TABLE login_history DROP INDEX idx_lh_tenant_user_time;
--   ALTER TABLE alerts        DROP INDEX idx_alerts_sev_time, DROP INDEX idx_alerts_tactic;
--   ALTER TABLE events        DROP INDEX idx_events_technique, DROP INDEX idx_events_category;
-- =====================================================================

ALTER TABLE login_history ADD INDEX idx_lh_tenant_user_time (tenant_id, username, occurred_at);
ALTER TABLE alerts        ADD INDEX idx_alerts_sev_time (tenant_id, severity, created_at);
ALTER TABLE alerts        ADD INDEX idx_alerts_tactic (tenant_id, mitre_tactic, last_seen);
ALTER TABLE events        ADD INDEX idx_events_technique (tenant_id, mitre_technique, occurred_at);
ALTER TABLE events        ADD INDEX idx_events_category (tenant_id, category, occurred_at);
