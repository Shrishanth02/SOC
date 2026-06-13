-- =====================================================================
-- Migration 0012 — Task 6 (Correlation Engine 3.0): alert → attack-story
-- back-link. Lets an analyst see, on an alert, which correlated attack
-- chain (story) it belongs to — previously chains only "pulled" alert ids.
-- =====================================================================
-- Additive only — one NULLable column + index on `alerts`. Existing rows
-- and queries are unaffected; the column is populated asynchronously by the
-- worker (KillChain::detect), off the ingestion hot path.
--
-- ROLLBACK:
--   ALTER TABLE alerts DROP COLUMN correlation_id;
--   (index alerts_correlation drops with the column)
-- =====================================================================

ALTER TABLE alerts
  ADD COLUMN correlation_id CHAR(26) NULL AFTER case_id;

ALTER TABLE alerts
  ADD INDEX alerts_correlation (tenant_id, correlation_id);
