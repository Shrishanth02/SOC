-- =====================================================================
-- Migration 0010 — Task 1 (Detection Engine 3.0): detection quality,
-- alert-fatigue tracking, and multi-layer classification.
-- =====================================================================
-- Additive only — new NULLable columns on `detections`. Existing rows and
-- queries are unaffected; scoring is computed asynchronously by the worker.
--
-- ROLLBACK:
--   ALTER TABLE detections
--     DROP COLUMN detection_layer, DROP COLUMN quality_score,
--     DROP COLUMN fatigue_score, DROP COLUMN alerts_30d,
--     DROP COLUMN ack_ratio, DROP COLUMN last_scored_at;
-- =====================================================================

ALTER TABLE detections
  ADD COLUMN detection_layer VARCHAR(24)  NULL AFTER category,
  ADD COLUMN quality_score   DECIMAL(5,2) NULL AFTER perf_score,
  ADD COLUMN fatigue_score   DECIMAL(5,2) NULL AFTER quality_score,
  ADD COLUMN alerts_30d      INT UNSIGNED NULL AFTER fatigue_score,
  ADD COLUMN ack_ratio       DECIMAL(5,2) NULL AFTER alerts_30d,
  ADD COLUMN last_scored_at  DATETIME     NULL AFTER ack_ratio;
