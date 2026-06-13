-- =====================================================================
-- Migration 0014 — Task 13 (Risk Engine): unified per-entity risk.
-- Adds a composite risk score (and its signal breakdown) to the existing
-- ueba_entity_scores table — no new scoring table, no parallel engine. The
-- composite blends UEBA behavioral risk with alert pressure, ASM exposure,
-- threat-intel hits and attack-chain membership.
-- =====================================================================
-- Additive only — two NULLable columns + an index on ueba_entity_scores.
-- Computed asynchronously by the worker (UEBA\EntityRisk), off the hot path.
--
-- ROLLBACK:
--   ALTER TABLE ueba_entity_scores DROP COLUMN composite_risk, DROP COLUMN risk_signals;
-- =====================================================================

ALTER TABLE ueba_entity_scores
  ADD COLUMN composite_risk DECIMAL(5,2) NULL AFTER risk_score,
  ADD COLUMN risk_signals   JSON         NULL AFTER factors;

ALTER TABLE ueba_entity_scores
  ADD INDEX idx_es_tenant_composite (tenant_id, composite_risk);
