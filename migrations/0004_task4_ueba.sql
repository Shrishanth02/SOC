-- =====================================================================
-- Migration 0004 — Task 4: UEBA 2.0
-- =====================================================================
-- Additive only. Per-entity adaptive risk scores, peer-group baselines, and
-- adaptive (EWMA) columns on the existing ueba_baselines table.
--
-- ROLLBACK:
--   DROP TABLE IF EXISTS ueba_entity_scores, ueba_peer_groups;
--   ALTER TABLE ueba_baselines DROP COLUMN ewma_value, DROP COLUMN ewma_var;
-- =====================================================================

SET NAMES utf8mb4;

-- ---------- PER-ENTITY BEHAVIORAL / RISK SCORES ----------
CREATE TABLE IF NOT EXISTS ueba_entity_scores (
  id              CHAR(26) NOT NULL PRIMARY KEY,
  tenant_id       CHAR(26) NOT NULL,
  entity_type     ENUM('user','host','ip','service') NOT NULL,
  entity_key      VARCHAR(255) NOT NULL,
  entity_class    VARCHAR(32) NULL,              -- user / service_account / admin / host
  risk_score      DECIMAL(5,2) NOT NULL DEFAULT 0,
  behavior_score  DECIMAL(5,2) NOT NULL DEFAULT 0,   -- isolation-forest outlier (0-100)
  peer_outlier    TINYINT(1) NOT NULL DEFAULT 0,
  ato_score       DECIMAL(5,2) NOT NULL DEFAULT 0,   -- account takeover
  insider_score   DECIMAL(5,2) NOT NULL DEFAULT 0,
  factors         JSON NULL,
  model           VARCHAR(32) NULL,
  updated_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  UNIQUE KEY uniq_entity_score (tenant_id, entity_type, entity_key),
  KEY idx_es_tenant_risk (tenant_id, risk_score),
  CONSTRAINT fk_es_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB ROW_FORMAT=DYNAMIC;

-- ---------- PEER GROUP BASELINES ----------
CREATE TABLE IF NOT EXISTS ueba_peer_groups (
  id              CHAR(26) NOT NULL PRIMARY KEY,
  tenant_id       CHAR(26) NOT NULL,
  group_key       VARCHAR(120) NOT NULL,         -- e.g. role:analyst_l1
  entity_type     ENUM('user','host','ip','service') NOT NULL DEFAULT 'user',
  member_count    INT NOT NULL DEFAULT 0,
  feature_stats   JSON NULL,                     -- {feature:{mean,std}}
  outliers        JSON NULL,                     -- entity keys flagged as peer outliers
  updated_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
  UNIQUE KEY uniq_peer_group (tenant_id, group_key, entity_type),
  KEY idx_pg_tenant (tenant_id),
  CONSTRAINT fk_pg_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB ROW_FORMAT=DYNAMIC;

-- ---------- ADAPTIVE (EWMA) BASELINE COLUMNS ----------
ALTER TABLE ueba_baselines ADD COLUMN ewma_value DOUBLE NULL;
ALTER TABLE ueba_baselines ADD COLUMN ewma_var DOUBLE NULL;
