-- =====================================================================
-- Migration 0011 — Task 1 (Detection Engine 3.0): YARA support.
-- =====================================================================
-- Additive. A pure-PHP YARA-lite engine (no libyara dependency — shared-hosting
-- friendly) evaluates these rules against event content (command_line, file
-- paths, http url/body, user-agent, message). Global rules (tenant_id NULL) plus
-- per-tenant rules, mirroring the `detections` model. No existing table changed.
--
-- ROLLBACK: DROP TABLE IF EXISTS yara_rules;
-- =====================================================================

CREATE TABLE IF NOT EXISTS yara_rules (
  id            CHAR(26)     NOT NULL,
  tenant_id     CHAR(26)     NULL,
  name          VARCHAR(160) NOT NULL,
  namespace     VARCHAR(64)  NOT NULL DEFAULT 'default',
  description   VARCHAR(512) NULL,
  author        VARCHAR(120) NULL,
  rule_text     TEXT         NOT NULL,
  severity      ENUM('INFO','LOW','MEDIUM','HIGH','CRITICAL') NOT NULL DEFAULT 'HIGH',
  mitre_technique VARCHAR(16) NULL,
  category      VARCHAR(48)  NULL,
  status        ENUM('production','shadow','disabled') NOT NULL DEFAULT 'production',
  source        VARCHAR(64)  NOT NULL DEFAULT 'builtin',
  hit_count     INT UNSIGNED NOT NULL DEFAULT 0,
  last_hit_at   DATETIME     NULL,
  created_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at    DATETIME     NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_yara_name (tenant_id, name),
  KEY idx_yara_status (status)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
