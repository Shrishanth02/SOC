-- =====================================================================
-- Migration 0018 — Task 11 (Threat Hunting): saved hunts + curated packs.
-- Persists analyst-saved hunts and seeded builtin hunt packs so the existing
-- ad-hoc HuntEngine gains a reusable library (one-click run). Builtin packs are
-- global (tenant_id NULL); analyst hunts are tenant-scoped.
-- =====================================================================
-- New table only — additive.
--
-- ROLLBACK:  DROP TABLE IF EXISTS saved_hunts;
-- =====================================================================

CREATE TABLE IF NOT EXISTS saved_hunts (
  id            CHAR(26)     NOT NULL PRIMARY KEY,
  tenant_id     CHAR(26)     NULL,                 -- NULL = global builtin pack
  name          VARCHAR(160) NOT NULL,
  description   TEXT         NULL,
  hunt_type     ENUM('kql','sigma','ioc','timeline','attack','entity') NOT NULL DEFAULT 'kql',
  query_json    JSON         NOT NULL,             -- {mode,q?,value?,type?,rule?,values?,hours,limit}
  category      VARCHAR(48)  NULL,                 -- risk / behavioral / mitre / web / cloud / identity
  is_builtin    TINYINT(1)   NOT NULL DEFAULT 0,
  tags          JSON         NULL,
  hit_count     INT UNSIGNED NOT NULL DEFAULT 0,
  last_run_at   DATETIME     NULL,
  created_by    CHAR(26)     NULL,
  created_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at    DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  KEY idx_hunt_scope (tenant_id, is_builtin),
  KEY idx_hunt_name (name)
) ENGINE=InnoDB ROW_FORMAT=DYNAMIC;
