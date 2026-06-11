-- =====================================================================
-- Migration 0003 — Task 3: Correlation Engine 2.0
-- =====================================================================
-- Additive only. New tables for kill-chain attack stories, an entity
-- relationship graph, campaign detection, and threat-actor tracking.
--
-- ROLLBACK:
--   DROP TABLE IF EXISTS actor_sightings, threat_actors, campaign_members,
--                        campaigns, entity_relationships, attack_chains;
-- =====================================================================

SET NAMES utf8mb4;

-- ---------- ATTACK CHAINS (kill-chain / ATT&CK-chain stories) ----------
CREATE TABLE IF NOT EXISTS attack_chains (
  id              CHAR(26) NOT NULL PRIMARY KEY,
  tenant_id       CHAR(26) NOT NULL,
  name            VARCHAR(200) NOT NULL,
  severity        ENUM('INFO','LOW','MEDIUM','HIGH','CRITICAL') NOT NULL DEFAULT 'HIGH',
  pivot_type      VARCHAR(16) NOT NULL,          -- ip / user / host
  pivot_value     VARCHAR(255) NOT NULL,
  tactics         JSON NULL,                     -- ordered ATT&CK tactics observed
  techniques      JSON NULL,
  alert_ids       JSON NULL,                     -- constituent alert ids in order
  story           TEXT NULL,                     -- generated narrative
  score           DECIMAL(5,2) NOT NULL DEFAULT 0,
  stage_count     INT NOT NULL DEFAULT 0,
  status          ENUM('open','reviewing','closed','false_positive') NOT NULL DEFAULT 'open',
  first_seen      DATETIME(3) NOT NULL,
  last_seen       DATETIME(3) NOT NULL,
  created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_chain (tenant_id, name, pivot_type, pivot_value),
  KEY idx_chain_tenant_time (tenant_id, last_seen),
  CONSTRAINT fk_chain_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB ROW_FORMAT=DYNAMIC;

-- ---------- ENTITY RELATIONSHIP GRAPH ----------
CREATE TABLE IF NOT EXISTS entity_relationships (
  id              CHAR(26) NOT NULL PRIMARY KEY,
  tenant_id       CHAR(26) NOT NULL,
  src_type        VARCHAR(16) NOT NULL,          -- ip/user/host/hash/domain/url
  src_value       VARCHAR(255) NOT NULL,
  dst_type        VARCHAR(16) NOT NULL,
  dst_value       VARCHAR(255) NOT NULL,
  relation        VARCHAR(32) NOT NULL DEFAULT 'co_occurred',
  weight          INT NOT NULL DEFAULT 1,
  first_seen      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  last_seen       DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  UNIQUE KEY uniq_edge (tenant_id, src_type, src_value, dst_type, dst_value, relation),
  KEY idx_edge_src (tenant_id, src_type, src_value),
  KEY idx_edge_dst (tenant_id, dst_type, dst_value),
  CONSTRAINT fk_edge_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB ROW_FORMAT=DYNAMIC;

-- ---------- CAMPAIGNS ----------
CREATE TABLE IF NOT EXISTS campaigns (
  id              CHAR(26) NOT NULL PRIMARY KEY,
  tenant_id       CHAR(26) NOT NULL,
  name            VARCHAR(200) NOT NULL,
  description     TEXT NULL,
  severity        ENUM('INFO','LOW','MEDIUM','HIGH','CRITICAL') NOT NULL DEFAULT 'HIGH',
  actor_id        CHAR(26) NULL,
  indicators      JSON NULL,                     -- shared infrastructure (ips/domains/hashes)
  entity_count    INT NOT NULL DEFAULT 0,
  alert_count     INT NOT NULL DEFAULT 0,
  status          ENUM('active','dormant','closed') NOT NULL DEFAULT 'active',
  first_seen      DATETIME(3) NOT NULL,
  last_seen       DATETIME(3) NOT NULL,
  created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_campaign (tenant_id, name),
  KEY idx_campaign_tenant (tenant_id, status, last_seen),
  CONSTRAINT fk_campaign_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB ROW_FORMAT=DYNAMIC;

CREATE TABLE IF NOT EXISTS campaign_members (
  campaign_id   CHAR(26) NOT NULL,
  ref_type      ENUM('alert','entity','chain') NOT NULL,
  ref_value     VARCHAR(255) NOT NULL,
  added_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (campaign_id, ref_type, ref_value),
  CONSTRAINT fk_cm_campaign FOREIGN KEY (campaign_id) REFERENCES campaigns(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ---------- THREAT ACTORS ----------
CREATE TABLE IF NOT EXISTS threat_actors (
  id              CHAR(26) NOT NULL PRIMARY KEY,
  tenant_id       CHAR(26) NULL,                 -- NULL = global/shared
  name            VARCHAR(160) NOT NULL,
  aliases         JSON NULL,
  description     TEXT NULL,
  motivation      VARCHAR(64) NULL,              -- espionage / financial / hacktivism
  sophistication  VARCHAR(32) NULL,
  techniques      JSON NULL,                     -- ATT&CK technique ids
  indicators      JSON NULL,                     -- known IOCs
  created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY idx_actor_tenant (tenant_id)
) ENGINE=InnoDB ROW_FORMAT=DYNAMIC;

CREATE TABLE IF NOT EXISTS actor_sightings (
  id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  actor_id      CHAR(26) NOT NULL,
  tenant_id     CHAR(26) NOT NULL,
  indicator     VARCHAR(255) NOT NULL,
  kind          VARCHAR(16) NOT NULL,            -- ip/domain/hash/technique
  alert_id      CHAR(26) NULL,
  observed_at   DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  KEY idx_sighting_actor (actor_id, observed_at),
  KEY idx_sighting_tenant (tenant_id, observed_at)
) ENGINE=InnoDB ROW_FORMAT=DYNAMIC;
