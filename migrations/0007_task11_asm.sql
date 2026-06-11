-- =====================================================================
-- Migration 0007 — Task 11: Asset & Attack Surface Management
-- =====================================================================
-- Additive. Vulnerability inventory + exposure/attack-surface columns on assets.
--
-- ROLLBACK:
--   DROP TABLE IF EXISTS vulnerabilities;
--   ALTER TABLE assets DROP COLUMN exposure_score, DROP COLUMN external_facing,
--     DROP COLUMN open_ports, DROP COLUMN last_scanned_at;
-- =====================================================================

SET NAMES utf8mb4;

-- ---------- VULNERABILITY INVENTORY ----------
CREATE TABLE IF NOT EXISTS vulnerabilities (
  id          CHAR(26) NOT NULL PRIMARY KEY,
  tenant_id   CHAR(26) NOT NULL,
  asset_id    CHAR(26) NULL,
  cve         VARCHAR(32) NULL,
  title       VARCHAR(255) NOT NULL,
  description TEXT NULL,
  severity    ENUM('INFO','LOW','MEDIUM','HIGH','CRITICAL') NOT NULL DEFAULT 'MEDIUM',
  cvss        DECIMAL(3,1) NULL,
  port        INT NULL,
  service     VARCHAR(120) NULL,
  source      VARCHAR(64) NULL,            -- nmap / shodan / censys / manual
  status      ENUM('open','mitigated','accepted','false_positive','resolved') NOT NULL DEFAULT 'open',
  first_seen  DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  last_seen   DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  UNIQUE KEY uniq_vuln (tenant_id, asset_id, cve, port),
  KEY idx_vuln_tenant (tenant_id, status, severity),
  KEY idx_vuln_asset (asset_id),
  CONSTRAINT fk_vuln_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
  CONSTRAINT fk_vuln_asset  FOREIGN KEY (asset_id)  REFERENCES assets(id)  ON DELETE CASCADE
) ENGINE=InnoDB ROW_FORMAT=DYNAMIC;

-- ---------- EXPOSURE / ATTACK-SURFACE COLUMNS ON assets ----------
ALTER TABLE assets ADD COLUMN exposure_score DECIMAL(5,2) NULL;
ALTER TABLE assets ADD COLUMN external_facing TINYINT(1) NOT NULL DEFAULT 0;
ALTER TABLE assets ADD COLUMN open_ports JSON NULL;
ALTER TABLE assets ADD COLUMN last_scanned_at DATETIME NULL;
