-- =====================================================================
-- Migration 0017 — Task 12 (ASM 2.0): TLS certificate inventory.
-- Stores the leaf certificate observed on each external-facing asset/host,
-- enabling expiry monitoring and SAN-derived subdomain discovery. Populated
-- by the worker (ASM\Certificates), off the ingestion hot path.
-- =====================================================================
-- New table only — additive.
--
-- ROLLBACK:  DROP TABLE IF EXISTS asm_certificates;
-- =====================================================================

CREATE TABLE IF NOT EXISTS asm_certificates (
  id              CHAR(26)     NOT NULL PRIMARY KEY,
  tenant_id       CHAR(26)     NOT NULL,
  asset_id        CHAR(26)     NULL,
  host            VARCHAR(255) NOT NULL,
  port            INT          NOT NULL DEFAULT 443,
  subject_cn      VARCHAR(255) NULL,
  issuer          VARCHAR(255) NULL,
  sans            JSON         NULL,
  serial          VARCHAR(128) NULL,
  valid_from      DATETIME     NULL,
  valid_to        DATETIME     NULL,
  days_to_expiry  INT          NULL,
  self_signed     TINYINT(1)   NOT NULL DEFAULT 0,
  status          ENUM('valid','expiring','expired','self_signed','unreachable') NOT NULL DEFAULT 'valid',
  last_checked_at DATETIME(3)  NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  UNIQUE KEY uniq_cert (tenant_id, host, port),
  KEY idx_cert_expiry (tenant_id, status, days_to_expiry),
  CONSTRAINT fk_cert_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB ROW_FORMAT=DYNAMIC;
