-- =====================================================================
-- Migration 0008 — Task 14: MSSP Multi-Tenant Platform
-- =====================================================================
-- Additive. Per-tenant branding, quotas, billing, and a usage-tracking table.
--
-- ROLLBACK:
--   DROP TABLE IF EXISTS tenant_usage;
--   ALTER TABLE tenants DROP COLUMN branding, DROP COLUMN quotas,
--     DROP COLUMN billing_plan, DROP COLUMN billing;
-- =====================================================================

SET NAMES utf8mb4;

-- ---------- PER-TENANT BRANDING / QUOTAS / BILLING ----------
ALTER TABLE tenants ADD COLUMN branding JSON NULL;        -- {logo_url, primary_color, product_name}
ALTER TABLE tenants ADD COLUMN quotas JSON NULL;          -- {max_events_day, max_users, max_assets, max_ai_usd_day}
ALTER TABLE tenants ADD COLUMN billing_plan VARCHAR(32) NOT NULL DEFAULT 'community';
ALTER TABLE tenants ADD COLUMN billing JSON NULL;         -- {customer_id, status, mrr, currency}

-- ---------- USAGE TRACKING (per tenant, per day) ----------
CREATE TABLE IF NOT EXISTS tenant_usage (
  tenant_id   CHAR(26) NOT NULL,
  day         DATE NOT NULL,
  events      BIGINT UNSIGNED NOT NULL DEFAULT 0,
  alerts      BIGINT UNSIGNED NOT NULL DEFAULT 0,
  ai_cost_usd DECIMAL(12,6) NOT NULL DEFAULT 0,
  storage_mb  BIGINT UNSIGNED NOT NULL DEFAULT 0,
  updated_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (tenant_id, day),
  CONSTRAINT fk_usage_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB;
