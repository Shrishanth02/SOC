-- =====================================================================
-- Migration 0001 — Task 1: Enterprise Authentication & Session Security
-- =====================================================================
-- Backward compatible: only ADDs tables/columns. No drops, no renames.
-- The existing `sessions` table (PHP raw session store) is left untouched;
-- `auth_sessions` is a separate management/revocation registry.
--
-- ROLLBACK:
--   DROP TABLE IF EXISTS webauthn_credentials, login_history, jwt_keys,
--                        refresh_tokens, auth_sessions;
--   ALTER TABLE users DROP COLUMN mfa_enforced, DROP COLUMN risk_baseline_cc;
-- (Doing so restores the pre-migration login flow with zero data loss to
--  pre-existing tables.)
-- =====================================================================

SET NAMES utf8mb4;

-- ---------- SERVER-SIDE SESSION REGISTRY (management + revocation) ----------
CREATE TABLE IF NOT EXISTS auth_sessions (
  id              CHAR(26) NOT NULL PRIMARY KEY,
  tenant_id       CHAR(26) NOT NULL,
  user_id         CHAR(26) NOT NULL,
  fingerprint     CHAR(64) NOT NULL,            -- sha256 device fingerprint
  ip_address      VARCHAR(45) NULL,
  user_agent      VARCHAR(512) NULL,
  geo_cc          VARCHAR(8) NULL,
  geo_country     VARCHAR(96) NULL,
  geo_lat         DOUBLE NULL,
  geo_lon         DOUBLE NULL,
  risk_score      DECIMAL(5,2) NOT NULL DEFAULT 0,
  mfa_satisfied   TINYINT(1) NOT NULL DEFAULT 0,
  created_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  last_seen_at    DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  expires_at      DATETIME NULL,
  revoked_at      DATETIME NULL,
  revoked_reason  VARCHAR(120) NULL,
  KEY idx_authsess_user (user_id, revoked_at),
  KEY idx_authsess_tenant (tenant_id, last_seen_at),
  CONSTRAINT fk_authsess_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_authsess_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ---------- REFRESH TOKENS (rotation + reuse detection) ----------
CREATE TABLE IF NOT EXISTS refresh_tokens (
  id              CHAR(26) NOT NULL PRIMARY KEY,
  tenant_id       CHAR(26) NOT NULL,
  user_id         CHAR(26) NOT NULL,
  family_id       CHAR(26) NOT NULL,            -- rotation chain identity
  token_hash      CHAR(64) NOT NULL UNIQUE,     -- sha256 of opaque secret
  parent_id       CHAR(26) NULL,
  session_id      CHAR(26) NULL,
  used_at         DATETIME NULL,                -- set when rotated (single-use)
  revoked_at      DATETIME NULL,
  expires_at      DATETIME NOT NULL,
  created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY idx_rt_user (user_id, revoked_at),
  KEY idx_rt_family (family_id),
  CONSTRAINT fk_rt_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_rt_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ---------- JWT SIGNING KEYS (rotation) ----------
CREATE TABLE IF NOT EXISTS jwt_keys (
  kid             CHAR(16) NOT NULL PRIMARY KEY,
  secret_enc      TEXT NOT NULL,                -- AES-256-GCM(secret) via Crypto
  algorithm       VARCHAR(16) NOT NULL DEFAULT 'HS256',
  status          ENUM('active','retiring','retired') NOT NULL DEFAULT 'active',
  created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  retired_at      DATETIME NULL,
  KEY idx_jwtkeys_status (status)
) ENGINE=InnoDB;

-- ---------- LOGIN HISTORY (impossible travel + audit) ----------
CREATE TABLE IF NOT EXISTS login_history (
  id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  tenant_id       CHAR(26) NULL,
  user_id         CHAR(26) NULL,
  username        VARCHAR(190) NULL,
  ip_address      VARCHAR(45) NULL,
  user_agent      VARCHAR(512) NULL,
  fingerprint     CHAR(64) NULL,
  geo_cc          VARCHAR(8) NULL,
  geo_country     VARCHAR(96) NULL,
  geo_lat         DOUBLE NULL,
  geo_lon         DOUBLE NULL,
  risk_score      DECIMAL(5,2) NOT NULL DEFAULT 0,
  risk_factors    JSON NULL,
  outcome         ENUM('success','failure','mfa_required','denied','step_up') NOT NULL,
  occurred_at     DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  KEY idx_lh_user_time (user_id, occurred_at),
  KEY idx_lh_tenant_time (tenant_id, occurred_at)
) ENGINE=InnoDB ROW_FORMAT=DYNAMIC;

-- ---------- WEBAUTHN / PASSKEY CREDENTIALS ----------
CREATE TABLE IF NOT EXISTS webauthn_credentials (
  id              CHAR(26) NOT NULL PRIMARY KEY,
  tenant_id       CHAR(26) NOT NULL,
  user_id         CHAR(26) NOT NULL,
  credential_id   VARCHAR(512) NOT NULL,        -- base64url
  public_key      TEXT NOT NULL,                -- COSE key JSON
  sign_count      BIGINT UNSIGNED NOT NULL DEFAULT 0,
  transports      JSON NULL,
  aaguid          CHAR(36) NULL,
  label           VARCHAR(120) NULL,
  last_used_at    DATETIME NULL,
  created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_cred (credential_id(190)),
  KEY idx_wac_user (user_id),
  CONSTRAINT fk_wac_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
  CONSTRAINT fk_wac_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ---------- ADDITIVE USER COLUMNS ----------
-- These ALTERs will error harmlessly if the column already exists; the
-- migration runner records success per-file and tolerates duplicate-column
-- errors (idempotent re-runs).
ALTER TABLE users ADD COLUMN mfa_enforced TINYINT(1) NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN risk_baseline_cc VARCHAR(8) NULL;
