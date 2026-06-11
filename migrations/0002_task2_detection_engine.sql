-- =====================================================================
-- Migration 0002 — Task 2: Detection Engine 2.0
-- =====================================================================
-- Additive only. New tables for rule version history, simulation (shadow)
-- hits, and stored rule test cases; additive columns on `detections` for
-- dependency management and performance scoring.
--
-- ROLLBACK:
--   DROP TABLE IF EXISTS detection_simulations, detection_tests, detection_versions;
--   ALTER TABLE detections
--     DROP COLUMN depends_on, DROP COLUMN perf_score, DROP COLUMN avg_eval_us,
--     DROP COLUMN eval_samples, DROP COLUMN last_tested_at, DROP COLUMN test_status;
-- =====================================================================

SET NAMES utf8mb4;

-- ---------- RULE VERSION HISTORY ----------
CREATE TABLE IF NOT EXISTS detection_versions (
  id            CHAR(26) NOT NULL PRIMARY KEY,
  detection_id  CHAR(26) NOT NULL,
  tenant_id     CHAR(26) NULL,
  version       INT NOT NULL,
  title         VARCHAR(255) NULL,
  severity      VARCHAR(16) NULL,
  status        VARCHAR(16) NULL,
  rule_yaml     TEXT NOT NULL,
  change_note   VARCHAR(512) NULL,
  author        VARCHAR(160) NULL,
  created_at    DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  UNIQUE KEY uniq_det_version (detection_id, version),
  KEY idx_dv_detection (detection_id),
  CONSTRAINT fk_dv_detection FOREIGN KEY (detection_id) REFERENCES detections(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ---------- SIMULATION (SHADOW) WOULD-FIRE LOG ----------
-- Shadow rules record matches here instead of creating real alerts, so a rule
-- can be evaluated against live traffic before promotion to production.
CREATE TABLE IF NOT EXISTS detection_simulations (
  id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  detection_id  CHAR(26) NOT NULL,
  tenant_id     CHAR(26) NOT NULL,
  event_id      BIGINT UNSIGNED NULL,
  severity      VARCHAR(16) NULL,
  entities      JSON NULL,
  matched_at    DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  KEY idx_ds_detection_time (detection_id, matched_at),
  KEY idx_ds_tenant_time (tenant_id, matched_at),
  CONSTRAINT fk_ds_detection FOREIGN KEY (detection_id) REFERENCES detections(id) ON DELETE CASCADE
) ENGINE=InnoDB ROW_FORMAT=DYNAMIC;

-- ---------- STORED RULE TEST CASES ----------
CREATE TABLE IF NOT EXISTS detection_tests (
  id            CHAR(26) NOT NULL PRIMARY KEY,
  detection_id  CHAR(26) NOT NULL,
  tenant_id     CHAR(26) NULL,
  name          VARCHAR(160) NOT NULL,
  sample_event  JSON NOT NULL,
  expect_match  TINYINT(1) NOT NULL DEFAULT 1,
  last_result   ENUM('pass','fail','unknown') NOT NULL DEFAULT 'unknown',
  last_run_at   DATETIME NULL,
  created_by    CHAR(26) NULL,
  created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY idx_dt_detection (detection_id),
  CONSTRAINT fk_dt_detection FOREIGN KEY (detection_id) REFERENCES detections(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ---------- ADDITIVE COLUMNS ON detections ----------
ALTER TABLE detections ADD COLUMN depends_on JSON NULL;
ALTER TABLE detections ADD COLUMN perf_score DECIMAL(5,2) NULL;
ALTER TABLE detections ADD COLUMN avg_eval_us INT NULL;
ALTER TABLE detections ADD COLUMN eval_samples INT NOT NULL DEFAULT 0;
ALTER TABLE detections ADD COLUMN last_tested_at DATETIME NULL;
ALTER TABLE detections ADD COLUMN test_status ENUM('pass','fail','untested') NOT NULL DEFAULT 'untested';
