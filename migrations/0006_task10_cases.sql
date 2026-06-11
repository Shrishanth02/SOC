-- =====================================================================
-- Migration 0006 — Task 10: Advanced Case Management
-- =====================================================================
-- Additive. Case-to-case linking + a derived per-case ATT&CK mapping column.
--
-- ROLLBACK:
--   DROP TABLE IF EXISTS case_links;
--   ALTER TABLE cases DROP COLUMN mitre_techniques;
-- =====================================================================

SET NAMES utf8mb4;

-- ---------- CASE-TO-CASE LINKS ----------
CREATE TABLE IF NOT EXISTS case_links (
  case_id        CHAR(26) NOT NULL,
  linked_case_id CHAR(26) NOT NULL,
  relation       ENUM('related','duplicate','parent','child','merged_from') NOT NULL DEFAULT 'related',
  note           VARCHAR(255) NULL,
  created_by     CHAR(26) NULL,
  created_at     DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (case_id, linked_case_id),
  KEY idx_cl_linked (linked_case_id),
  CONSTRAINT fk_cl_case   FOREIGN KEY (case_id)        REFERENCES cases(id) ON DELETE CASCADE,
  CONSTRAINT fk_cl_linked FOREIGN KEY (linked_case_id) REFERENCES cases(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ---------- DERIVED PER-CASE ATT&CK MAPPING ----------
ALTER TABLE cases ADD COLUMN mitre_techniques JSON NULL;
