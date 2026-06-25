-- Migration: 0028_alert_lifecycle_engine.sql
-- Adds new enum states to alerts table status column, migrates existing data, and creates transition history logging table.

ALTER TABLE alerts MODIFY COLUMN status ENUM('open','triaged','in_progress','suppressed','closed','false_positive','new','acknowledged','investigating','escalated','resolved') NOT NULL DEFAULT 'new';

UPDATE alerts SET status = 'new' WHERE status = 'open';
UPDATE alerts SET status = 'acknowledged' WHERE status = 'triaged';
UPDATE alerts SET status = 'investigating' WHERE status = 'in_progress';

CREATE TABLE IF NOT EXISTS alert_status_history (
  id              CHAR(26)      NOT NULL PRIMARY KEY,
  alert_id        CHAR(26)      NOT NULL,
  tenant_id       CHAR(26)      NOT NULL,
  old_status      VARCHAR(32)   NOT NULL,
  new_status      VARCHAR(32)   NOT NULL,
  changed_by      CHAR(26)      DEFAULT NULL,
  changed_at      DATETIME(3)   NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  reason          TEXT          DEFAULT NULL,
  signature       CHAR(64)      DEFAULT NULL,
  KEY idx_ash_alert (alert_id, changed_at),
  KEY idx_ash_tenant (tenant_id, changed_at),
  CONSTRAINT fk_ash_alert FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE,
  CONSTRAINT fk_ash_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
