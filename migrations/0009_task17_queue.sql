-- =====================================================================
-- Migration 0009 — Task 17: Performance & Scale (event queue, worker clusters)
-- =====================================================================
-- Additive. A durable work queue for the DB queue driver + worker-cluster
-- claim model. The Redis Streams / Kafka drivers need no schema (external).
--
-- ROLLBACK: DROP TABLE IF EXISTS job_queue;
-- =====================================================================

SET NAMES utf8mb4;

CREATE TABLE IF NOT EXISTS job_queue (
  id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  queue         VARCHAR(64) NOT NULL DEFAULT 'default',
  payload       JSON NOT NULL,
  status        ENUM('queued','claimed','done','failed') NOT NULL DEFAULT 'queued',
  attempts      INT NOT NULL DEFAULT 0,
  max_attempts  INT NOT NULL DEFAULT 5,
  claimed_by    VARCHAR(64) NULL,
  claimed_at    DATETIME NULL,
  available_at  DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  last_error    TEXT NULL,
  created_at    DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  KEY idx_jq_claim (queue, status, available_at),
  KEY idx_jq_claimed (status, claimed_at)
) ENGINE=InnoDB ROW_FORMAT=DYNAMIC;
