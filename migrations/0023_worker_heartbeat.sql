-- 0023_worker_heartbeat.sql — worker liveness monitoring.
-- One row per named worker (default 'worker'); updated every run so a stale
-- last_run_at (> 5 min) signals the cron has stopped — i.e. the SOC is blind.
CREATE TABLE IF NOT EXISTS worker_heartbeat (
  name        VARCHAR(40)  NOT NULL PRIMARY KEY,
  last_run_at DATETIME     NOT NULL,
  last_status VARCHAR(16)  NOT NULL DEFAULT 'ok',
  duration_ms INT          DEFAULT NULL,
  detail      TEXT         DEFAULT NULL,
  updated_at  DATETIME     NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp()
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
