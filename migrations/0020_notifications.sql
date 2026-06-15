-- 0020_notifications.sql — in-app SOC notification feed + per-user preferences.
-- Additive only. Independent of notification_channels / notifications_queue
-- (those remain the future-ready outbound channel store + delivery ledger).

CREATE TABLE IF NOT EXISTS notifications (
  id              CHAR(26)     NOT NULL,
  tenant_id       CHAR(26)     NOT NULL,
  alert_id        CHAR(26)     DEFAULT NULL,
  severity        ENUM('INFO','LOW','MEDIUM','HIGH','CRITICAL') NOT NULL DEFAULT 'MEDIUM',
  title           VARCHAR(255) NOT NULL,
  body            VARCHAR(1000) NOT NULL DEFAULT '',
  dedup_key       VARCHAR(191) NOT NULL,
  cnt             INT          NOT NULL DEFAULT 1,
  status          ENUM('unread','acknowledged') NOT NULL DEFAULT 'unread',
  email_sent_at   DATETIME     DEFAULT NULL,
  acknowledged_at DATETIME     DEFAULT NULL,
  acknowledged_by CHAR(26)     DEFAULT NULL,
  created_at      DATETIME     NOT NULL DEFAULT CURRENT_TIMESTAMP,
  last_seen_at    DATETIME     DEFAULT NULL,
  PRIMARY KEY (id),
  KEY idx_notif_tenant_status (tenant_id, status, created_at),
  KEY idx_notif_dedup (tenant_id, dedup_key, created_at),
  KEY idx_notif_email (severity, email_sent_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS notification_prefs (
  user_id        CHAR(26)    NOT NULL,
  tenant_id      CHAR(26)    NOT NULL,
  sound_critical TINYINT(1)  NOT NULL DEFAULT 1,
  sound_high     TINYINT(1)  NOT NULL DEFAULT 0,
  browser        TINYINT(1)  NOT NULL DEFAULT 0,
  email          TINYINT(1)  NOT NULL DEFAULT 0,
  updated_at     DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (user_id),
  KEY idx_np_tenant (tenant_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
