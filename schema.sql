-- =====================================================================
-- SPECTRANOX SOC PLATFORM — DATABASE SCHEMA (MySQL 8 / MariaDB 10.5+)
-- =====================================================================
-- All tables are tenant-scoped except `tenants` and `system_settings`.
-- Foreign keys enforce isolation. Indexes optimized for the common
-- SOC query patterns: time-range scans, severity filter, IP grouping.
-- =====================================================================

SET NAMES utf8mb4;
SET FOREIGN_KEY_CHECKS = 0;

-- ---------- TENANTS ----------
CREATE TABLE IF NOT EXISTS tenants (
  id              CHAR(26) NOT NULL PRIMARY KEY,
  slug            VARCHAR(64) NOT NULL UNIQUE,
  name            VARCHAR(160) NOT NULL,
  tier            ENUM('community','business','enterprise') NOT NULL DEFAULT 'community',
  status          ENUM('active','suspended','deleted') NOT NULL DEFAULT 'active',
  data_residency  VARCHAR(32) NOT NULL DEFAULT 'global',
  settings_json   JSON NULL,
  created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- ---------- USERS ----------
CREATE TABLE IF NOT EXISTS users (
  id              CHAR(26) NOT NULL PRIMARY KEY,
  tenant_id       CHAR(26) NOT NULL,
  email           VARCHAR(190) NOT NULL,
  username        VARCHAR(64) NOT NULL,
  password_hash   VARCHAR(255) NULL,
  display_name    VARCHAR(160) NULL,
  role            ENUM('super_admin','tenant_admin','analyst_l1','analyst_l2','analyst_l3','responder','engineer','auditor','viewer') NOT NULL DEFAULT 'analyst_l1',
  mfa_secret      VARCHAR(64) NULL,
  mfa_enabled     TINYINT(1) NOT NULL DEFAULT 0,
  backup_codes    JSON NULL,
  status          ENUM('active','disabled','locked') NOT NULL DEFAULT 'active',
  failed_logins   INT NOT NULL DEFAULT 0,
  last_login_at   DATETIME NULL,
  last_login_ip   VARCHAR(45) NULL,
  password_set_at DATETIME NULL,
  created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_tenant_email (tenant_id, email),
  UNIQUE KEY uniq_tenant_username (tenant_id, username),
  KEY idx_users_tenant (tenant_id, status),
  CONSTRAINT fk_users_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ---------- SESSIONS ----------
CREATE TABLE IF NOT EXISTS sessions (
  id              CHAR(64) NOT NULL PRIMARY KEY,
  user_id         CHAR(26) NOT NULL,
  tenant_id       CHAR(26) NOT NULL,
  ip_address      VARCHAR(45) NULL,
  user_agent      VARCHAR(512) NULL,
  payload         MEDIUMTEXT NULL,
  last_activity   INT NOT NULL,
  KEY idx_sessions_user (user_id),
  KEY idx_sessions_activity (last_activity),
  CONSTRAINT fk_sessions_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ---------- API KEYS ----------
CREATE TABLE IF NOT EXISTS api_keys (
  id              CHAR(26) NOT NULL PRIMARY KEY,
  tenant_id       CHAR(26) NOT NULL,
  name            VARCHAR(120) NOT NULL,
  prefix          CHAR(8) NOT NULL UNIQUE,
  key_hash        VARCHAR(255) NOT NULL,
  scopes          JSON NOT NULL,
  last_used_at    DATETIME NULL,
  expires_at      DATETIME NULL,
  revoked_at      DATETIME NULL,
  created_by      CHAR(26) NULL,
  created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY idx_api_keys_tenant (tenant_id),
  CONSTRAINT fk_api_keys_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ---------- ASSETS ----------
CREATE TABLE IF NOT EXISTS assets (
  id              CHAR(26) NOT NULL PRIMARY KEY,
  tenant_id       CHAR(26) NOT NULL,
  hostname        VARCHAR(255) NULL,
  ip_primary      VARCHAR(45) NULL,
  ip_addresses    JSON NULL,
  mac_addresses   JSON NULL,
  os_name         VARCHAR(80) NULL,
  os_version      VARCHAR(80) NULL,
  asset_type      ENUM('endpoint','server','network','iot','cloud','other') NOT NULL DEFAULT 'endpoint',
  criticality     TINYINT NOT NULL DEFAULT 3,
  owner_user_id   CHAR(26) NULL,
  tags            JSON NULL,
  agent_status    ENUM('online','offline','isolated','stale','never') NOT NULL DEFAULT 'never',
  agent_version   VARCHAR(32) NULL,
  first_seen      DATETIME NULL,
  last_seen       DATETIME NULL,
  created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  KEY idx_assets_tenant_seen (tenant_id, last_seen),
  KEY idx_assets_tenant_status (tenant_id, agent_status),
  KEY idx_assets_hostname (tenant_id, hostname),
  CONSTRAINT fk_assets_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ---------- EVENTS (raw, normalized to ECS-lite) ----------
CREATE TABLE IF NOT EXISTS events (
  id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  tenant_id       CHAR(26) NOT NULL,
  asset_id        CHAR(26) NULL,
  occurred_at     DATETIME(3) NOT NULL,
  received_at     DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  source          VARCHAR(64) NOT NULL,        -- web_sensor / endpoint_agent / syslog / cloudtrail
  category        VARCHAR(64) NOT NULL,        -- network / authentication / process / file / web
  action          VARCHAR(64) NULL,            -- login_failed / process_created / file_modified
  outcome         ENUM('success','failure','unknown') NOT NULL DEFAULT 'unknown',
  severity        ENUM('INFO','LOW','MEDIUM','HIGH','CRITICAL') NOT NULL DEFAULT 'INFO',
  src_ip          VARCHAR(45) NULL,
  src_port        INT NULL,
  dst_ip          VARCHAR(45) NULL,
  dst_port        INT NULL,
  user_name       VARCHAR(160) NULL,
  host_name       VARCHAR(255) NULL,
  process_name    VARCHAR(255) NULL,
  process_pid     INT NULL,
  parent_process  VARCHAR(255) NULL,
  command_line    TEXT NULL,
  file_path       VARCHAR(512) NULL,
  file_hash_sha256 CHAR(64) NULL,
  http_method     VARCHAR(8) NULL,
  http_url        VARCHAR(1024) NULL,
  http_status     SMALLINT NULL,
  user_agent      VARCHAR(512) NULL,
  message         TEXT NULL,
  raw             JSON NULL,
  mitre_tactic    VARCHAR(64) NULL,
  mitre_technique VARCHAR(16) NULL,
  KEY idx_events_tenant_time (tenant_id, occurred_at),
  KEY idx_events_tenant_sev (tenant_id, severity, occurred_at),
  KEY idx_events_src_ip (tenant_id, src_ip, occurred_at),
  KEY idx_events_user (tenant_id, user_name, occurred_at),
  KEY idx_events_asset (asset_id, occurred_at),
  KEY idx_events_action (tenant_id, action, occurred_at),
  CONSTRAINT fk_events_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB ROW_FORMAT=DYNAMIC;

-- ---------- DETECTION RULES ----------
CREATE TABLE IF NOT EXISTS detections (
  id              CHAR(26) NOT NULL PRIMARY KEY,
  tenant_id       CHAR(26) NULL,               -- NULL = global
  sigma_id        VARCHAR(64) NULL,
  title           VARCHAR(255) NOT NULL,
  description     TEXT NULL,
  author          VARCHAR(160) NULL,
  severity        ENUM('INFO','LOW','MEDIUM','HIGH','CRITICAL') NOT NULL DEFAULT 'MEDIUM',
  status          ENUM('draft','shadow','production','retired') NOT NULL DEFAULT 'draft',
  category        VARCHAR(64) NULL,
  mitre_tactics   JSON NULL,
  mitre_techniques JSON NULL,
  log_source      VARCHAR(64) NULL,
  rule_yaml       TEXT NOT NULL,
  rule_compiled   JSON NULL,
  false_positives JSON NULL,
  fp_rate         DECIMAL(5,4) NULL,
  hit_count       BIGINT UNSIGNED NOT NULL DEFAULT 0,
  last_hit_at     DATETIME NULL,
  version         INT NOT NULL DEFAULT 1,
  created_by      CHAR(26) NULL,
  created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  KEY idx_detections_tenant (tenant_id, status),
  KEY idx_detections_status (status),
  CONSTRAINT fk_detections_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ---------- ALERTS ----------
CREATE TABLE IF NOT EXISTS alerts (
  id              CHAR(26) NOT NULL PRIMARY KEY,
  tenant_id       CHAR(26) NOT NULL,
  detection_id    CHAR(26) NULL,
  case_id         CHAR(26) NULL,
  title           VARCHAR(255) NOT NULL,
  description     TEXT NULL,
  severity        ENUM('INFO','LOW','MEDIUM','HIGH','CRITICAL') NOT NULL,
  status          ENUM('open','triaged','in_progress','suppressed','closed','false_positive') NOT NULL DEFAULT 'open',
  assignee_id     CHAR(26) NULL,
  risk_score      DECIMAL(5,2) NOT NULL DEFAULT 0,
  confidence      TINYINT NOT NULL DEFAULT 50,
  entities        JSON NULL,                    -- {ips:[],users:[],hosts:[],hashes:[],domains:[]}
  mitre_tactic    VARCHAR(64) NULL,
  mitre_technique VARCHAR(16) NULL,
  event_ids       JSON NULL,                    -- pointers to events.id
  first_seen      DATETIME(3) NOT NULL,
  last_seen       DATETIME(3) NOT NULL,
  hit_count       INT UNSIGNED NOT NULL DEFAULT 1,
  notes           TEXT NULL,
  closed_at       DATETIME NULL,
  closed_by       CHAR(26) NULL,
  closed_reason   VARCHAR(255) NULL,
  escalated_at    DATETIME     NULL,
  created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  KEY idx_alerts_tenant_status (tenant_id, status, severity),
  KEY idx_alerts_tenant_time (tenant_id, created_at),
  KEY idx_alerts_assignee (assignee_id, status),
  KEY idx_alerts_case (case_id),
  KEY idx_alerts_detection (detection_id),
  CONSTRAINT fk_alerts_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
  CONSTRAINT fk_alerts_detection FOREIGN KEY (detection_id) REFERENCES detections(id) ON DELETE SET NULL
) ENGINE=InnoDB;

-- ---------- CASES ----------
CREATE TABLE IF NOT EXISTS cases (
  id              CHAR(26) NOT NULL PRIMARY KEY,
  tenant_id       CHAR(26) NOT NULL,
  number          BIGINT UNSIGNED NOT NULL,
  title           VARCHAR(255) NOT NULL,
  description     TEXT NULL,
  severity        ENUM('INFO','LOW','MEDIUM','HIGH','CRITICAL') NOT NULL DEFAULT 'MEDIUM',
  status          ENUM('new','triaged','investigating','containing','eradicating','recovering','closed') NOT NULL DEFAULT 'new',
  priority        TINYINT NOT NULL DEFAULT 3,
  assignee_id     CHAR(26) NULL,
  reporter_id     CHAR(26) NULL,
  classification  VARCHAR(64) NULL,             -- malware / phishing / insider / etc
  tlp             ENUM('white','green','amber','red') NOT NULL DEFAULT 'amber',
  sla_due_at      DATETIME NULL,
  opened_at       DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  acknowledged_at DATETIME NULL,
  closed_at       DATETIME NULL,
  closed_reason   VARCHAR(255) NULL,
  escalated_at    DATETIME     NULL,
  tags            JSON NULL,
  custom_fields   JSON NULL,
  created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_tenant_number (tenant_id, number),
  KEY idx_cases_tenant_status (tenant_id, status),
  KEY idx_cases_assignee (assignee_id, status),
  CONSTRAINT fk_cases_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS case_alerts (
  case_id   CHAR(26) NOT NULL,
  alert_id  CHAR(26) NOT NULL,
  added_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (case_id, alert_id),
  CONSTRAINT fk_ca_case FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE,
  CONSTRAINT fk_ca_alert FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS case_notes (
  id          CHAR(26) NOT NULL PRIMARY KEY,
  case_id     CHAR(26) NOT NULL,
  user_id     CHAR(26) NOT NULL,
  body        MEDIUMTEXT NOT NULL,
  visibility  ENUM('public','internal') NOT NULL DEFAULT 'internal',
  created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY idx_case_notes_case (case_id, created_at),
  CONSTRAINT fk_cn_case FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS case_evidence (
  id          CHAR(26) NOT NULL PRIMARY KEY,
  case_id     CHAR(26) NOT NULL,
  uploaded_by CHAR(26) NULL,
  filename    VARCHAR(255) NOT NULL,
  storage_path VARCHAR(512) NOT NULL,
  mime_type   VARCHAR(160) NULL,
  size_bytes  BIGINT UNSIGNED NOT NULL,
  sha256      CHAR(64) NOT NULL,
  description TEXT NULL,
  created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY idx_evidence_case (case_id),
  CONSTRAINT fk_ev_case FOREIGN KEY (case_id) REFERENCES cases(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ---------- IOCs ----------
CREATE TABLE IF NOT EXISTS iocs (
  id          CHAR(26) NOT NULL PRIMARY KEY,
  tenant_id   CHAR(26) NULL,
  kind        ENUM('ip','domain','url','sha256','md5','sha1','email','filename','registry','yara') NOT NULL,
  value       VARCHAR(512) NOT NULL,
  source      VARCHAR(120) NULL,
  confidence  TINYINT NOT NULL DEFAULT 50,
  severity    ENUM('INFO','LOW','MEDIUM','HIGH','CRITICAL') NOT NULL DEFAULT 'MEDIUM',
  tags        JSON NULL,
  context     TEXT NULL,
  first_seen  DATETIME NULL,
  expires_at  DATETIME NULL,
  enabled     TINYINT(1) NOT NULL DEFAULT 1,
  hit_count   BIGINT UNSIGNED NOT NULL DEFAULT 0,
  last_hit_at DATETIME NULL,
  created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_ioc (tenant_id, kind, value(190)),
  KEY idx_iocs_lookup (kind, value(190), enabled),
  CONSTRAINT fk_iocs_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ---------- PLAYBOOKS ----------
CREATE TABLE IF NOT EXISTS playbooks (
  id          CHAR(26) NOT NULL PRIMARY KEY,
  tenant_id   CHAR(26) NULL,
  name        VARCHAR(160) NOT NULL,
  description TEXT NULL,
  trigger_json JSON NOT NULL,                 -- {type:'alert', filter:{severity:['HIGH','CRITICAL']}}
  graph_json  JSON NOT NULL,                  -- DAG of steps
  enabled     TINYINT(1) NOT NULL DEFAULT 0,
  created_by  CHAR(26) NULL,
  created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  KEY idx_pb_tenant (tenant_id, enabled),
  CONSTRAINT fk_pb_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS playbook_runs (
  id            CHAR(26) NOT NULL PRIMARY KEY,
  playbook_id   CHAR(26) NOT NULL,
  tenant_id     CHAR(26) NOT NULL,
  alert_id      CHAR(26) NULL,
  case_id       CHAR(26) NULL,
  triggered_by  ENUM('alert','case','manual','schedule','api') NOT NULL,
  status        ENUM('queued','running','succeeded','failed','cancelled') NOT NULL DEFAULT 'queued',
  context       JSON NULL,
  steps_state   JSON NULL,
  error_message TEXT NULL,
  started_at    DATETIME NULL,
  finished_at   DATETIME NULL,
  created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY idx_pbr_tenant (tenant_id, status, created_at),
  KEY idx_pbr_playbook (playbook_id),
  CONSTRAINT fk_pbr_pb FOREIGN KEY (playbook_id) REFERENCES playbooks(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ---------- AGENT COMMANDS (EDR) ----------
CREATE TABLE IF NOT EXISTS agent_commands (
  id          CHAR(26) NOT NULL PRIMARY KEY,
  tenant_id   CHAR(26) NOT NULL,
  asset_id    CHAR(26) NOT NULL,
  issued_by   CHAR(26) NULL,
  command     ENUM('isolate','unisolate','kill_process','quarantine_file','delete_file','collect_artifact','run_yara','memory_dump','update_agent','shutdown','custom') NOT NULL,
  args        JSON NULL,
  status      ENUM('pending','sent','acked','succeeded','failed','expired') NOT NULL DEFAULT 'pending',
  result      JSON NULL,
  issued_at   DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  delivered_at DATETIME NULL,
  completed_at DATETIME NULL,
  expires_at  DATETIME NULL,
  KEY idx_cmd_asset_status (asset_id, status),
  KEY idx_cmd_tenant (tenant_id, status),
  CONSTRAINT fk_cmd_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE,
  CONSTRAINT fk_cmd_asset FOREIGN KEY (asset_id) REFERENCES assets(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ---------- UEBA BASELINES ----------
CREATE TABLE IF NOT EXISTS ueba_baselines (
  id          CHAR(26) NOT NULL PRIMARY KEY,
  tenant_id   CHAR(26) NOT NULL,
  entity_type ENUM('user','host','ip') NOT NULL,
  entity_key  VARCHAR(255) NOT NULL,
  feature     VARCHAR(64) NOT NULL,           -- failed_logins / bytes_out / process_count
  mean_value  DOUBLE NOT NULL,
  std_value   DOUBLE NOT NULL,
  sample_size INT NOT NULL,
  updated_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  UNIQUE KEY uniq_baseline (tenant_id, entity_type, entity_key, feature),
  KEY idx_ueba_lookup (tenant_id, entity_type, entity_key),
  CONSTRAINT fk_ueba_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ---------- AUDIT LOG ----------
CREATE TABLE IF NOT EXISTS audit_log (
  id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  tenant_id     CHAR(26) NULL,
  actor_type    ENUM('user','api_key','system','agent') NOT NULL,
  actor_id      CHAR(26) NULL,
  actor_label   VARCHAR(255) NULL,
  action        VARCHAR(120) NOT NULL,
  resource_type VARCHAR(64) NULL,
  resource_id   VARCHAR(64) NULL,
  ip_address    VARCHAR(45) NULL,
  user_agent    VARCHAR(512) NULL,
  result        ENUM('success','failure','denied') NOT NULL DEFAULT 'success',
  meta          JSON NULL,
  signature     CHAR(64) NULL,
  occurred_at   DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  KEY idx_audit_tenant_time (tenant_id, occurred_at),
  KEY idx_audit_actor (actor_type, actor_id),
  KEY idx_audit_resource (resource_type, resource_id)
) ENGINE=InnoDB ROW_FORMAT=DYNAMIC;

-- ---------- NOTIFICATIONS ----------
CREATE TABLE IF NOT EXISTS notification_channels (
  id          CHAR(26) NOT NULL PRIMARY KEY,
  tenant_id   CHAR(26) NOT NULL,
  type        ENUM('email','slack','teams','discord','webhook','pagerduty','opsgenie') NOT NULL,
  name        VARCHAR(120) NOT NULL,
  config      JSON NOT NULL,
  enabled     TINYINT(1) NOT NULL DEFAULT 1,
  created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY idx_nc_tenant (tenant_id, enabled),
  CONSTRAINT fk_nc_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS notifications_queue (
  id          CHAR(26) NOT NULL PRIMARY KEY,
  tenant_id   CHAR(26) NOT NULL,
  channel_id  CHAR(26) NOT NULL,
  subject     VARCHAR(255) NOT NULL,
  body        MEDIUMTEXT NOT NULL,
  meta        JSON NULL,
  status      ENUM('queued','sending','sent','failed') NOT NULL DEFAULT 'queued',
  attempts    TINYINT NOT NULL DEFAULT 0,
  last_error  TEXT NULL,
  created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  sent_at     DATETIME NULL,
  KEY idx_nq_status (status, created_at)
) ENGINE=InnoDB;

-- ---------- RATE LIMIT BUCKETS ----------
CREATE TABLE IF NOT EXISTS rate_limits (
  bucket_key  VARCHAR(190) NOT NULL PRIMARY KEY,
  hits        INT NOT NULL DEFAULT 0,
  window_end  INT NOT NULL,
  KEY idx_rl_window (window_end)
) ENGINE=InnoDB;

-- ---------- SYSTEM SETTINGS ----------
CREATE TABLE IF NOT EXISTS system_settings (
  k           VARCHAR(120) NOT NULL PRIMARY KEY,
  v           MEDIUMTEXT NULL,
  updated_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- ---------- AI USAGE / BUDGET ----------
CREATE TABLE IF NOT EXISTS ai_usage (
  id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
  tenant_id   CHAR(26) NOT NULL,
  user_id     CHAR(26) NULL,
  purpose     VARCHAR(64) NOT NULL,
  model       VARCHAR(64) NOT NULL,
  input_tokens INT NOT NULL DEFAULT 0,
  output_tokens INT NOT NULL DEFAULT 0,
  cost_usd    DECIMAL(10,6) NOT NULL DEFAULT 0,
  redacted    TINYINT(1) NOT NULL DEFAULT 0,
  created_at  DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  KEY idx_ai_tenant_time (tenant_id, created_at)
) ENGINE=InnoDB;

-- ---------- THREAT INTEL FEEDS ----------
CREATE TABLE IF NOT EXISTS intel_feeds (
  id          CHAR(26) NOT NULL PRIMARY KEY,
  tenant_id   CHAR(26) NULL,
  name        VARCHAR(160) NOT NULL,
  provider    VARCHAR(64) NOT NULL,
  url         VARCHAR(1024) NULL,
  format      ENUM('stix2','misp','csv','plain','json') NOT NULL,
  enabled     TINYINT(1) NOT NULL DEFAULT 1,
  refresh_minutes INT NOT NULL DEFAULT 60,
  last_run_at DATETIME NULL,
  last_status VARCHAR(255) NULL,
  ioc_count   INT NOT NULL DEFAULT 0,
  created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY idx_feed_tenant (tenant_id, enabled)
) ENGINE=InnoDB;

-- ---------- BLOCKED IPS (firewall list maintained by playbooks) ----------
CREATE TABLE IF NOT EXISTS blocklist (
  tenant_id   CHAR(26) NOT NULL,
  ip_address  VARCHAR(45) NOT NULL,
  reason      VARCHAR(255) NULL,
  blocked_by  CHAR(26) NULL,
  blocked_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  expires_at  DATETIME NULL,
  PRIMARY KEY (tenant_id, ip_address),
  KEY idx_blocklist_expires (expires_at),
  CONSTRAINT fk_bl_tenant FOREIGN KEY (tenant_id) REFERENCES tenants(id) ON DELETE CASCADE
) ENGINE=InnoDB;

SET FOREIGN_KEY_CHECKS = 1;

-- In-app SOC notification feed + per-user preferences (migration 0020)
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
  routed_at       DATETIME     DEFAULT NULL,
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

-- Per-user trusted-location flag (migration 0021)
ALTER TABLE users ADD COLUMN IF NOT EXISTS risk_bypass TINYINT(1) NOT NULL DEFAULT 0;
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

