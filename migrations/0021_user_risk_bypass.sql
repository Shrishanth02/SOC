-- 0021_user_risk_bypass.sql — per-user "trusted location" flag.
-- When set, the login risk engine never hard-denies that user on geo/impossible-
-- travel signals (it still records the risk score for audit). Admin-controlled.
ALTER TABLE users ADD COLUMN IF NOT EXISTS risk_bypass TINYINT(1) NOT NULL DEFAULT 0;
