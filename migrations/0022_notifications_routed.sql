-- 0022_notifications_routed.sql — outbound-channel routing idempotency marker.
-- Set when a HIGH/CRITICAL notification has been dispatched to outbound channels
-- (Slack/Teams/webhook/email-channel) by Router::flushChannels (worker). NULL = not
-- yet routed. Separate from email_sent_at (per-user e-mail) so the two paths are
-- independently idempotent.
ALTER TABLE notifications ADD COLUMN IF NOT EXISTS routed_at DATETIME NULL AFTER email_sent_at;
