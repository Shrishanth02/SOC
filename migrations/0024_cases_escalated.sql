-- 0024_cases_escalated.sql — SLA-escalation idempotency marker.
-- Set when an overdue case has been escalated (SMTP to SOC/IR and/or channels),
-- so the worker escalates each breach once instead of every run. NULL = not yet.
ALTER TABLE cases ADD COLUMN IF NOT EXISTS escalated_at DATETIME NULL AFTER closed_reason;
