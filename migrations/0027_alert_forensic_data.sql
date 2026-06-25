-- Migration: 0027_alert_forensic_data.sql
-- Adds forensic_data column to the alerts table.
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS forensic_data JSON DEFAULT NULL;
