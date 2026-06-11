-- =====================================================================
-- Migration 0005 — Task 7: Threat Intelligence Platform
-- =====================================================================
-- Additive. IOC scoring/reputation/aging columns, feed config column, an
-- enrichment cache, and extra feed-format ENUM values (extending an ENUM is
-- backward compatible — existing values are preserved).
--
-- ROLLBACK:
--   DROP TABLE IF EXISTS intel_enrichment_cache;
--   ALTER TABLE iocs DROP COLUMN score, DROP COLUMN reputation,
--     DROP COLUMN last_enriched_at, DROP COLUMN aged;
--   ALTER TABLE intel_feeds DROP COLUMN config;
--   (format ENUM may be left as-is; extra values are harmless.)
-- =====================================================================

SET NAMES utf8mb4;

-- ---------- IOC scoring / reputation / aging ----------
ALTER TABLE iocs ADD COLUMN score DECIMAL(5,2) NULL;
ALTER TABLE iocs ADD COLUMN reputation JSON NULL;
ALTER TABLE iocs ADD COLUMN last_enriched_at DATETIME NULL;
ALTER TABLE iocs ADD COLUMN aged TINYINT(1) NOT NULL DEFAULT 0;

-- ---------- Feed provider-specific config (api key ref, TAXII collection…) ----------
ALTER TABLE intel_feeds ADD COLUMN config JSON NULL;

-- ---------- Extend feed formats (additive; preserves existing values) ----------
ALTER TABLE intel_feeds
  MODIFY format ENUM('stix2','misp','csv','plain','json','taxii','misp_api','opencti','greynoise') NOT NULL;

-- ---------- Provider enrichment cache (respects provider rate limits) ----------
CREATE TABLE IF NOT EXISTS intel_enrichment_cache (
  id          CHAR(26) NOT NULL PRIMARY KEY,
  kind        VARCHAR(16) NOT NULL,
  value       VARCHAR(512) NOT NULL,
  provider    VARCHAR(32) NOT NULL,
  malicious   TINYINT(1) NOT NULL DEFAULT 0,
  score       DECIMAL(5,2) NULL,
  result      JSON NULL,
  fetched_at  DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  UNIQUE KEY uniq_enrich (kind, value(190), provider),
  KEY idx_enrich_fetched (fetched_at)
) ENGINE=InnoDB ROW_FORMAT=DYNAMIC;
