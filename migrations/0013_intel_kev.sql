-- =====================================================================
-- Migration 0013 — Task 7 (Threat Intelligence Platform): CISA KEV feed.
-- Adds a 'cve' IOC kind and a 'kev' feed format so the CISA Known Exploited
-- Vulnerabilities catalog can be ingested as first-class threat intel.
-- =====================================================================
-- Additive only — extends two ENUMs with new values. Existing rows and the
-- value sets are unaffected (extra ENUM members are harmless). Feed fetching
-- is worker-only (FeedRunner::runDue), off the ingestion hot path.
--
-- ROLLBACK (only if no rows use the new values):
--   ALTER TABLE iocs MODIFY kind ENUM('ip','domain','url','sha256','md5','sha1','email','filename','registry','yara') NOT NULL;
--   ALTER TABLE intel_feeds MODIFY format ENUM('stix2','misp','csv','plain','json','taxii','misp_api','opencti','greynoise') NOT NULL;
-- =====================================================================

ALTER TABLE iocs
  MODIFY kind ENUM('ip','domain','url','sha256','md5','sha1','email','filename','registry','yara','cve') NOT NULL;

ALTER TABLE intel_feeds
  MODIFY format ENUM('stix2','misp','csv','plain','json','taxii','misp_api','opencti','greynoise','kev') NOT NULL;
