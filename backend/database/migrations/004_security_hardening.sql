-- 004_security_hardening.sql
-- Bind paired collectors to explicit engagement IDs and store immutable metadata snapshots per observation.

ALTER TABLE paired_devices ADD COLUMN allowed_engagement_ids_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE asset_observations ADD COLUMN observed_metadata_json TEXT NOT NULL DEFAULT '{}';
