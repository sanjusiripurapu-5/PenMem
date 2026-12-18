-- 002_fts5.sql
-- Full-text search index across activities, assets, findings, and notes/tasks

CREATE VIRTUAL TABLE IF NOT EXISTS fts_records USING fts5(
    entity_id UNINDEXED,
    engagement_id UNINDEXED,
    entity_type UNINDEXED,
    title,
    body,
    subtitle,
    created_at UNINDEXED,
    tokenize = 'unicode61 remove_diacritics 2'
);
