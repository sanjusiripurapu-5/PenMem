-- 001_initial.sql
-- Core schema for Pentest Memory

CREATE TABLE IF NOT EXISTS engagements (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    engagement_type TEXT NOT NULL,
    description TEXT,
    status TEXT NOT NULL DEFAULT 'planned',
    authorization_notes TEXT,
    client_reference TEXT,
    approved_window TEXT,
    rules_of_engagement TEXT,
    contact_notes TEXT,
    ai_cloud_opt_in INTEGER NOT NULL DEFAULT 0,
    is_deleted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_engagements_status ON engagements(status, is_deleted);
CREATE INDEX IF NOT EXISTS idx_engagements_updated ON engagements(updated_at DESC);

CREATE TABLE IF NOT EXISTS scope_entries (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    target TEXT NOT NULL,
    target_type TEXT NOT NULL,
    permission TEXT NOT NULL,
    exclusion_flag INTEGER NOT NULL DEFAULT 0,
    notes TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_scope_engagement ON scope_entries(engagement_id, exclusion_flag);

CREATE TABLE IF NOT EXISTS imports (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    source_tool TEXT NOT NULL,
    filename TEXT NOT NULL,
    source_sha256 TEXT NOT NULL,
    parser_version TEXT NOT NULL,
    status TEXT NOT NULL,
    summary_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_imports_engagement ON imports(engagement_id, created_at DESC);

CREATE TABLE IF NOT EXISTS activities (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    activity_type TEXT NOT NULL,
    title TEXT NOT NULL,
    source_tool TEXT,
    target TEXT,
    command_redacted TEXT,
    output_redacted TEXT,
    output_ref TEXT,
    retention_mode TEXT NOT NULL DEFAULT 'redacted',
    exit_code INTEGER,
    started_at TEXT,
    ended_at TEXT,
    exclude_from_ai INTEGER NOT NULL DEFAULT 0,
    notes TEXT,
    scope_decision TEXT NOT NULL DEFAULT 'unknown',
    provenance_json TEXT NOT NULL DEFAULT '{}',
    is_deleted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_activities_engagement_time ON activities(engagement_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_activities_type ON activities(engagement_id, activity_type);
CREATE INDEX IF NOT EXISTS idx_activities_tool ON activities(engagement_id, source_tool);

CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    asset_type TEXT NOT NULL,
    original_value TEXT NOT NULL,
    canonical_value TEXT NOT NULL,
    source_activity_id TEXT REFERENCES activities(id) ON DELETE SET NULL,
    import_id TEXT REFERENCES imports(id) ON DELETE SET NULL,
    confidence REAL NOT NULL DEFAULT 1.0,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    is_deleted INTEGER NOT NULL DEFAULT 0,
    UNIQUE(engagement_id, asset_type, canonical_value)
);

CREATE INDEX IF NOT EXISTS idx_assets_engagement ON assets(engagement_id, asset_type);
CREATE INDEX IF NOT EXISTS idx_assets_canonical ON assets(engagement_id, canonical_value);

CREATE TABLE IF NOT EXISTS asset_observations (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    source_activity_id TEXT REFERENCES activities(id) ON DELETE SET NULL,
    import_id TEXT REFERENCES imports(id) ON DELETE SET NULL,
    observed_value TEXT NOT NULL,
    source_tool TEXT,
    confidence REAL NOT NULL DEFAULT 1.0,
    observed_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_asset_obs_asset ON asset_observations(asset_id, observed_at DESC);

CREATE TABLE IF NOT EXISTS asset_relationships (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    source_asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    target_asset_id TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    relationship_type TEXT NOT NULL,
    source_activity_id TEXT REFERENCES activities(id) ON DELETE SET NULL,
    confidence REAL NOT NULL DEFAULT 1.0,
    created_at TEXT NOT NULL,
    UNIQUE(engagement_id, source_asset_id, target_asset_id, relationship_type)
);

CREATE INDEX IF NOT EXISTS idx_asset_rel_engagement ON asset_relationships(engagement_id);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    asset_id TEXT REFERENCES assets(id) ON DELETE SET NULL,
    source_activity_id TEXT REFERENCES activities(id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    summary TEXT,
    severity TEXT NOT NULL,
    validation_status TEXT NOT NULL,
    status TEXT NOT NULL,
    description TEXT,
    impact TEXT,
    remediation TEXT,
    references_json TEXT NOT NULL DEFAULT '[]',
    exclude_from_ai INTEGER NOT NULL DEFAULT 0,
    is_deleted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_engagement ON findings(engagement_id, status, severity);
CREATE INDEX IF NOT EXISTS idx_findings_asset ON findings(asset_id);

CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    finding_id TEXT REFERENCES findings(id) ON DELETE SET NULL,
    activity_id TEXT REFERENCES activities(id) ON DELETE SET NULL,
    filename TEXT NOT NULL,
    content_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    vault_ref TEXT NOT NULL,
    redacted_vault_ref TEXT,
    sha256 TEXT NOT NULL,
    evidence_type TEXT NOT NULL,
    redaction_status TEXT NOT NULL,
    redaction_policy TEXT,
    redacted_by TEXT,
    redacted_at TEXT,
    encrypted INTEGER NOT NULL DEFAULT 1,
    exclude_from_ai INTEGER NOT NULL DEFAULT 0,
    is_deleted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_evidence_engagement ON evidence(engagement_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_evidence_finding ON evidence(finding_id);
CREATE INDEX IF NOT EXISTS idx_evidence_activity ON evidence(activity_id);

CREATE TABLE IF NOT EXISTS notes_tasks (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    item_type TEXT NOT NULL DEFAULT 'note',
    title TEXT NOT NULL,
    body TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    asset_id TEXT REFERENCES assets(id) ON DELETE SET NULL,
    finding_id TEXT REFERENCES findings(id) ON DELETE SET NULL,
    due_date TEXT,
    exclude_from_ai INTEGER NOT NULL DEFAULT 0,
    is_deleted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_notes_tasks_engagement ON notes_tasks(engagement_id, item_type, status);

CREATE TABLE IF NOT EXISTS integrations (
    id TEXT PRIMARY KEY,
    connector_type TEXT NOT NULL UNIQUE,
    config_json TEXT NOT NULL DEFAULT '{}',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_sync_at TEXT,
    health_status TEXT NOT NULL DEFAULT 'ready'
);

CREATE TABLE IF NOT EXISTS paired_devices (
    id TEXT PRIMARY KEY,
    device_name TEXT NOT NULL,
    platform TEXT NOT NULL,
    collector_version TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0,
    last_seen_at TEXT,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS collector_idempotency (
    event_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    engagement_id TEXT NOT NULL,
    activity_id TEXT NOT NULL,
    received_at TEXT NOT NULL,
    PRIMARY KEY (device_id, event_id)
);

CREATE TABLE IF NOT EXISTS ai_conversations (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    provider_route TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ai_conv_engagement ON ai_conversations(engagement_id, created_at DESC);

CREATE TABLE IF NOT EXISTS ai_messages (
    id TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL REFERENCES ai_conversations(id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    content TEXT NOT NULL,
    structured_json TEXT,
    source_references_json TEXT NOT NULL DEFAULT '[]',
    model_metadata_json TEXT NOT NULL DEFAULT '{}',
    sensitivity_decision TEXT NOT NULL DEFAULT 'sensitive',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ai_msg_conv ON ai_messages(conversation_id, created_at ASC);

CREATE TABLE IF NOT EXISTS audit_events (
    id TEXT PRIMARY KEY,
    engagement_id TEXT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    object_type TEXT NOT NULL,
    object_id TEXT,
    outcome TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_engagement_time ON audit_events(engagement_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_events(action, created_at DESC);

CREATE TABLE IF NOT EXISTS tags (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS entity_tags (
    tag_id TEXT NOT NULL REFERENCES tags(id) ON DELETE CASCADE,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    PRIMARY KEY (tag_id, entity_type, entity_id)
);

CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value_json TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
