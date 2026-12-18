-- 003_v2_graph_intelligence.sql
-- Pentest Memory v2.0: Knowledge Graph, Temporal Replay, Hypotheses, Retests,
-- Correlation Suggestions, Credentials Vault, Checklists, Bookmarks, and KB.

CREATE TABLE IF NOT EXISTS graph_edges (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    source_type TEXT NOT NULL,
    source_id TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    relationship_type TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 1.0,
    validation_status TEXT NOT NULL DEFAULT 'confirmed',
    source_activity_id TEXT REFERENCES activities(id) ON DELETE SET NULL,
    source_evidence_id TEXT REFERENCES evidence(id) ON DELETE SET NULL,
    provenance TEXT NOT NULL DEFAULT 'manual',
    rationale TEXT,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    valid_from TEXT NOT NULL,
    valid_to TEXT,
    UNIQUE(engagement_id, source_type, source_id, target_type, target_id, relationship_type)
);

CREATE INDEX IF NOT EXISTS idx_graph_edges_eng ON graph_edges(engagement_id, validation_status);
CREATE INDEX IF NOT EXISTS idx_graph_edges_src ON graph_edges(engagement_id, source_type, source_id);
CREATE INDEX IF NOT EXISTS idx_graph_edges_dst ON graph_edges(engagement_id, target_type, target_id);

CREATE TABLE IF NOT EXISTS hypotheses (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'proposed',
    confidence REAL NOT NULL DEFAULT 0.5,
    linked_asset_id TEXT REFERENCES assets(id) ON DELETE SET NULL,
    promoted_finding_id TEXT REFERENCES findings(id) ON DELETE SET NULL,
    is_deleted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_hypotheses_eng ON hypotheses(engagement_id, status);

CREATE TABLE IF NOT EXISTS hypothesis_evidence (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    hypothesis_id TEXT NOT NULL REFERENCES hypotheses(id) ON DELETE CASCADE,
    evidence_id TEXT REFERENCES evidence(id) ON DELETE CASCADE,
    activity_id TEXT REFERENCES activities(id) ON DELETE CASCADE,
    relation TEXT NOT NULL DEFAULT 'supports',
    notes TEXT,
    reviewer TEXT NOT NULL DEFAULT 'user',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_hyp_ev_hyp ON hypothesis_evidence(hypothesis_id);

CREATE TABLE IF NOT EXISTS investigation_tasks (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    linked_entity_type TEXT,
    linked_entity_id TEXT,
    task TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    priority TEXT NOT NULL DEFAULT 'medium',
    source TEXT NOT NULL DEFAULT 'manual',
    due_date TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_inv_tasks_eng ON investigation_tasks(engagement_id, status);

CREATE TABLE IF NOT EXISTS retest_records (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    result TEXT NOT NULL,
    activity_id TEXT REFERENCES activities(id) ON DELETE SET NULL,
    evidence_id TEXT REFERENCES evidence(id) ON DELETE SET NULL,
    notes TEXT,
    retested_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_retest_finding ON retest_records(finding_id, retested_at DESC);

CREATE TABLE IF NOT EXISTS correlation_suggestions (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    suggestion_type TEXT NOT NULL,
    source_type TEXT NOT NULL,
    source_id TEXT NOT NULL,
    target_type TEXT NOT NULL,
    target_id TEXT NOT NULL,
    relationship_type TEXT NOT NULL,
    rationale TEXT NOT NULL,
    confidence REAL NOT NULL DEFAULT 0.65,
    status TEXT NOT NULL DEFAULT 'pending',
    source_records_json TEXT NOT NULL DEFAULT '[]',
    decision_reason TEXT,
    created_at TEXT NOT NULL,
    reviewed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_corr_eng_status ON correlation_suggestions(engagement_id, status);

CREATE TABLE IF NOT EXISTS graph_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    payload_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_graph_events_eng ON graph_events(engagement_id, seq);

CREATE TABLE IF NOT EXISTS credentials (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    asset_id TEXT REFERENCES assets(id) ON DELETE SET NULL,
    source_activity_id TEXT REFERENCES activities(id) ON DELETE SET NULL,
    label TEXT NOT NULL,
    username TEXT NOT NULL DEFAULT '',
    credential_type TEXT NOT NULL,
    vault_ref TEXT NOT NULL,
    notes TEXT,
    exclude_from_ai INTEGER NOT NULL DEFAULT 1,
    is_deleted INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_credentials_eng ON credentials(engagement_id, is_deleted);

CREATE TABLE IF NOT EXISTS checklist_items (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    framework TEXT NOT NULL,
    category TEXT NOT NULL,
    item_code TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'not_tested',
    linked_activity_id TEXT REFERENCES activities(id) ON DELETE SET NULL,
    linked_evidence_id TEXT REFERENCES evidence(id) ON DELETE SET NULL,
    notes TEXT,
    updated_at TEXT NOT NULL,
    UNIQUE(engagement_id, framework, item_code)
);

CREATE INDEX IF NOT EXISTS idx_checklist_eng ON checklist_items(engagement_id, framework, status);

CREATE TABLE IF NOT EXISTS investigation_bookmarks (
    id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    view_type TEXT NOT NULL DEFAULT 'graph',
    state_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kb_notes (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    category TEXT NOT NULL DEFAULT 'technique',
    tags TEXT NOT NULL DEFAULT '',
    content TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS finding_risk_overrides (
    finding_id TEXT PRIMARY KEY REFERENCES findings(id) ON DELETE CASCADE,
    override_score INTEGER NOT NULL,
    reason TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
