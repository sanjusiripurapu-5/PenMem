export type NavTab =
  | 'dashboard'
  | 'engagements'
  | 'graph'
  | 'assets'
  | 'activity'
  | 'findings'
  | 'evidence'
  | 'board'
  | 'replay'
  | 'ai'
  | 'timeline'
  | 'reports'
  | 'integrations'
  | 'settings';

export type EngagementType =
  | 'web_application'
  | 'network'
  | 'api'
  | 'active_directory'
  | 'cloud'
  | 'mobile'
  | 'internal_assessment'
  | 'lab'
  | 'custom';

export type EngagementStatus = 'planned' | 'active' | 'paused' | 'completed' | 'archived';

export interface Engagement {
  id: string;
  name: string;
  engagement_type: EngagementType;
  description: string | null;
  status: EngagementStatus;
  authorization_notes: string | null;
  client_reference: string | null;
  approved_window: string | null;
  rules_of_engagement: string | null;
  contact_notes: string | null;
  ai_cloud_opt_in: boolean;
  created_at: string;
  updated_at: string;
}

export interface ScopeEntry {
  id: string;
  engagement_id: string;
  target: string;
  target_type: 'domain' | 'url' | 'ip_address' | 'cidr' | 'hostname' | 'other';
  permission: 'allow' | 'exclude';
  exclusion_flag: boolean;
  notes: string | null;
  created_at: string;
}

export interface ScopeValidationResult {
  target: string;
  decision: 'in_scope' | 'excluded' | 'out_of_scope' | 'unknown';
  matched_entry_id: string | null;
  matched_target: string | null;
  reason: string;
  authorized: boolean;
}

export interface EngagementOverview {
  engagement: Engagement;
  counts: {
    scope_allow: number;
    scope_exclude: number;
    assets: number;
    activities: number;
    findings_open: number;
    findings_unverified: number;
    pending_tasks: number;
    evidence: number;
  };
  last_known_summary: string;
  handover_snapshot?: {
    last_activity: {
      id: string;
      activity_type: string;
      title: string;
      source_tool: string | null;
      target: string | null;
      created_at: string;
    } | null;
    recent_import: {
      id: string;
      source_tool: string;
      filename: string;
      created_at: string;
    } | null;
    changes_since_last_import: {
      baseline_filename: string;
      current_filename: string;
      newly_discovered_count: number;
      not_observed_this_time_count: number;
      changed_services_count: number;
    } | null;
    open_hypotheses_count: number;
    open_hypotheses: Array<{ id: string; title: string; status: string; confidence: number }>;
    important_discoveries: {
      open_findings: Array<{ id: string; title: string; severity: string; validation_status: string }>;
      recent_assets: Array<{ id: string; asset_type: string; canonical_value: string }>;
    };
    next_actions: string[];
  };
  recent_activities: Array<{
    id: string;
    activity_type: string;
    title: string;
    source_tool: string | null;
    target: string | null;
    scope_decision: string;
    created_at: string;
  }>;
  recent_assets: Array<{
    id: string;
    asset_type: string;
    original_value: string;
    canonical_value: string;
    last_seen_at: string;
  }>;
  open_findings: Array<{
    id: string;
    title: string;
    severity: string;
    validation_status: string;
    status: string;
    updated_at: string;
  }>;
  open_tasks: Array<{
    id: string;
    title: string;
    status: string;
    due_date: string | null;
    updated_at: string;
  }>;
}

export interface Activity {
  id: string;
  engagement_id: string;
  activity_type: string;
  title: string;
  source_tool: string | null;
  target: string | null;
  command_redacted: string | null;
  output_redacted: string | null;
  output_ref: string | null;
  retention_mode: 'full' | 'redacted' | 'metadata_only';
  exit_code: number | null;
  exclude_from_ai: boolean;
  notes: string | null;
  scope_decision: string;
  provenance_json: Record<string, unknown>;
  created_at: string;
}

export interface Asset {
  id: string;
  engagement_id: string;
  asset_type: string;
  original_value: string;
  canonical_value: string;
  source_activity_id: string | null;
  import_id: string | null;
  confidence: number;
  metadata: Record<string, unknown>;
  first_seen_at: string;
  last_seen_at: string;
}

export interface AssetDetail {
  asset: Asset;
  observations: Array<{
    id: string;
    observed_value: string;
    source_tool: string | null;
    confidence: number;
    observed_at: string;
    source_activity_id: string | null;
  }>;
  relationships: Array<{
    id: string;
    relationship_type: string;
    source_canonical: string;
    source_type: string;
    target_canonical: string;
    target_type: string;
  }>;
  findings: Array<{
    id: string;
    title: string;
    severity: string;
    validation_status: string;
    status: string;
  }>;
  activities: Array<{
    id: string;
    activity_type: string;
    title: string;
    source_tool: string | null;
    created_at: string;
  }>;
}

export interface Finding {
  id: string;
  engagement_id: string;
  asset_id: string | null;
  source_activity_id: string | null;
  title: string;
  summary: string | null;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  validation_status: 'unverified' | 'needs_validation' | 'confirmed' | 'rejected' | 'inconclusive';
  status: 'discovered' | 'triage' | 'validation' | 'documented' | 'remediation_pending' | 'retest' | 'closed' | 'reopened';
  description: string | null;
  impact: string | null;
  remediation: string | null;
  references: string[];
  exclude_from_ai: boolean;
  created_at: string;
  updated_at: string;
}

export interface Evidence {
  id: string;
  engagement_id: string;
  finding_id: string | null;
  activity_id: string | null;
  filename: string;
  content_type: string;
  size_bytes: number;
  sha256: string;
  evidence_type: string;
  redaction_status: string;
  redaction_policy: string | null;
  redacted_by: string | null;
  redacted_at: string | null;
  has_redacted_derivative: boolean;
  encrypted: boolean;
  exclude_from_ai: boolean;
  created_at: string;
}

export interface NoteTask {
  id: string;
  engagement_id: string;
  item_type: 'note' | 'task';
  title: string;
  body: string;
  status: 'open' | 'in_progress' | 'done' | 'archived';
  asset_id: string | null;
  finding_id: string | null;
  exclude_from_ai: boolean;
  created_at: string;
  updated_at: string;
}

export interface NmapPreviewResult {
  filename: string;
  source_sha256: string;
  parser_version: string;
  scan_info: Record<string, string>;
  counts: {
    hosts: number;
    services: number;
    existing_duplicates: number;
    excluded_targets: number;
    out_of_scope_targets: number;
  };
  duplicate_file_warning: boolean;
  hosts: Array<{
    primary_target: string;
    hostnames: string[];
    status: string;
    scope_decision: string;
    scope_reason: string;
    already_exists: boolean;
    services_count: number;
    open_ports_count: number;
    services: Array<{
      port: number;
      protocol: string;
      state: string;
      service: string;
      product: string | null;
      version: string | null;
    }>;
  }>;
}

export interface WindowsPreviewResult {
  filename: string;
  format: string;
  source_sha256: string;
  parser_version: string;
  counts: {
    hosts: number;
    services: number;
    excluded_targets: number;
    out_of_scope_targets: number;
  };
  hosts: Array<{
    primary_target: string;
    hostname: string;
    domain: string | null;
    os_name: string | null;
    ips: string[];
    ports_count: number;
    scope_decision: string;
    scope_reason: string;
  }>;
}

export interface BurpPreviewResult {
  filename: string;
  root_tag: string;
  source_sha256: string;
  parser_version: string;
  counts: {
    web_apps: number;
    endpoints: number;
    issues: number;
    excluded_targets: number;
  };
  hosts: Array<{ target: string; scope_decision: string }>;
  issues_preview: Array<{ name: string; severity: string; host: string; path: string }>;
}

export type AiCopilotMode =
  | 'engagement_analyst'
  | 'graph_analyst'
  | 'evidence_analyst'
  | 'finding_assistant'
  | 'retest_analyst';

export type AiUncertaintyLevel =
  | 'confirmed'
  | 'strongly_supported'
  | 'possible_hypothesis'
  | 'insufficient_information';

export interface AiStructuredResponse {
  conversation_id: string;
  message_id: string;
  mode?: AiCopilotMode;
  uncertainty?: AiUncertaintyLevel;
  provider_route: 'local_ollama' | 'local_extractive' | 'cloud_openai_compat';
  model_name: string;
  sensitivity: 'low_sensitivity' | 'sensitive' | 'highly_sensitive';
  cloud_used: boolean;
  answer: string;
  recorded_evidence: string[];
  interpretation: string;
  unknowns: string[];
  suggested_followup: string[];
  citations: Array<{
    ref_id: string;
    entity_type: string;
    entity_id: string;
    title: string;
    verified_exists: boolean;
  }>;
  sanitized_context_preview: string | null;
}

export interface SearchResultItem {
  entity_type: 'activity' | 'asset' | 'finding' | 'note_task';
  entity_id: string;
  engagement_id: string;
  title: string;
  snippet: string;
  subtitle: string | null;
  created_at: string;
}

export interface CollectorDevice {
  id: string;
  device_name: string;
  platform: string;
  collector_version: string;
  allowed_engagement_ids: string[];
  revoked: boolean;
  last_seen_at: string | null;
  created_at: string;
}

export interface DiagnosticsInfo {
  app_version: string;
  database_healthy: boolean;
  applied_migrations: string[];
  storage: { database_bytes: number; vault_bytes: number };
  engagements_count: number;
  active_collectors: number;
  last_import: { filename: string; source_tool: string; created_at: string } | null;
  ai: { ollama_available: boolean; ollama_models: string[]; cloud_ai_enabled: boolean };
}

export interface GraphNode {
  id: string;
  entity_type: string;
  entity_id: string;
  label: string;
  status: string;
  severity: string | null;
  created_at: string;
  meta: Record<string, unknown>;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  relationship_type: string;
  validation_status: 'confirmed' | 'inferred' | 'proposed' | 'rejected' | 'contradicted';
  confidence: number;
  provenance: string;
  source_activity_id?: string | null;
  source_evidence_id?: string | null;
  rationale: string | null;
  first_seen_at?: string;
  last_seen_at?: string;
}

export interface KnowledgeGraphData {
  engagement_id: string;
  view_mode?: 'all' | 'infrastructure' | 'evidence' | 'attack_path';
  view_guardrail?: string;
  total_nodes: number;
  total_edges: number;
  truncated: boolean;
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface HypothesisItem {
  id: string;
  engagement_id: string;
  title: string;
  description: string;
  status: 'proposed' | 'investigating' | 'supported' | 'rejected' | 'inconclusive';
  confidence: number;
  linked_asset_id: string | null;
  promoted_finding_id: string | null;
  created_at: string;
  updated_at: string;
  evidence_links: Array<{
    id: string;
    evidence_id: string | null;
    filename: string | null;
    relation: 'supports' | 'contradicts';
    notes: string | null;
  }>;
}

export interface CorrelationSuggestion {
  id: string;
  suggestion_type: string;
  source_type: string;
  source_id: string;
  target_type: string;
  target_id: string;
  relationship_type: string;
  rationale: string;
  confidence: number;
  status: 'pending' | 'accepted' | 'rejected';
}

export interface IntelligenceSummary {
  engagement_progress_score?: number;
  coverage_score: number;
  coverage_disclaimer: string;
  coverage_factors: Record<string, number>;
  gaps: {
    unassessed_services: Array<{ id: string; canonical_value: string }>;
    findings_without_evidence: Array<{ id: string; title: string; severity: string }>;
    unvalidated_findings: Array<{ id: string; title: string; validation_status: string }>;
    open_hypotheses_count: number;
  };
  root_cause_clusters: Array<{ group: string; count: number; findings: Array<{ id: string; title: string; severity: string }> }>;
  prioritized_findings: Array<{
    finding_id: string;
    title: string;
    severity: string;
    validation_status: string;
    lifecycle_status: string;
    evidence_count: number;
    computed_score: number;
    final_score: number;
    factors: Record<string, number>;
  }>;
  recommendations: string[];
  suggested_tasks?: Array<{
    title: string;
    rationale: string;
    service: string;
    target: string;
    source_asset_id: string;
    source_activity_id: string | null;
  }>;
}

export interface CredentialItem {
  id: string;
  engagement_id: string;
  asset_id: string | null;
  label: string;
  username: string;
  credential_type: string;
  notes: string | null;
  exclude_from_ai: boolean;
  masked_preview: string;
  created_at: string;
}

export interface ChecklistItem {
  id: string;
  engagement_id: string;
  framework: string;
  category: string;
  item_code: string;
  title: string;
  description: string;
  status: 'not_tested' | 'in_progress' | 'tested' | 'not_applicable';
  linked_activity_id: string | null;
  linked_evidence_id: string | null;
  notes: string | null;
  updated_at: string;
}
