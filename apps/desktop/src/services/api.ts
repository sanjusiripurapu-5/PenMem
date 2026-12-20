import type {
  Activity,
  AiCopilotMode,
  AiStructuredResponse,
  Asset,
  AssetDetail,
  BurpPreviewResult,
  ChecklistItem,
  CollectorDevice,
  CorrelationSuggestion,
  CredentialItem,
  DiagnosticsInfo,
  Engagement,
  EngagementOverview,
  Evidence,
  Finding,
  HypothesisItem,
  IntelligenceSummary,
  KnowledgeGraphData,
  NmapPreviewResult,
  NoteTask,
  ScopeEntry,
  ScopeValidationResult,
  SearchResultItem,
  WindowsPreviewResult,
} from '../types/api';

const BASE = '/api/v1';

let cachedToken: string | null = null;

export async function resolveLocalApiToken(): Promise<string> {
  if (cachedToken) return cachedToken;
  const envToken = (import.meta as unknown as { env?: Record<string, string> }).env?.VITE_PM_LOCAL_TOKEN;
  if (envToken) {
    cachedToken = envToken;
    return envToken;
  }
  const stored = typeof sessionStorage !== 'undefined' ? sessionStorage.getItem('pm_local_api_token') : null;
  if (stored) {
    cachedToken = stored;
    return stored;
  }
  const tauri = (window as unknown as { __TAURI_INTERNALS__?: { invoke?: (cmd: string) => Promise<string> } }).__TAURI_INTERNALS__;
  if (tauri?.invoke) {
    try {
      const tok = await tauri.invoke('get_local_api_token');
      if (tok) {
        cachedToken = tok;
        return tok;
      }
    } catch {
      // ignore if outside tauri
    }
  }
  return '';
}

export function setSessionLocalApiToken(token: string): void {
  cachedToken = token.trim();
  if (typeof sessionStorage !== 'undefined') {
    if (cachedToken) {
      sessionStorage.setItem('pm_local_api_token', cachedToken);
    } else {
      sessionStorage.removeItem('pm_local_api_token');
    }
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const token = await resolveLocalApiToken();
  const resp = await fetch(`${BASE}${path}`, {
    ...init,
    headers: {
      ...(init?.body instanceof FormData ? {} : { 'Content-Type': 'application/json' }),
      ...(token ? { 'X-PM-Local-Token': token } : {}),
      ...(init?.headers ?? {}),
    },
  });
  if (!resp.ok) {
    let message = `HTTP ${resp.status}`;
    let parsedDetail = false;
    try {
      const data = await resp.json();
      if (data?.detail) {
        message = typeof data.detail === 'string' ? data.detail : JSON.stringify(data.detail);
        parsedDetail = true;
      }
    } catch {
      // ignore non-json error body
    }
    if (resp.status === 401) {
      message = 'Unauthorized (HTTP 401): Enter the session API token printed by the backend, or launch via .\\scripts\\dev.ps1.';
    } else if (!parsedDetail && (resp.status === 500 || resp.status === 502 || resp.status === 504)) {
      message =
        'Backend API is not reachable on http://127.0.0.1:8742. Start it from C:\\PROJECTS\\PenMem with .\\scripts\\start-backend.ps1 (or run .\\scripts\\dev.ps1) and retry.';
    }
    throw new Error(message);
  }
  return resp.json() as Promise<T>;
}

export async function downloadAuthenticated(path: string, fallbackFilename: string): Promise<void> {
  const token = await resolveLocalApiToken();
  const resp = await fetch(`${BASE}${path}`, {
    headers: token ? { 'X-PM-Local-Token': token } : {},
  });
  if (!resp.ok) {
    throw new Error(`Download failed (HTTP ${resp.status})`);
  }
  const blob = await resp.blob();
  const cd = resp.headers.get('Content-Disposition') ?? '';
  const match = cd.match(/filename="([^"]+)"/);
  const filename = match?.[1] ?? fallbackFilename;
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export function subscribeGraphEvents(
  engId: string,
  onEvent: (ev: { seq: number; event_type: string }) => void,
): () => void {
  const controller = new AbortController();
  let lastSeq = 0;

  const connect = async () => {
    while (!controller.signal.aborted) {
      try {
        const token = await resolveLocalApiToken();
        const resp = await fetch(`${BASE}/engagements/${engId}/events/stream?since_seq=${lastSeq}`, {
          headers: {
            ...(token ? { 'X-PM-Local-Token': token } : {}),
            ...(lastSeq > 0 ? { 'Last-Event-ID': String(lastSeq) } : {}),
          },
          signal: controller.signal,
        });
        if (!resp.ok || !resp.body) {
          await new Promise((r) => setTimeout(r, 3000));
          continue;
        }
        const reader = resp.body.getReader();
        const decoder = new TextDecoder();
        let buffer = '';
        while (!controller.signal.aborted) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const frames = buffer.split('\n\n');
          buffer = frames.pop() ?? '';
          for (const frame of frames) {
            const dataLine = frame
              .split('\n')
              .find((l) => l.startsWith('data:'));
            if (!dataLine) continue;
            try {
              const parsed = JSON.parse(dataLine.slice(5).trim()) as { seq: number; event_type: string };
              if (typeof parsed.seq === 'number') {
                lastSeq = Math.max(lastSeq, parsed.seq);
              }
              onEvent(parsed);
            } catch {
              // ignore heartbeat/malformed frame
            }
          }
        }
      } catch {
        if (controller.signal.aborted) break;
        await new Promise((r) => setTimeout(r, 3000));
      }
    }
  };

  void connect();
  return () => controller.abort();
}

export const api = {
  health: () => request<{ status: string; version: string }>('/health'),
  diagnostics: () => request<DiagnosticsInfo>('/diagnostics'),

  // Engagements
  listEngagements: (includeArchived = true) =>
    request<Engagement[]>(`/engagements?include_archived=${includeArchived}`),
  createEngagement: (body: Partial<Engagement> & { name: string }) =>
    request<Engagement>('/engagements', { method: 'POST', body: JSON.stringify(body) }),
  updateEngagement: (id: string, body: Partial<Engagement>) =>
    request<Engagement>(`/engagements/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  archiveEngagement: (id: string) =>
    request<Engagement>(`/engagements/${id}/archive`, { method: 'POST' }),
  reopenEngagement: (id: string) =>
    request<Engagement>(`/engagements/${id}/reopen`, { method: 'POST' }),
  getOverview: (id: string) => request<EngagementOverview>(`/engagements/${id}/overview`),

  // Scope
  listScope: (engId: string) => request<ScopeEntry[]>(`/engagements/${engId}/scope`),
  addScope: (engId: string, body: { target: string; target_type: string; exclusion_flag: boolean; notes?: string }) =>
    request<ScopeEntry>(`/engagements/${engId}/scope`, { method: 'POST', body: JSON.stringify(body) }),
  removeScope: (engId: string, entryId: string) =>
    request<{ deleted: boolean }>(`/engagements/${engId}/scope/${entryId}`, { method: 'DELETE' }),
  validateScope: (engId: string, target: string) =>
    request<ScopeValidationResult>(`/engagements/${engId}/scope/validate`, {
      method: 'POST',
      body: JSON.stringify({ target }),
    }),

  // Activities & Notes & Timeline
  listActivities: (engId: string, params?: { activity_type?: string; source_tool?: string }) => {
    const q = new URLSearchParams();
    if (params?.activity_type) q.set('activity_type', params.activity_type);
    if (params?.source_tool) q.set('source_tool', params.source_tool);
    return request<{ total: number; items: Activity[] }>(`/engagements/${engId}/activities?${q.toString()}`);
  },
  createActivity: (
    engId: string,
    body: {
      activity_type: string;
      title: string;
      source_tool?: string;
      target?: string;
      command_raw?: string;
      output_raw?: string;
      retention_mode?: string;
      exclude_from_ai?: boolean;
      notes?: string;
    },
  ) => request<Activity>(`/engagements/${engId}/activities`, { method: 'POST', body: JSON.stringify(body) }),
  updateActivity: (engId: string, actId: string, body: Partial<Activity>) =>
    request<Activity>(`/engagements/${engId}/activities/${actId}`, { method: 'PATCH', body: JSON.stringify(body) }),
  listTimeline: (engId: string) =>
    request<Array<{ kind: string; id: string; title: string; subtitle: string; target: string | null; status: string; timestamp: string }>>(
      `/engagements/${engId}/timeline`,
    ),
  listNotes: (engId: string) => request<NoteTask[]>(`/engagements/${engId}/notes`),
  createNote: (engId: string, body: { item_type: 'note' | 'task'; title: string; body: string; status?: string }) =>
    request<NoteTask>(`/engagements/${engId}/notes`, { method: 'POST', body: JSON.stringify(body) }),
  updateNote: (engId: string, noteId: string, body: { status?: string; title?: string; body?: string }) =>
    request<NoteTask>(`/engagements/${engId}/notes/${noteId}`, { method: 'PATCH', body: JSON.stringify(body) }),

  // Nmap Import
  previewNmap: (engId: string, file: File) => {
    const fd = new FormData();
    fd.append('file', file);
    return request<NmapPreviewResult>(`/engagements/${engId}/imports/nmap/preview`, { method: 'POST', body: fd });
  },
  commitNmap: (engId: string, file: File, skipExcluded = true, retainRawEvidence = true) => {
    const fd = new FormData();
    fd.append('file', file);
    fd.append('skip_excluded', String(skipExcluded));
    fd.append('retain_raw_evidence', String(retainRawEvidence));
    return request<Record<string, unknown>>(`/engagements/${engId}/imports/nmap/commit`, { method: 'POST', body: fd });
  },

  // Windows Recon Import
  previewWindows: (engId: string, file: File) => {
    const fd = new FormData();
    fd.append('file', file);
    return request<WindowsPreviewResult>(`/engagements/${engId}/imports/windows/preview`, { method: 'POST', body: fd });
  },
  commitWindows: (engId: string, file: File, skipExcluded = true, retainRawEvidence = true) => {
    const fd = new FormData();
    fd.append('file', file);
    fd.append('skip_excluded', String(skipExcluded));
    fd.append('retain_raw_evidence', String(retainRawEvidence));
    return request<Record<string, unknown>>(`/engagements/${engId}/imports/windows/commit`, { method: 'POST', body: fd });
  },

  // Burp Suite XML Import
  previewBurp: (engId: string, file: File) => {
    const fd = new FormData();
    fd.append('file', file);
    return request<BurpPreviewResult>(`/engagements/${engId}/imports/burp/preview`, { method: 'POST', body: fd });
  },
  commitBurp: (
    engId: string,
    file: File,
    skipExcluded = true,
    importIssuesAsUnverified = true,
    retainRawEvidence = true,
  ) => {
    const fd = new FormData();
    fd.append('file', file);
    fd.append('skip_excluded', String(skipExcluded));
    fd.append('import_issues_as_unverified', String(importIssuesAsUnverified));
    fd.append('retain_raw_evidence', String(retainRawEvidence));
    return request<Record<string, unknown>>(`/engagements/${engId}/imports/burp/commit`, { method: 'POST', body: fd });
  },

  // Assets
  listAssets: (engId: string, assetType?: string) =>
    request<{ total: number; items: Asset[] }>(
      `/engagements/${engId}/assets${assetType ? `?asset_type=${encodeURIComponent(assetType)}` : ''}`,
    ),
  getAssetDetail: (engId: string, assetId: string) =>
    request<AssetDetail>(`/engagements/${engId}/assets/${assetId}`),

  // Findings
  listFindings: (engId: string) => request<Finding[]>(`/engagements/${engId}/findings`),
  createFinding: (engId: string, body: Partial<Finding> & { title: string }) =>
    request<Finding>(`/engagements/${engId}/findings`, { method: 'POST', body: JSON.stringify(body) }),
  updateFinding: (engId: string, findingId: string, body: Partial<Finding>) =>
    request<Finding>(`/engagements/${engId}/findings/${findingId}`, { method: 'PATCH', body: JSON.stringify(body) }),

  // Evidence
  listEvidence: (engId: string) => request<Evidence[]>(`/engagements/${engId}/evidence`),
  uploadEvidence: (
    engId: string,
    file: File,
    opts: { evidence_type: string; finding_id?: string; activity_id?: string; exclude_from_ai?: boolean },
  ) => {
    const fd = new FormData();
    fd.append('file', file);
    fd.append('evidence_type', opts.evidence_type);
    if (opts.finding_id) fd.append('finding_id', opts.finding_id);
    if (opts.activity_id) fd.append('activity_id', opts.activity_id);
    fd.append('exclude_from_ai', String(Boolean(opts.exclude_from_ai)));
    return request<Evidence>(`/engagements/${engId}/evidence`, { method: 'POST', body: fd });
  },
  verifyEvidence: (engId: string, evId: string) =>
    request<{ evidence_id: string; stored_sha256: string; computed_sha256: string; verified: boolean; checked_at: string }>(
      `/engagements/${engId}/evidence/${evId}/verify`,
      { method: 'POST' },
    ),
  previewEvidence: (engId: string, evId: string, preferRedacted = true) =>
    request<{ evidence: Evidence; is_redacted_derivative: boolean; is_text: boolean; preview_text: string }>(
      `/engagements/${engId}/evidence/${evId}/preview?prefer_redacted=${preferRedacted}`,
    ),

  // Search & AI
  search: (q: string, engagementId?: string, entityType?: string) => {
    const p = new URLSearchParams({ q });
    if (engagementId) p.set('engagement_id', engagementId);
    if (entityType) p.set('entity_type', entityType);
    return request<{ query: string; total: number; items: SearchResultItem[] }>(`/search?${p.toString()}`);
  },
  previewAi: (body: { engagement_id: string; question: string; mode?: AiCopilotMode; allow_cloud: boolean }) =>
    request<{
      sensitivity: string;
      provider_route: string;
      cloud_allowed: boolean;
      reason: string;
      ollama_available: boolean;
      records_included: number;
      records_excluded_by_user: number;
      sanitized_preview: string;
    }>('/ai/preview', { method: 'POST', body: JSON.stringify(body) }),
  askAi: (body: {
    engagement_id: string;
    conversation_id?: string;
    question: string;
    mode?: AiCopilotMode;
    allow_cloud: boolean;
  }) => request<AiStructuredResponse>('/ai/ask', { method: 'POST', body: JSON.stringify(body) }),
  listConversations: (engId: string) =>
    request<Array<{ id: string; title: string; provider_route: string; created_at: string; messages: Array<{ id: string; role: string; content: string; structured: AiStructuredResponse | null; created_at: string }> }>>(
      `/ai/conversations?engagement_id=${engId}`,
    ),

  // Collector & Settings & Audit
  listDevices: () => request<CollectorDevice[]>('/collector/devices'),
  pairDevice: (body: { device_name: string; platform: string; allowed_engagement_ids: string[] }) =>
    request<{ device_id: string; device_name: string; device_token: string; allowed_engagement_ids: string[]; created_at: string }>('/collector/pair', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  revokeDevice: (id: string) => request<{ revoked: boolean }>(`/collector/devices/${id}/revoke`, { method: 'POST' }),
  deleteDevice: (id: string) => request<{ deleted: boolean }>(`/collector/devices/${id}`, { method: 'DELETE' }),
  listIntegrations: () =>
    request<Array<{ id: string; connector_type: string; enabled: boolean; health_status: string; config: Record<string, unknown> }>>(
      '/integrations',
    ),
  getSettings: () =>
    request<{
      ollama_url: string;
      ollama_model: string;
      cloud_ai_enabled: boolean;
      cloud_endpoint_url: string;
      cloud_model: string;
      cloud_api_key_configured: boolean;
      auto_redact_on_import: boolean;
    }>('/settings'),
  updateSettings: (body: Record<string, unknown>) =>
    request<Record<string, unknown>>('/settings', { method: 'PATCH', body: JSON.stringify(body) }),
  listAudit: (engId?: string) =>
    request<Array<{ id: string; actor: string; action: string; object_type: string; outcome: string; created_at: string; metadata: Record<string, unknown> }>>(
      `/audit${engId ? `?engagement_id=${engId}` : ''}`,
    ),
  restoreBackup: (file: File) => {
    const fd = new FormData();
    fd.append('file', file);
    return request<{ restored: boolean; vault_files_restored: number }>('/backup/restore', { method: 'POST', body: fd });
  },

  // --- v2 Knowledge Graph, Temporal, Intelligence, Credentials, Checklists, Reports & Plugins ---
  getGraph: (
    engId: string,
    opts?: {
      view?: 'all' | 'infrastructure' | 'evidence' | 'attack_path';
      centerKey?: string;
      depth?: number;
      nodeTypes?: string;
      validationStates?: string;
      search?: string;
      asOf?: string;
    },
  ) => {
    const p = new URLSearchParams();
    if (opts?.view) p.set('view', opts.view);
    if (opts?.centerKey) p.set('center_key', opts.centerKey);
    if (opts?.depth) p.set('depth', String(opts.depth));
    if (opts?.nodeTypes) p.set('node_types', opts.nodeTypes);
    if (opts?.validationStates) p.set('validation_states', opts.validationStates);
    if (opts?.search) p.set('search', opts.search);
    if (opts?.asOf) p.set('as_of', opts.asOf);
    return request<KnowledgeGraphData>(`/engagements/${engId}/graph?${p.toString()}`);
  },
  getEvidenceCorrelations: (engId: string) =>
    request<{
      total_evidence: number;
      exact_duplicates: Array<{ sha256: string; count: number; items: Array<{ id: string; filename: string; created_at: string }> }>;
      modified_versions: Array<{ filename: string; distinct_hashes: number; items: Array<{ id: string; sha256: string; created_at: string }> }>;
    }>(`/engagements/${engId}/evidence/correlations`),
  findPaths: (engId: string, sourceKey: string, targetKey: string, includeHypothetical = true) =>
    request<Array<{ path_type: string; hops: number; explanation: string; nodes: Array<{ id: string; label: string }> }>>(
      `/engagements/${engId}/graph/paths?source_key=${encodeURIComponent(sourceKey)}&target_key=${encodeURIComponent(targetKey)}&include_hypothetical=${includeHypothetical}`,
    ),
  getTemporalDiff: (engId: string, baselineId?: string, currentId?: string) => {
    const p = new URLSearchParams();
    if (baselineId) p.set('baseline_import_id', baselineId);
    if (currentId) p.set('current_import_id', currentId);
    return request<Record<string, unknown>>(`/engagements/${engId}/temporal/diff?${p.toString()}`);
  },
  getReplay: (engId: string, asOf?: string) =>
    request<{
      as_of: string | null;
      frames: Array<{ timestamp: string; event_kind: string; id: string; label: string; detail: string }>;
      snapshot_counts: { nodes: number; edges: number };
      graph: KnowledgeGraphData;
    }>(`/engagements/${engId}/temporal/replay${asOf ? `?as_of=${encodeURIComponent(asOf)}` : ''}`),

  getIntelligenceSummary: (engId: string) =>
    request<IntelligenceSummary>(`/engagements/${engId}/intelligence/summary`),
  generateCorrelations: (engId: string) =>
    request<{ generated: number }>(`/engagements/${engId}/intelligence/correlations/generate`, { method: 'POST' }),
  listCorrelations: (engId: string) =>
    request<CorrelationSuggestion[]>(`/engagements/${engId}/intelligence/correlations`),
  reviewCorrelation: (engId: string, id: string, decision: 'accepted' | 'rejected', reason = '') =>
    request<CorrelationSuggestion>(`/engagements/${engId}/intelligence/correlations/${id}/review`, {
      method: 'POST',
      body: JSON.stringify({ decision, reason }),
    }),

  listHypotheses: (engId: string) => request<HypothesisItem[]>(`/engagements/${engId}/hypotheses`),
  createHypothesis: (engId: string, body: { title: string; description: string; confidence: number; linked_asset_id?: string | null }) =>
    request<HypothesisItem>(`/engagements/${engId}/hypotheses`, { method: 'POST', body: JSON.stringify(body) }),
  updateHypothesis: (engId: string, id: string, body: { status?: string; confidence?: number; description?: string }) =>
    request<HypothesisItem>(`/engagements/${engId}/hypotheses/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  promoteHypothesis: (engId: string, id: string, severity = 'medium') =>
    request<Finding>(`/engagements/${engId}/hypotheses/${id}/promote`, { method: 'POST', body: JSON.stringify({ severity }) }),

  listRetests: (engId: string, findingId: string) =>
    request<Array<{ id: string; result: string; notes: string | null; retested_at: string }>>(
      `/engagements/${engId}/findings/${findingId}/retests`,
    ),
  recordRetest: (engId: string, findingId: string, body: { result: string; notes?: string }) =>
    request<{ regression_detected: boolean }>(`/engagements/${engId}/findings/${findingId}/retests`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  listCredentials: (engId: string) => request<CredentialItem[]>(`/engagements/${engId}/credentials`),
  createCredential: (
    engId: string,
    body: { label: string; username: string; credential_type: string; secret_value: string; asset_id?: string | null; notes?: string },
  ) => request<CredentialItem>(`/engagements/${engId}/credentials`, { method: 'POST', body: JSON.stringify(body) }),
  revealCredential: (engId: string, credId: string) =>
    request<{ id: string; secret: string }>(`/engagements/${engId}/credentials/${credId}/reveal`, { method: 'POST' }),
  deleteCredential: (engId: string, credId: string) =>
    request<{ deleted: boolean }>(`/engagements/${engId}/credentials/${credId}`, { method: 'DELETE' }),

  listChecklistFrameworks: () =>
    request<Array<{ id: string; name: string; items_count: number }>>('/checklists/frameworks'),
  listChecklists: (engId: string) => request<ChecklistItem[]>(`/engagements/${engId}/checklists`),
  seedChecklist: (engId: string, framework: string) =>
    request<ChecklistItem[]>(`/engagements/${engId}/checklists/seed/${framework}`, { method: 'POST' }),
  updateChecklist: (engId: string, itemId: string, body: { status?: string; notes?: string }) =>
    request<ChecklistItem>(`/engagements/${engId}/checklists/${itemId}`, { method: 'PATCH', body: JSON.stringify(body) }),

  listFindingTemplates: () =>
    request<Array<{ id: string; title: string; severity: string; cvss_vector: string; description: string; impact: string; remediation: string }>>(
      '/tools/finding-templates',
    ),
  calculateCvss: (metrics: Record<string, string>) =>
    request<{ score: number; severity: string; vector: string }>('/tools/cvss31', {
      method: 'POST',
      body: JSON.stringify(metrics),
    }),
  runUtility: (operation: string, payload: string) =>
    request<{ operation: string; result: string }>('/tools/utility', {
      method: 'POST',
      body: JSON.stringify({ operation, payload }),
    }),
  listKb: (q?: string) =>
    request<Array<{ id: string; title: string; category: string; tags: string; content: string; updated_at: string }>>(
      `/kb${q ? `?q=${encodeURIComponent(q)}` : ''}`,
    ),
  createKb: (body: { title: string; category: string; tags: string; content: string }) =>
    request<{ id: string }>('/kb', { method: 'POST', body: JSON.stringify(body) }),
  listBookmarks: (engId: string) =>
    request<Array<{ id: string; name: string; view_type: string; state: Record<string, unknown> }>>(
      `/engagements/${engId}/bookmarks`,
    ),
  createBookmark: (engId: string, body: { name: string; view_type: string; state: Record<string, unknown> }) =>
    request<{ id: string }>(`/engagements/${engId}/bookmarks`, { method: 'POST', body: JSON.stringify(body) }),

  previewPluginImport: (engId: string, tool: string, file: File) => {
    const fd = new FormData();
    fd.append('file', file);
    return request<Record<string, unknown>>(`/engagements/${engId}/imports/${tool}/preview`, { method: 'POST', body: fd });
  },
  commitPluginImport: (engId: string, tool: string, file: File, skipExcluded = true, retainRaw = true) => {
    const fd = new FormData();
    fd.append('file', file);
    fd.append('skip_excluded', String(skipExcluded));
    fd.append('retain_raw_evidence', String(retainRaw));
    return request<Record<string, unknown>>(`/engagements/${engId}/imports/${tool}/commit`, { method: 'POST', body: fd });
  },
};
