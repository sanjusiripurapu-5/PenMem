import React, { useCallback, useEffect, useRef, useState } from 'react';
import { AppLayout } from './layouts/AppLayout';
import { ModalDialog } from './components/ModalDialog';
import { StatusBadge } from './components/StatusBadge';
import { DashboardPage } from './pages/DashboardPage';
import { EngagementsPage } from './pages/EngagementsPage';
import { AssetsPage } from './pages/AssetsPage';
import { ActivityAndTimelinePage } from './pages/ActivityAndTimelinePage';
import { FindingsAndEvidencePage } from './pages/FindingsAndEvidencePage';
import { AiAssistantPage } from './pages/AiAssistantPage';
import { KnowledgeGraphPage } from './pages/KnowledgeGraphPage';
import { InvestigationBoardPage } from './pages/InvestigationBoardPage';
import { ReplayAndDiffPage } from './pages/ReplayAndDiffPage';
import { ReportsAndToolsPage } from './pages/ReportsAndToolsPage';
import { IntegrationsAndSettingsPage, type ImportToolKind } from './pages/IntegrationsAndSettingsPage';
import { api, setSessionLocalApiToken } from './services/api';
import type {
  Activity,
  Asset,
  BurpPreviewResult,
  CollectorDevice,
  DiagnosticsInfo,
  Engagement,
  EngagementOverview,
  EngagementType,
  Evidence,
  Finding,
  NavTab,
  NmapPreviewResult,
  NoteTask,
  ScopeEntry,
  SearchResultItem,
  WindowsPreviewResult,
} from './types/api';

export function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('dashboard');
  const [engagements, setEngagements] = useState<Engagement[]>([]);
  const [activeEngagementId, setActiveEngagementId] = useState<string | null>(null);
  const [overview, setOverview] = useState<EngagementOverview | null>(null);
  const [scopeEntries, setScopeEntries] = useState<ScopeEntry[]>([]);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [activities, setActivities] = useState<Activity[]>([]);
  const [notes, setNotes] = useState<NoteTask[]>([]);
  const [timeline, setTimeline] = useState<
    Array<{ kind: string; id: string; title: string; subtitle: string; target: string | null; status: string; timestamp: string }>
  >([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [evidenceList, setEvidenceList] = useState<Evidence[]>([]);
  const [devices, setDevices] = useState<CollectorDevice[]>([]);
  const [integrations, setIntegrations] = useState<
    Array<{ id: string; connector_type: string; enabled: boolean; health_status: string; config: Record<string, unknown> }>
  >([]);
  const [diagnostics, setDiagnostics] = useState<DiagnosticsInfo | null>(null);
  const [settings, setSettings] = useState<{
    ollama_url: string;
    ollama_model: string;
    cloud_ai_enabled: boolean;
    cloud_endpoint_url: string;
    cloud_model: string;
    cloud_api_key_configured: boolean;
    auto_redact_on_import: boolean;
  } | null>(null);
  const [auditEvents, setAuditEvents] = useState<
    Array<{ id: string; actor: string; action: string; object_type: string; outcome: string; created_at: string }>
  >([]);

  // Search state
  const [searchQuery, setSearchQuery] = useState('');
  const [searchResults, setSearchResults] = useState<SearchResultItem[] | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  // Modals
  const [showNewEngagement, setShowNewEngagement] = useState(false);
  const [engName, setEngName] = useState('');
  const [engType, setEngType] = useState<EngagementType>('network');
  const [engClientRef, setEngClientRef] = useState('');
  const [engAuthNotes, setEngAuthNotes] = useState('');

  const [showNewActivity, setShowNewActivity] = useState(false);
  const [actTitle, setActTitle] = useState('');
  const [actType, setActType] = useState('manual_note');
  const [actTool, setActTool] = useState('manual');
  const [actTarget, setActTarget] = useState('');
  const [actCommand, setActCommand] = useState('');
  const [actOutput, setActOutput] = useState('');
  const [actRetention, setActRetention] = useState<'redacted' | 'full' | 'metadata_only'>('redacted');
  const [actExcludeAi, setActExcludeAi] = useState(false);

  const [showImportModal, setShowImportModal] = useState(false);
  const [importKind, setImportKind] = useState<ImportToolKind>('nmap');
  const [importFile, setImportFile] = useState<File | null>(null);
  const [nmapPreview, setNmapPreview] = useState<NmapPreviewResult | null>(null);
  const [windowsPreview, setWindowsPreview] = useState<WindowsPreviewResult | null>(null);
  const [burpPreview, setBurpPreview] = useState<BurpPreviewResult | null>(null);
  const [pluginPreview, setPluginPreview] = useState<Record<string, unknown> | null>(null);
  const [importSkipExcluded, setImportSkipExcluded] = useState(true);
  const [importRetainRaw, setImportRetainRaw] = useState(true);
  const [burpImportIssues, setBurpImportIssues] = useState(true);
  const [importError, setImportError] = useState<string | null>(null);

  const [globalError, setGlobalError] = useState<string | null>(null);
  const [manualTokenInput, setManualTokenInput] = useState('');
  const [showCommandPalette, setShowCommandPalette] = useState(false);
  const [cmdFilter, setCmdFilter] = useState('');

  const refreshGlobal = useCallback(async () => {
    try {
      const [engList, diag, devList, intgList, cfg, audit] = await Promise.all([
        api.listEngagements(true),
        api.diagnostics(),
        api.listDevices(),
        api.listIntegrations(),
        api.getSettings(),
        api.listAudit(),
      ]);
      setEngagements(engList);
      setDiagnostics(diag);
      setDevices(devList);
      setIntegrations(intgList);
      setSettings(cfg);
      setAuditEvents(audit);
      setActiveEngagementId((prev) => {
        if (prev && engList.some((e) => e.id === prev)) return prev;
        return engList[0]?.id ?? null;
      });
      setGlobalError(null);
    } catch (err) {
      setGlobalError(
        err instanceof Error ? err.message : 'Unable to reach local Pentest Memory backend.',
      );
    }
  }, []);

  const refreshEngagementData = useCallback(async (engId: string | null) => {
    if (!engId) {
      setOverview(null);
      setScopeEntries([]);
      setAssets([]);
      setActivities([]);
      setNotes([]);
      setTimeline([]);
      setFindings([]);
      setEvidenceList([]);
      return;
    }
    const [ov, sc, ast, act, nts, tl, fnd, ev] = await Promise.all([
      api.getOverview(engId),
      api.listScope(engId),
      api.listAssets(engId),
      api.listActivities(engId),
      api.listNotes(engId),
      api.listTimeline(engId),
      api.listFindings(engId),
      api.listEvidence(engId),
    ]);
    setOverview(ov);
    setScopeEntries(sc);
    setAssets(ast.items);
    setActivities(act.items);
    setNotes(nts);
    setTimeline(tl);
    setFindings(fnd);
    setEvidenceList(ev);
  }, []);

  const refreshAll = useCallback(async () => {
    await refreshGlobal();
    await refreshEngagementData(activeEngagementId);
  }, [refreshGlobal, refreshEngagementData, activeEngagementId]);

  useEffect(() => {
    void refreshGlobal();
  }, [refreshGlobal]);

  useEffect(() => {
    void refreshEngagementData(activeEngagementId);
  }, [activeEngagementId, refreshEngagementData]);

  // Keyboard shortcuts: '/' focuses search; 'n' opens manual activity modal; 'Ctrl+K' / 'Cmd+K' opens command palette
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setShowCommandPalette((v) => !v);
        setCmdFilter('');
        return;
      }
      const target = e.target as HTMLElement | null;
      const isTyping =
        target?.tagName === 'INPUT' ||
        target?.tagName === 'TEXTAREA' ||
        target?.tagName === 'SELECT';
      if (isTyping) return;
      if (e.key === '/') {
        e.preventDefault();
        searchInputRef.current?.focus();
      } else if (e.key === 'n' && activeEngagementId) {
        e.preventDefault();
        setShowNewActivity(true);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [activeEngagementId]);

  const handleSearchSubmit = async (q: string) => {
    const res = await api.search(q, activeEngagementId ?? undefined);
    setSearchResults(res.items);
  };

  const handleCreateEngagement = async (e: React.FormEvent) => {
    e.preventDefault();
    const created = await api.createEngagement({
      name: engName.trim(),
      engagement_type: engType,
      status: 'active',
      client_reference: engClientRef.trim() || null,
      authorization_notes: engAuthNotes.trim() || null,
    });
    setShowNewEngagement(false);
    setEngName('');
    setEngClientRef('');
    setEngAuthNotes('');
    setActiveEngagementId(created.id);
    await refreshGlobal();
  };

  const handleCreateActivity = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeEngagementId) return;
    await api.createActivity(activeEngagementId, {
      activity_type: actType,
      title: actTitle.trim(),
      source_tool: actTool.trim() || 'manual',
      target: actTarget.trim() || undefined,
      command_raw: actCommand.trim() || undefined,
      output_raw: actOutput.trim() || undefined,
      retention_mode: actRetention,
      exclude_from_ai: actExcludeAi,
    });
    setShowNewActivity(false);
    setActTitle('');
    setActTarget('');
    setActCommand('');
    setActOutput('');
    setActExcludeAi(false);
    await refreshAll();
  };

  const openImportModal = (kind: ImportToolKind) => {
    setImportKind(kind);
    setImportFile(null);
    setNmapPreview(null);
    setWindowsPreview(null);
    setBurpPreview(null);
    setPluginPreview(null);
    setImportError(null);
    setShowImportModal(true);
  };

  const handlePreviewImport = async (file: File, kind: ImportToolKind = importKind) => {
    if (!activeEngagementId) return;
    setImportError(null);
    setImportFile(file);
    setNmapPreview(null);
    setWindowsPreview(null);
    setBurpPreview(null);
    setPluginPreview(null);
    try {
      if (kind === 'nmap') {
        setNmapPreview(await api.previewNmap(activeEngagementId, file));
      } else if (kind === 'windows') {
        setWindowsPreview(await api.previewWindows(activeEngagementId, file));
      } else if (kind === 'burp') {
        setBurpPreview(await api.previewBurp(activeEngagementId, file));
      } else {
        setPluginPreview(await api.previewPluginImport(activeEngagementId, kind, file));
      }
    } catch (err) {
      setImportError(err instanceof Error ? err.message : 'Failed to parse artefact');
    }
  };

  const handleCommitImport = async () => {
    if (!activeEngagementId || !importFile) return;
    setImportError(null);
    try {
      if (importKind === 'nmap') {
        await api.commitNmap(activeEngagementId, importFile, importSkipExcluded, importRetainRaw);
      } else if (importKind === 'windows') {
        await api.commitWindows(activeEngagementId, importFile, importSkipExcluded, importRetainRaw);
      } else if (importKind === 'burp') {
        await api.commitBurp(
          activeEngagementId,
          importFile,
          importSkipExcluded,
          burpImportIssues,
          importRetainRaw,
        );
      } else {
        await api.commitPluginImport(
          activeEngagementId,
          importKind,
          importFile,
          importSkipExcluded,
          importRetainRaw,
        );
      }
      setShowImportModal(false);
      setImportFile(null);
      setNmapPreview(null);
      setWindowsPreview(null);
      setBurpPreview(null);
      setPluginPreview(null);
      await refreshAll();
      setActiveTab('assets');
    } catch (err) {
      setImportError(err instanceof Error ? err.message : 'Failed to commit import');
    }
  };

  const activeEngagement = engagements.find((e) => e.id === activeEngagementId) ?? null;

  return (
    <AppLayout
      activeTab={activeTab}
      onSelectTab={setActiveTab}
      engagements={engagements}
      activeEngagementId={activeEngagementId}
      onSelectEngagement={setActiveEngagementId}
      searchQuery={searchQuery}
      onSearchChange={setSearchQuery}
      onSearchSubmit={handleSearchSubmit}
      searchInputRef={searchInputRef}
    >
      {globalError && (
        <div
          role="alert"
          className="mb-4 p-3 rounded border border-[#E05D5D] bg-[#E05D5D]/15 text-sm text-[#F59B9B] flex flex-wrap items-center justify-between gap-3"
        >
          <span>Backend connection error: {globalError}</span>
          <div className="flex flex-wrap items-center gap-2">
            {globalError.includes('401') && (
              <>
                <input
                  type="password"
                  aria-label="Session API Token"
                  value={manualTokenInput}
                  onChange={(e) => setManualTokenInput(e.target.value)}
                  placeholder="Paste X-PM-Local-Token..."
                  className="bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1 text-xs font-mono text-[#EDE7DC] w-56"
                />
                <button
                  type="button"
                  onClick={() => {
                    setSessionLocalApiToken(manualTokenInput);
                    void refreshAll();
                  }}
                  className="px-3 py-1 rounded text-xs font-semibold bg-[#E8913C] text-[#0A0C0E]"
                >
                  Unlock
                </button>
              </>
            )}
            <button
              type="button"
              onClick={() => void refreshAll()}
              className="px-3 py-1 rounded text-xs font-semibold bg-[#151A1E] border border-[#E05D5D]/60 text-[#EDE7DC] hover:border-[#E8913C]"
            >
              Retry Connection
            </button>
          </div>
        </div>
      )}

      {activeTab === 'dashboard' && (
        <DashboardPage
          engagements={engagements}
          overview={overview}
          diagnostics={diagnostics}
          onNavigate={setActiveTab}
          onOpenNewEngagement={() => setShowNewEngagement(true)}
          onOpenNewActivity={() => setShowNewActivity(true)}
          onOpenImportNmap={() => openImportModal('nmap')}
        />
      )}
      {activeTab === 'engagements' && (
        <EngagementsPage
          engagements={engagements}
          activeEngagementId={activeEngagementId}
          scopeEntries={scopeEntries}
          onSelectEngagement={setActiveEngagementId}
          onRefresh={refreshAll}
          onOpenNewEngagement={() => setShowNewEngagement(true)}
        />
      )}
      {activeTab === 'assets' && (
        <AssetsPage
          engagementId={activeEngagementId}
          assets={assets}
          onRefresh={refreshAll}
          onOpenImportNmap={() => openImportModal('nmap')}
        />
      )}
      {(activeTab === 'activity' || activeTab === 'timeline') && (
        <ActivityAndTimelinePage
          mode={activeTab}
          engagementId={activeEngagementId}
          activities={activities}
          notes={notes}
          timeline={timeline}
          onRefresh={refreshAll}
          onOpenNewActivity={() => setShowNewActivity(true)}
        />
      )}
      {(activeTab === 'findings' || activeTab === 'evidence') && (
        <FindingsAndEvidencePage
          mode={activeTab}
          engagementId={activeEngagementId}
          findings={findings}
          evidenceList={evidenceList}
          assets={assets}
          activities={activities}
          onRefresh={refreshAll}
        />
      )}
      {activeTab === 'graph' && <KnowledgeGraphPage engagementId={activeEngagementId} />}
      {activeTab === 'board' && (
        <InvestigationBoardPage
          engagementId={activeEngagementId}
          assets={assets}
          onRefreshGlobal={refreshAll}
        />
      )}
      {activeTab === 'replay' && <ReplayAndDiffPage engagementId={activeEngagementId} />}
      {activeTab === 'reports' && <ReportsAndToolsPage engagementId={activeEngagementId} />}
      {activeTab === 'ai' && <AiAssistantPage engagement={activeEngagement} />}
      {(activeTab === 'integrations' || activeTab === 'settings') && (
        <IntegrationsAndSettingsPage
          mode={activeTab}
          activeEngagementId={activeEngagementId}
          devices={devices}
          integrations={integrations}
          diagnostics={diagnostics}
          settings={settings}
          auditEvents={auditEvents}
          onRefresh={refreshAll}
          onOpenImport={openImportModal}
          onNavigate={setActiveTab}
          onOpenNewActivity={() => setShowNewActivity(true)}
        />
      )}

      {/* Search Results Modal */}
      <ModalDialog
        open={searchResults !== null}
        onClose={() => setSearchResults(null)}
        title={`Search Results for "${searchQuery}"`}
      >
        {searchResults && searchResults.length === 0 ? (
          <p className="text-sm text-[#8A969E] m-0">No indexed matches found.</p>
        ) : (
          <ul className="space-y-2 list-none p-0 m-0">
            {searchResults?.map((item) => (
              <li
                key={`${item.entity_type}-${item.entity_id}`}
                className="p-3 rounded bg-[#0A0C0E] border border-[#2A3339] text-xs space-y-1"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-sm text-[#EDE7DC]">{item.title}</span>
                  <StatusBadge value={item.entity_type} />
                </div>
                <p className="text-[#8A969E] m-0">{item.snippet}</p>
              </li>
            ))}
          </ul>
        )}
      </ModalDialog>

      {/* Create Engagement Modal */}
      <ModalDialog
        open={showNewEngagement}
        onClose={() => setShowNewEngagement(false)}
        title="Create Engagement"
      >
        <form onSubmit={handleCreateEngagement} className="space-y-3 text-sm">
          <div>
            <label htmlFor="eng-name" className="block text-xs text-[#8A969E] mb-1">
              Engagement Name
            </label>
            <input
              id="eng-name"
              required
              autoFocus
              value={engName}
              onChange={(e) => setEngName(e.target.value)}
              placeholder="Acme Corp External Assessment Q4"
              className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-3 py-1.5 text-[#EDE7DC]"
            />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="eng-type" className="block text-xs text-[#8A969E] mb-1">
                Engagement Type
              </label>
              <select
                id="eng-type"
                value={engType}
                onChange={(e) => setEngType(e.target.value as EngagementType)}
                className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-[#EDE7DC]"
              >
                <option value="network">Network</option>
                <option value="web_application">Web Application</option>
                <option value="api">API</option>
                <option value="active_directory">Active Directory</option>
                <option value="cloud">Cloud</option>
                <option value="internal_assessment">Internal Assessment</option>
                <option value="lab">Lab / Training</option>
                <option value="custom">Custom</option>
              </select>
            </div>
            <div>
              <label htmlFor="eng-client-ref" className="block text-xs text-[#8A969E] mb-1">
                Client / Authorization Ref
              </label>
              <input
                id="eng-client-ref"
                value={engClientRef}
                onChange={(e) => setEngClientRef(e.target.value)}
                placeholder="SOW-2026-019"
                className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-3 py-1.5 text-[#EDE7DC]"
              />
            </div>
          </div>
          <div>
            <label htmlFor="eng-auth-notes" className="block text-xs text-[#8A969E] mb-1">
              Authorization Notes & Rules of Engagement
            </label>
            <textarea
              id="eng-auth-notes"
              rows={3}
              value={engAuthNotes}
              onChange={(e) => setEngAuthNotes(e.target.value)}
              placeholder="Written authorization signed; approved window Mon-Fri 09:00-18:00 UTC."
              className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-3 py-1.5 text-[#EDE7DC]"
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setShowNewEngagement(false)}
              className="px-3 py-1.5 rounded border border-[#2A3339] text-[#EDE7DC]"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-1.5 rounded font-semibold bg-[#E8913C] text-[#0A0C0E] hover:bg-[#F1A052]"
            >
              Create Workspace
            </button>
          </div>
        </form>
      </ModalDialog>

      {/* Log Manual Activity Modal */}
      <ModalDialog
        open={showNewActivity}
        onClose={() => setShowNewActivity(false)}
        title="Log Manual Activity"
      >
        <form onSubmit={handleCreateActivity} className="space-y-3 text-sm">
          <div>
            <label htmlFor="act-title" className="block text-xs text-[#8A969E] mb-1">
              Title
            </label>
            <input
              id="act-title"
              required
              autoFocus
              value={actTitle}
              onChange={(e) => setActTitle(e.target.value)}
              placeholder="Enumerated TLS ciphers on gateway"
              className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-3 py-1.5 text-[#EDE7DC]"
            />
          </div>
          <div className="grid grid-cols-3 gap-2">
            <div>
              <label htmlFor="act-type" className="block text-xs text-[#8A969E] mb-1">
                Activity Type
              </label>
              <select
                id="act-type"
                value={actType}
                onChange={(e) => setActType(e.target.value)}
                className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-2 py-1.5 text-[#EDE7DC]"
              >
                <option value="manual_note">Manual Note</option>
                <option value="command_execution">Command</option>
                <option value="network_scan">Network Scan</option>
                <option value="web_test">Web Test</option>
                <option value="validation">Validation</option>
                <option value="retest">Retest</option>
              </select>
            </div>
            <div>
              <label htmlFor="act-tool" className="block text-xs text-[#8A969E] mb-1">
                Source Tool
              </label>
              <input
                id="act-tool"
                value={actTool}
                onChange={(e) => setActTool(e.target.value)}
                className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-[#EDE7DC]"
              />
            </div>
            <div>
              <label htmlFor="act-target" className="block text-xs text-[#8A969E] mb-1">
                Target
              </label>
              <input
                id="act-target"
                value={actTarget}
                onChange={(e) => setActTarget(e.target.value)}
                placeholder="192.0.2.10"
                className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 font-mono text-[#EDE7DC]"
              />
            </div>
          </div>
          <div>
            <label htmlFor="act-cmd" className="block text-xs text-[#8A969E] mb-1">
              Command (secrets automatically redacted)
            </label>
            <input
              id="act-cmd"
              value={actCommand}
              onChange={(e) => setActCommand(e.target.value)}
              placeholder="curl -I https://192.0.2.10"
              className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-3 py-1.5 font-mono text-xs text-[#EDE7DC]"
            />
          </div>
          <div>
            <label htmlFor="act-out" className="block text-xs text-[#8A969E] mb-1">
              Output / Notes
            </label>
            <textarea
              id="act-out"
              rows={3}
              value={actOutput}
              onChange={(e) => setActOutput(e.target.value)}
              className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-3 py-1.5 font-mono text-xs text-[#EDE7DC]"
            />
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-2">
              <label htmlFor="act-ret" className="text-[#8A969E]">
                Retention:
              </label>
              <select
                id="act-ret"
                value={actRetention}
                onChange={(e) => setActRetention(e.target.value as 'redacted' | 'full' | 'metadata_only')}
                className="bg-[#0A0C0E] border border-[#2A3339] rounded px-2 py-1 text-[#EDE7DC]"
              >
                <option value="redacted">Redacted output (Recommended)</option>
                <option value="full">Full output</option>
                <option value="metadata_only">Metadata only</option>
              </select>
            </div>
            <label className="inline-flex items-center gap-1.5 cursor-pointer">
              <input
                type="checkbox"
                checked={actExcludeAi}
                onChange={(e) => setActExcludeAi(e.target.checked)}
              />
              <span>Exclude from AI retrieval</span>
            </label>
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setShowNewActivity(false)}
              className="px-3 py-1.5 rounded border border-[#2A3339] text-[#EDE7DC]"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-1.5 rounded font-semibold bg-[#E8913C] text-[#0A0C0E] hover:bg-[#F1A052]"
            >
              Record Activity
            </button>
          </div>
        </form>
      </ModalDialog>

      {/* Unified Two-Step Tool Import Modal (Nmap / Windows Recon / Burp Suite) */}
      <ModalDialog
        open={showImportModal}
        onClose={() => {
          setShowImportModal(false);
          setNmapPreview(null);
          setWindowsPreview(null);
          setBurpPreview(null);
          setImportError(null);
        }}
        title="Import Tool Artefact (Preview & Confirm)"
      >
        <div className="space-y-4 text-sm">
          {importError && (
            <div role="alert" className="p-2.5 rounded border border-[#E05D5D] bg-[#E05D5D]/15 text-xs text-[#F59B9B]">
              {importError}
            </div>
          )}

          <div className="flex flex-wrap gap-1.5">
            {(
              [
                { id: 'nmap', label: 'Nmap XML' },
                { id: 'windows', label: 'Windows Recon' },
                { id: 'burp', label: 'Burp XML' },
                { id: 'nuclei', label: 'Nuclei JSONL' },
                { id: 'projectdiscovery', label: 'ProjectDiscovery' },
                { id: 'web_fuzz', label: 'ffuf / feroxbuster' },
                { id: 'sarif', label: 'SARIF 2.1.0' },
                { id: 'owasp_zap', label: 'OWASP ZAP' },
                { id: 'session_log', label: 'Session Log' },
              ] as Array<{ id: ImportToolKind; label: string }>
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => {
                  setImportKind(opt.id);
                  setNmapPreview(null);
                  setWindowsPreview(null);
                  setBurpPreview(null);
                  setPluginPreview(null);
                  setImportError(null);
                  if (importFile) void handlePreviewImport(importFile, opt.id);
                }}
                className={`px-2.5 py-1 rounded text-xs font-semibold border ${
                  importKind === opt.id
                    ? 'bg-[#E8913C]/15 border-[#E8913C] text-[#E8913C]'
                    : 'bg-[#0A0C0E] border-[#2A3339] text-[#EDE7DC]'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <div>
            <label htmlFor="tool-import-file-input" className="block text-xs text-[#8A969E] mb-1">
              Select {importKind.replace(/_/g, ' ')} export file (parsed safely without execution)
            </label>
            <input
              id="tool-import-file-input"
              type="file"
              accept=".xml,.json,.jsonl,.sarif,.txt,.log"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) void handlePreviewImport(f);
              }}
              className="text-xs text-[#EDE7DC]"
            />
          </div>

          {nmapPreview && (
            <div className="space-y-3 text-xs">
              <div className="p-3 rounded bg-[#0A0C0E] border border-[#2A3339] space-y-1">
                <p className="font-semibold text-[#EDE7DC] m-0">
                  Preview: {nmapPreview.filename} ({nmapPreview.counts.hosts} hosts, {nmapPreview.counts.services} services)
                </p>
                <p className="font-mono text-[#86D1DA] m-0">SHA-256: {nmapPreview.source_sha256.slice(0, 24)}…</p>
                <p className="text-[#8A969E] m-0">
                  Duplicates: {nmapPreview.counts.existing_duplicates} · Excluded: {nmapPreview.counts.excluded_targets} ·
                  Out-of-scope: {nmapPreview.counts.out_of_scope_targets}
                </p>
              </div>
              <ul className="max-h-44 overflow-y-auto space-y-1.5 list-none p-0 m-0">
                {nmapPreview.hosts.map((h, i) => (
                  <li key={i} className="p-2 rounded bg-[#0A0C0E] border border-[#2A3339] flex items-center justify-between gap-2">
                    <span className="font-mono text-[#EDE7DC]">
                      {h.primary_target} ({h.open_ports_count} open / {h.services_count} ports)
                    </span>
                    <StatusBadge value={h.scope_decision} variant="scope" />
                  </li>
                ))}
              </ul>
            </div>
          )}

          {windowsPreview && (
            <div className="space-y-3 text-xs">
              <div className="p-3 rounded bg-[#0A0C0E] border border-[#2A3339] space-y-1">
                <p className="font-semibold text-[#EDE7DC] m-0">
                  Preview ({windowsPreview.format}): {windowsPreview.counts.hosts} Windows host(s),{' '}
                  {windowsPreview.counts.services} listening port(s)
                </p>
                <p className="font-mono text-[#86D1DA] m-0">SHA-256: {windowsPreview.source_sha256.slice(0, 24)}…</p>
              </div>
              <ul className="max-h-44 overflow-y-auto space-y-1.5 list-none p-0 m-0">
                {windowsPreview.hosts.map((h, i) => (
                  <li key={i} className="p-2 rounded bg-[#0A0C0E] border border-[#2A3339] flex items-center justify-between gap-2">
                    <div>
                      <span className="font-mono font-semibold text-[#EDE7DC]">{h.hostname}</span>
                      {h.os_name && <span className="text-[#8A969E] ml-2">{h.os_name}</span>}
                    </div>
                    <StatusBadge value={h.scope_decision} variant="scope" />
                  </li>
                ))}
              </ul>
            </div>
          )}

          {burpPreview && (
            <div className="space-y-3 text-xs">
              <div className="p-3 rounded bg-[#0A0C0E] border border-[#2A3339] space-y-1">
                <p className="font-semibold text-[#EDE7DC] m-0">
                  Preview (&lt;{burpPreview.root_tag}&gt;): {burpPreview.counts.web_apps} web app(s),{' '}
                  {burpPreview.counts.endpoints} endpoint(s), {burpPreview.counts.issues} scanner issue(s)
                </p>
                <p className="font-mono text-[#86D1DA] m-0">SHA-256: {burpPreview.source_sha256.slice(0, 24)}…</p>
              </div>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={burpImportIssues}
                  onChange={(e) => setBurpImportIssues(e.target.checked)}
                />
                <span>Import Burp scanner issues as unverified findings (requires manual validation)</span>
              </label>
            </div>
          )}

          {pluginPreview && (
            <div className="p-3 rounded bg-[#0A0C0E] border border-[#2A3339] text-xs space-y-1">
              <p className="font-semibold text-[#EDE7DC] m-0">
                Preview ({importKind}): {String(pluginPreview.filename ?? '')}
              </p>
              <pre className="font-mono text-[#86D1DA] max-h-40 overflow-auto m-0">
                {JSON.stringify(pluginPreview.counts ?? pluginPreview, null, 2)}
              </pre>
            </div>
          )}

          {(nmapPreview || windowsPreview || burpPreview || pluginPreview) && (
            <>
              <div className="flex flex-wrap items-center gap-4 text-xs">
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={importSkipExcluded}
                    onChange={(e) => setImportSkipExcluded(e.target.checked)}
                  />
                  <span>Skip targets matching scope exclusions</span>
                </label>
                <label className="inline-flex items-center gap-1.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={importRetainRaw}
                    onChange={(e) => setImportRetainRaw(e.target.checked)}
                  />
                  <span>Retain encrypted raw file in Evidence Vault</span>
                </label>
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowImportModal(false)}
                  className="px-3 py-1.5 rounded border border-[#2A3339] text-[#EDE7DC]"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={() => void handleCommitImport()}
                  className="px-4 py-1.5 rounded font-semibold bg-[#E8913C] text-[#0A0C0E] hover:bg-[#F1A052]"
                >
                  Confirm Import
                </button>
              </div>
            </>
          )}
        </div>
      </ModalDialog>

      {/* Command Palette (Ctrl+K) */}
      <ModalDialog
        open={showCommandPalette}
        onClose={() => setShowCommandPalette(false)}
        title="Command Palette (Ctrl+K)"
      >
        <div className="space-y-3 text-xs">
          <input
            autoFocus
            aria-label="Filter commands"
            value={cmdFilter}
            onChange={(e) => setCmdFilter(e.target.value)}
            placeholder="Type a view or action (graph, board, ai, import, report, quick capture)..."
            className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-3 py-2 text-sm text-[#EDE7DC]"
          />
          <ul className="space-y-1 max-h-64 overflow-y-auto list-none p-0 m-0">
            {[
              { label: 'Go to Dashboard & Handover Snapshot', run: () => setActiveTab('dashboard'), needsEng: false },
              { label: 'Go to Knowledge Graph & Attack Paths', run: () => setActiveTab('graph'), needsEng: false },
              { label: 'Go to Investigation Board & Suggested Leads', run: () => setActiveTab('board'), needsEng: false },
              { label: 'Go to Replay & Attack Surface Diff', run: () => setActiveTab('replay'), needsEng: false },
              { label: 'Go to Evidence & Credentials Vault', run: () => setActiveTab('evidence'), needsEng: false },
              { label: 'Go to Investigation AI Copilot', run: () => setActiveTab('ai'), needsEng: false },
              { label: 'Go to Reports & Offline Utilities', run: () => setActiveTab('reports'), needsEng: false },
              { label: 'Quick Capture: Log Manual Activity (N)', run: () => setShowNewActivity(true), needsEng: true },
              { label: 'Action: Import Scan / Recon Output', run: () => openImportModal('nmap'), needsEng: true },
              { label: 'Action: Create New Engagement', run: () => setShowNewEngagement(true), needsEng: false },
            ]
              .filter(
                (cmd) =>
                  (!cmd.needsEng || Boolean(activeEngagementId)) &&
                  cmd.label.toLowerCase().includes(cmdFilter.trim().toLowerCase()),
              )
              .map((cmd) => (
                <li key={cmd.label}>
                  <button
                    type="button"
                    onClick={() => {
                      cmd.run();
                      setShowCommandPalette(false);
                    }}
                    className="w-full text-left px-3 py-2 rounded bg-[#0A0C0E] border border-[#2A3339] text-[#EDE7DC] hover:border-[#E8913C]"
                  >
                    {cmd.label}
                  </button>
                </li>
              ))}
          </ul>
        </div>
      </ModalDialog>
    </AppLayout>
  );
}

export default App;
