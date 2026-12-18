import React from 'react';
import {
  Activity,
  Bot,
  CheckCircle2,
  Circle,
  Database,
  FileUp,
  FolderPlus,
  Plus,
  ShieldAlert,
} from 'lucide-react';
import type {
  DiagnosticsInfo,
  Engagement,
  EngagementOverview,
  NavTab,
} from '../types/api';
import { StatusBadge } from '../components/StatusBadge';

interface DashboardPageProps {
  engagements: Engagement[];
  overview: EngagementOverview | null;
  diagnostics: DiagnosticsInfo | null;
  onNavigate: (tab: NavTab) => void;
  onOpenNewEngagement: () => void;
  onOpenNewActivity: () => void;
  onOpenImportNmap: () => void;
}

export const DashboardPage: React.FC<DashboardPageProps> = ({
  engagements,
  overview,
  diagnostics,
  onNavigate,
  onOpenNewEngagement,
  onOpenNewActivity,
  onOpenImportNmap,
}) => {
  const activeCount = engagements.filter((e) => e.status === 'active').length;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-[#EDE7DC] m-0">Investigation Dashboard</h1>
          <p className="text-sm text-[#8A969E] m-0 mt-0.5">
            Resume engagements with verified scope, discoveries, pending validation, and recent activity.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={onOpenNewEngagement}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-sm font-semibold bg-[#E8913C] text-[#0A0C0E] hover:bg-[#F1A052]"
          >
            <FolderPlus className="w-4 h-4" aria-hidden="true" />
            Create Engagement
          </button>
          <button
            type="button"
            onClick={onOpenNewActivity}
            disabled={!overview}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-sm font-medium bg-[#151A1E] border border-[#2A3339] text-[#EDE7DC] hover:border-[#E8913C] disabled:opacity-50"
          >
            <Plus className="w-4 h-4" aria-hidden="true" />
            Add Activity / Note
          </button>
          <button
            type="button"
            onClick={onOpenImportNmap}
            disabled={!overview}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-sm font-medium bg-[#2E6B72] text-[#EDE7DC] hover:bg-[#387F87] disabled:opacity-50"
          >
            <FileUp className="w-4 h-4" aria-hidden="true" />
            Import Scan / Recon
          </button>
          <button
            type="button"
            onClick={() => onNavigate('ai')}
            disabled={!overview}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-sm font-medium bg-[#151A1E] border border-[#2A3339] text-[#EDE7DC] hover:border-[#2E6B72] disabled:opacity-50"
          >
            <Bot className="w-4 h-4" aria-hidden="true" />
            Open AI Assistant
          </button>
        </div>
      </div>

      {/* Top Row KPIs */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="pm-card bg-[#151A1E] border border-[#2A3339] rounded-lg p-4">
          <p className="text-xs uppercase tracking-wider text-[#8A969E] m-0">Active Engagements</p>
          <p className="text-2xl font-bold text-[#EDE7DC] mt-1 mb-0">{activeCount}</p>
          <p className="text-xs text-[#8A969E] mt-1 mb-0">{engagements.length} total workspaces</p>
        </div>
        <div className="pm-card bg-[#151A1E] border border-[#2A3339] rounded-lg p-4">
          <p className="text-xs uppercase tracking-wider text-[#8A969E] m-0">Assets Discovered</p>
          <p className="text-2xl font-bold text-[#EDE7DC] mt-1 mb-0">{overview?.counts.assets ?? 0}</p>
          <p className="text-xs text-[#8A969E] mt-1 mb-0">
            {overview ? `${overview.counts.scope_allow} allowed / ${overview.counts.scope_exclude} excluded` : 'Select an engagement'}
          </p>
        </div>
        <div className="pm-card bg-[#151A1E] border border-[#2A3339] rounded-lg p-4">
          <p className="text-xs uppercase tracking-wider text-[#8A969E] m-0">Recorded Activities</p>
          <p className="text-2xl font-bold text-[#EDE7DC] mt-1 mb-0">{overview?.counts.activities ?? 0}</p>
          <p className="text-xs text-[#8A969E] mt-1 mb-0">{overview?.counts.evidence ?? 0} encrypted evidence artefacts</p>
        </div>
        <div className="pm-card bg-[#151A1E] border border-[#2A3339] rounded-lg p-4">
          <p className="text-xs uppercase tracking-wider text-[#8A969E] m-0">Open Findings</p>
          <p className="text-2xl font-bold text-[#E8913C] mt-1 mb-0">{overview?.counts.findings_open ?? 0}</p>
          <p className="text-xs text-[#8A969E] mt-1 mb-0">
            {overview?.counts.findings_unverified ?? 0} awaiting validation · {overview?.counts.pending_tasks ?? 0} tasks
          </p>
        </div>
      </div>

      {/* Interactive Quick Start Guide */}
      <section className="pm-card bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-[#EDE7DC] m-0">How to Start — Investigation Workflow</h2>
            <p className="text-xs text-[#8A969E] m-0 mt-0.5">
              Follow these steps for any Windows, network, or web engagement. Everything stays local by default.
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('integrations')}
            className="text-xs text-[#86D1DA] hover:underline"
          >
            Setup Windows / Kali Collector →
          </button>
        </div>
        <ol className="grid grid-cols-1 md:grid-cols-4 gap-3 list-none p-0 m-0 text-xs">
          {[
            {
              done: engagements.length > 0,
              title: '1. Create Engagement',
              desc: 'Define workspace & authorization notes.',
              actionLabel: 'Create',
              onClick: onOpenNewEngagement,
              disabled: false,
            },
            {
              done: Boolean(overview && (overview.counts.scope_allow > 0 || overview.counts.scope_exclude > 0)),
              title: '2. Set Scope & Exclusions',
              desc: 'Add allowed IPs/domains and explicit exclusions.',
              actionLabel: 'Edit Scope',
              onClick: () => onNavigate('engagements'),
              disabled: !overview,
            },
            {
              done: Boolean(overview && (overview.counts.activities > 0 || overview.counts.assets > 0)),
              title: '3. Import or Capture',
              desc: 'Import Nmap, Burp, Windows recon, or wrap CLI commands.',
              actionLabel: 'Import / Log',
              onClick: onOpenImportNmap,
              disabled: !overview,
            },
            {
              done: Boolean(overview && (overview.counts.findings_open > 0 || overview.counts.evidence > 0)),
              title: '4. Findings & Evidence',
              desc: 'Validate issues, encrypt evidence, and query AI.',
              actionLabel: 'Open Findings',
              onClick: () => onNavigate('findings'),
              disabled: !overview,
            },
          ].map((step) => (
            <li
              key={step.title}
              className="p-3 rounded bg-[#0A0C0E] border border-[#2A3339] flex flex-col justify-between gap-2"
            >
              <div>
                <div className="flex items-center gap-1.5 font-semibold text-[#EDE7DC]">
                  {step.done ? (
                    <CheckCircle2 className="w-4 h-4 text-[#4AA37A] shrink-0" aria-hidden="true" />
                  ) : (
                    <Circle className="w-4 h-4 text-[#E8913C] shrink-0" aria-hidden="true" />
                  )}
                  <span>{step.title}</span>
                </div>
                <p className="text-[#8A969E] m-0 mt-1">{step.desc}</p>
              </div>
              <button
                type="button"
                disabled={step.disabled}
                onClick={step.onClick}
                className="self-start px-2.5 py-1 rounded border border-[#2A3339] text-[#EDE7DC] hover:border-[#E8913C] disabled:opacity-40"
              >
                {step.actionLabel}
              </button>
            </li>
          ))}
        </ol>
      </section>

      {!overview ? (
        <section className="pm-card bg-[#151A1E] border border-[#2A3339] rounded-lg p-6 text-center">
          <h2 className="text-base font-semibold text-[#EDE7DC] m-0">No active engagement selected</h2>
          <p className="text-sm text-[#8A969E] mt-2 mb-4">
            Create your first engagement with authorized targets and exclusions before recording activities or importing scans.
          </p>
          <button
            type="button"
            onClick={onOpenNewEngagement}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded text-sm font-semibold bg-[#E8913C] text-[#0A0C0E] hover:bg-[#F1A052]"
          >
            <FolderPlus className="w-4 h-4" aria-hidden="true" />
            Create First Engagement
          </button>
        </section>
      ) : (
        <>
          {/* Last Known State Recap */}
          <section className="pm-card bg-[#151A1E] border border-[#2E6B72]/50 rounded-lg p-4">
            <h2 className="text-sm font-semibold text-[#86D1DA] m-0">Last Known State — {overview.engagement.name}</h2>
            <p className="text-sm text-[#EDE7DC] mt-1.5 mb-0">{overview.last_known_summary}</p>
          </section>

          <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
            {/* Main Panel: Recent Activity */}
            <section className="lg:col-span-2 pm-card bg-[#151A1E] border border-[#2A3339] rounded-lg p-4">
              <div className="flex items-center justify-between mb-3">
                <h2 className="text-sm font-semibold text-[#EDE7DC] m-0 flex items-center gap-2">
                  <Activity className="w-4 h-4 text-[#E8913C]" aria-hidden="true" />
                  Recent Activity
                </h2>
                <button
                  type="button"
                  onClick={() => onNavigate('activity')}
                  className="text-xs text-[#86D1DA] hover:underline"
                >
                  View all activities
                </button>
              </div>
              {overview.recent_activities.length === 0 ? (
                <p className="text-sm text-[#8A969E] m-0">
                  No activities recorded yet. Add a manual note, import an Nmap XML scan, or run `pm run`.
                </p>
              ) : (
                <ul className="divide-y divide-[#2A3339] list-none p-0 m-0">
                  {overview.recent_activities.map((a) => (
                    <li key={a.id} className="py-2.5 flex items-center justify-between gap-3">
                      <div className="min-w-0">
                        <p className="text-sm font-medium text-[#EDE7DC] m-0 truncate">{a.title}</p>
                        <p className="text-xs text-[#8A969E] m-0 mt-0.5">
                          {a.source_tool || 'manual'} {a.target ? `· ` : ''}
                          {a.target && <span className="font-mono text-[#EDE7DC]">{a.target}</span>}
                        </p>
                      </div>
                      <StatusBadge value={a.scope_decision} variant="scope" />
                    </li>
                  ))}
                </ul>
              )}
            </section>

            {/* Secondary + Status Panel */}
            <div className="space-y-4">
              <section className="pm-card bg-[#151A1E] border border-[#2A3339] rounded-lg p-4">
                <div className="flex items-center justify-between mb-3">
                  <h2 className="text-sm font-semibold text-[#EDE7DC] m-0 flex items-center gap-2">
                    <ShieldAlert className="w-4 h-4 text-[#E8913C]" aria-hidden="true" />
                    Pending Findings & Tasks
                  </h2>
                  <button
                    type="button"
                    onClick={() => onNavigate('findings')}
                    className="text-xs text-[#86D1DA] hover:underline"
                  >
                    Open queue
                  </button>
                </div>
                {overview.open_findings.length === 0 && overview.open_tasks.length === 0 ? (
                  <p className="text-sm text-[#8A969E] m-0">No open findings or pending tasks.</p>
                ) : (
                  <ul className="space-y-2 list-none p-0 m-0">
                    {overview.open_findings.map((f) => (
                      <li key={f.id} className="text-xs flex items-center justify-between gap-2">
                        <span className="text-[#EDE7DC] truncate">{f.title}</span>
                        <StatusBadge value={f.severity} variant="severity" />
                      </li>
                    ))}
                    {overview.open_tasks.map((t) => (
                      <li key={t.id} className="text-xs flex items-center justify-between gap-2">
                        <span className="text-[#EDE7DC] truncate">Task: {t.title}</span>
                        <StatusBadge value={t.status} />
                      </li>
                    ))}
                  </ul>
                )}
              </section>

              <section className="pm-card bg-[#151A1E] border border-[#2A3339] rounded-lg p-4">
                <h2 className="text-sm font-semibold text-[#EDE7DC] m-0 mb-3 flex items-center gap-2">
                  <Database className="w-4 h-4 text-[#2E6B72]" aria-hidden="true" />
                  System Status
                </h2>
                <dl className="space-y-2 text-xs m-0">
                  <div className="flex items-center justify-between">
                    <dt className="text-[#8A969E]">Database</dt>
                    <dd className="m-0">
                      <StatusBadge value={diagnostics?.database_healthy ? 'ok' : 'checking'} />
                    </dd>
                  </div>
                  <div className="flex items-center justify-between">
                    <dt className="text-[#8A969E]">Paired Collectors</dt>
                    <dd className="m-0 text-[#EDE7DC]">{diagnostics?.active_collectors ?? 0} active</dd>
                  </div>
                  <div className="flex items-center justify-between">
                    <dt className="text-[#8A969E]">Local Ollama</dt>
                    <dd className="m-0 text-[#EDE7DC]">
                      {diagnostics?.ai.ollama_available ? 'Connected' : 'Offline (extractive fallback ready)'}
                    </dd>
                  </div>
                  <div className="flex items-center justify-between">
                    <dt className="text-[#8A969E]">Cloud AI</dt>
                    <dd className="m-0 text-[#EDE7DC]">
                      {diagnostics?.ai.cloud_ai_enabled ? 'Globally opt-in' : 'Disabled (Local-only)'}
                    </dd>
                  </div>
                </dl>
              </section>
            </div>
          </div>
        </>
      )}
    </div>
  );
};
