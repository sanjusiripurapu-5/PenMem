import React, { useRef } from 'react';
import {
  Activity,
  Bot,
  Compass,
  Crosshair,
  FileLock2,
  FileText,
  FolderKanban,
  History,
  LayoutDashboard,
  Network,
  Plug,
  Search,
  Settings,
  ShieldAlert,
} from 'lucide-react';
import type { Engagement, NavTab } from '../types/api';
import { StatusBadge } from '../components/StatusBadge';

interface AppLayoutProps {
  activeTab: NavTab;
  onSelectTab: (tab: NavTab) => void;
  engagements: Engagement[];
  activeEngagementId: string | null;
  onSelectEngagement: (id: string) => void;
  searchQuery: string;
  onSearchChange: (q: string) => void;
  onSearchSubmit: (q: string) => void;
  searchInputRef: React.RefObject<HTMLInputElement | null>;
  children: React.ReactNode;
}

const NAV_ITEMS: Array<{ id: NavTab; label: string; icon: React.FC<{ className?: string }> }> = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'engagements', label: 'Engagements', icon: FolderKanban },
  { id: 'graph', label: 'Knowledge Graph', icon: Network },
  { id: 'assets', label: 'Attack Surface', icon: Crosshair },
  { id: 'activity', label: 'Activity Timeline', icon: Activity },
  { id: 'findings', label: 'Findings & Evidence', icon: ShieldAlert },
  { id: 'evidence', label: 'Evidence Vault', icon: FileLock2 },
  { id: 'board', label: 'Investigation Board', icon: Compass },
  { id: 'replay', label: 'Engagement Replay', icon: History },
  { id: 'ai', label: 'AI Copilot', icon: Bot },
  { id: 'reports', label: 'Reports & Tools', icon: FileText },
  { id: 'integrations', label: 'Integrations', icon: Plug },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export const AppLayout: React.FC<AppLayoutProps> = ({
  activeTab,
  onSelectTab,
  engagements,
  activeEngagementId,
  onSelectEngagement,
  searchQuery,
  onSearchChange,
  onSearchSubmit,
  searchInputRef,
  children,
}) => {
  const mainRef = useRef<HTMLElement>(null);
  const activeEng = engagements.find((e) => e.id === activeEngagementId) ?? null;

  return (
    <div className="min-h-screen flex bg-[#0A0C0E] text-[#EDE7DC]">
      <a
        href="#main-workspace"
        className="visually-hidden focus:fixed focus:top-2 focus:left-2 focus:z-50 focus:px-3 focus:py-2 focus:rounded focus:bg-[#E8913C] focus:text-[#0A0C0E] focus:font-semibold"
      >
        Skip to workspace content
      </a>

      {/* Persistent Left Navigation Rail */}
      <aside className="w-60 shrink-0 bg-[#151A1E] border-r border-[#2A3339] flex flex-col">
        <div className="px-4 py-4 border-b border-[#2A3339]">
          <div className="flex items-center gap-2">
            <span className="inline-flex w-7 h-7 rounded bg-[#E8913C]/15 border border-[#E8913C]/50 items-center justify-center text-[#E8913C] font-bold text-sm">
              PM
            </span>
            <div>
              <p className="text-sm font-semibold tracking-tight text-[#EDE7DC] m-0">Pentest Memory</p>
              <p className="text-[11px] text-[#8A969E] m-0">Local Investigation Vault</p>
            </div>
          </div>
        </div>

        <nav aria-label="Primary" className="flex-1 p-2.5 overflow-y-auto">
          <ul className="space-y-1 list-none p-0 m-0">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              return (
                <li key={item.id}>
                  <button
                    type="button"
                    onClick={() => onSelectTab(item.id)}
                    aria-current={isActive ? 'page' : undefined}
                    className={`w-full flex items-center gap-2.5 px-3 py-2 rounded text-sm font-medium transition-colors text-left ${
                      isActive
                        ? 'bg-[#E8913C]/15 text-[#E8913C] border border-[#E8913C]/40'
                        : 'text-[#EDE7DC]/85 hover:bg-[#1B2228] hover:text-[#EDE7DC] border border-transparent'
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                    <span>{item.label}</span>
                  </button>
                </li>
              );
            })}
          </ul>
        </nav>

        <div className="p-3 border-t border-[#2A3339] text-xs text-[#8A969E]">
          <p className="m-0">Shortcuts: <kbd className="px-1 py-0.5 bg-[#0A0C0E] border border-[#2A3339] rounded">/</kbd> search</p>
          <p className="m-0 mt-1">Authorized testing records only</p>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="bg-[#151A1E] border-b border-[#2A3339] px-5 py-3 flex flex-wrap items-center justify-between gap-3">
          {/* Visible Active Engagement Context */}
          <div className="flex items-center gap-3 min-w-0">
            <label htmlFor="active-engagement-select" className="text-xs uppercase tracking-wider text-[#8A969E] font-semibold">
              Active Engagement
            </label>
            <select
              id="active-engagement-select"
              value={activeEngagementId ?? ''}
              onChange={(e) => onSelectEngagement(e.target.value)}
              className="bg-[#0A0C0E] border border-[#2A3339] rounded px-3 py-1.5 text-sm text-[#EDE7DC] min-w-[220px]"
            >
              {engagements.length === 0 ? (
                <option value="">No engagements yet</option>
              ) : (
                engagements.map((eng) => (
                  <option key={eng.id} value={eng.id}>
                    {eng.name} ({eng.status})
                  </option>
                ))
              )}
            </select>
            {activeEng && <StatusBadge value={activeEng.status} />}
          </div>

          {/* Full-text search bar */}
          <form
            role="search"
            onSubmit={(e) => {
              e.preventDefault();
              if (searchQuery.trim()) onSearchSubmit(searchQuery.trim());
            }}
            className="flex items-center gap-2"
          >
            <label htmlFor="global-fts-search" className="visually-hidden">
              Search engagement records
            </label>
            <div className="relative">
              <Search className="w-4 h-4 text-[#8A969E] absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" aria-hidden="true" />
              <input
                ref={searchInputRef}
                id="global-fts-search"
                type="search"
                value={searchQuery}
                onChange={(e) => onSearchChange(e.target.value)}
                placeholder="Search commands, hosts, findings..."
                className="bg-[#0A0C0E] border border-[#2A3339] rounded pl-8 pr-3 py-1.5 text-sm text-[#EDE7DC] placeholder:text-[#8A969E] w-72"
              />
            </div>
            <button
              type="submit"
              className="px-3 py-1.5 rounded text-sm font-medium bg-[#2E6B72] text-[#EDE7DC] hover:bg-[#387F87]"
            >
              Search
            </button>
          </form>
        </header>

        <main id="main-workspace" ref={mainRef} tabIndex={-1} className="flex-1 p-5 overflow-y-auto">
          {children}
        </main>
      </div>
    </div>
  );
};
