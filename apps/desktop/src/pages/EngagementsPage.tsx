import React, { useState } from 'react';
import { Archive, CheckCircle2, Plus, RotateCcw, ShieldCheck, Trash2 } from 'lucide-react';
import type { Engagement, EngagementType, ScopeEntry, ScopeValidationResult } from '../types/api';
import { StatusBadge } from '../components/StatusBadge';
import { api } from '../services/api';

interface EngagementsPageProps {
  engagements: Engagement[];
  activeEngagementId: string | null;
  scopeEntries: ScopeEntry[];
  onSelectEngagement: (id: string) => void;
  onRefresh: () => Promise<void>;
  onOpenNewEngagement: () => void;
}

export const EngagementsPage: React.FC<EngagementsPageProps> = ({
  engagements,
  activeEngagementId,
  scopeEntries,
  onSelectEngagement,
  onRefresh,
  onOpenNewEngagement,
}) => {
  const activeEng = engagements.find((e) => e.id === activeEngagementId) ?? null;

  const [target, setTarget] = useState('');
  const [targetType, setTargetType] = useState<ScopeEntry['target_type']>('cidr');
  const [isExclusion, setIsExclusion] = useState(false);
  const [scopeNotes, setScopeNotes] = useState('');
  const [checkTarget, setCheckTarget] = useState('');
  const [checkResult, setCheckResult] = useState<ScopeValidationResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleAddScope = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeEng || !target.trim()) return;
    setError(null);
    try {
      await api.addScope(activeEng.id, {
        target: target.trim(),
        target_type: targetType,
        exclusion_flag: isExclusion,
        notes: scopeNotes.trim() || undefined,
      });
      setTarget('');
      setScopeNotes('');
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to add scope entry');
    }
  };

  const handleValidate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeEng || !checkTarget.trim()) return;
    try {
      const res = await api.validateScope(activeEng.id, checkTarget.trim());
      setCheckResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scope check failed');
    }
  };

  const handleToggleCloudOptIn = async () => {
    if (!activeEng) return;
    await api.updateEngagement(activeEng.id, { ai_cloud_opt_in: !activeEng.ai_cloud_opt_in });
    await onRefresh();
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-[#EDE7DC] m-0">Engagements & Scope Control</h1>
          <p className="text-sm text-[#8A969E] m-0 mt-0.5">
            Isolated assessment workspaces with explicit authorization notes, allowed targets, and overriding exclusions.
          </p>
        </div>
        <button
          type="button"
          onClick={onOpenNewEngagement}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-sm font-semibold bg-[#E8913C] text-[#0A0C0E] hover:bg-[#F1A052]"
        >
          <Plus className="w-4 h-4" aria-hidden="true" />
          New Engagement
        </button>
      </div>

      {error && (
        <div role="alert" className="p-3 rounded border border-[#E05D5D] bg-[#E05D5D]/15 text-sm text-[#F59B9B]">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {/* Engagement List */}
        <section className="pm-card bg-[#151A1E] border border-[#2A3339] rounded-lg p-4">
          <h2 className="text-sm font-semibold text-[#EDE7DC] m-0 mb-3">Workspaces</h2>
          {engagements.length === 0 ? (
            <p className="text-sm text-[#8A969E]">No engagements created yet.</p>
          ) : (
            <ul className="space-y-2 list-none p-0 m-0">
              {engagements.map((eng) => {
                const selected = eng.id === activeEngagementId;
                return (
                  <li
                    key={eng.id}
                    className={`p-3 rounded border transition-colors ${
                      selected
                        ? 'border-[#E8913C] bg-[#E8913C]/10'
                        : 'border-[#2A3339] bg-[#0A0C0E]'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <button
                          type="button"
                          onClick={() => onSelectEngagement(eng.id)}
                          className="text-sm font-semibold text-[#EDE7DC] hover:text-[#E8913C] text-left"
                        >
                          {eng.name}
                        </button>
                        <p className="text-xs text-[#8A969E] m-0 mt-0.5">
                          Type: {(eng.engagement_type as EngagementType).replace(/_/g, ' ')}
                          {eng.client_reference ? ` · Ref: ${eng.client_reference}` : ''}
                        </p>
                      </div>
                      <StatusBadge value={eng.status} />
                    </div>
                    {eng.authorization_notes && (
                      <p className="text-xs text-[#EDE7DC]/80 m-0 mt-2 border-l-2 border-[#2E6B72] pl-2">
                        Auth: {eng.authorization_notes}
                      </p>
                    )}
                    <div className="flex items-center gap-2 mt-2.5">
                      {eng.status !== 'archived' ? (
                        <button
                          type="button"
                          onClick={async () => {
                            await api.archiveEngagement(eng.id);
                            await onRefresh();
                          }}
                          className="inline-flex items-center gap-1 text-xs px-2 py-1 rounded border border-[#2A3339] text-[#8A969E] hover:text-[#EDE7DC]"
                        >
                          <Archive className="w-3.5 h-3.5" aria-hidden="true" />
                          Archive
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={async () => {
                            await api.reopenEngagement(eng.id);
                            await onRefresh();
                          }}
                          className="inline-flex items-center gap-1 text-xs px-2 py-1 rounded border border-[#2A3339] text-[#86D1DA] hover:border-[#2E6B72]"
                        >
                          <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                          Reopen
                        </button>
                      )}
                      {selected && (
                        <button
                          type="button"
                          onClick={handleToggleCloudOptIn}
                          className="text-xs px-2 py-1 rounded border border-[#2A3339] text-[#EDE7DC] hover:border-[#E8913C]"
                        >
                          Cloud AI opt-in: {eng.ai_cloud_opt_in ? 'Enabled' : 'Disabled'}
                        </button>
                      )}
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </section>

        {/* Scope Editor & Deterministic Checker */}
        <section className="pm-card bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-4">
          <div>
            <h2 className="text-sm font-semibold text-[#EDE7DC] m-0">
              Scope & Exclusions {activeEng ? `— ${activeEng.name}` : ''}
            </h2>
            <p className="text-xs text-[#8A969E] m-0 mt-0.5">
              Exclusions always override inclusions. Scope enforcement is deterministic and separate from AI.
            </p>
          </div>

          {!activeEng ? (
            <p className="text-sm text-[#8A969E]">Select an engagement to configure scope rules.</p>
          ) : (
            <>
              <form onSubmit={handleAddScope} className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <div>
                  <label htmlFor="scope-target" className="block text-xs text-[#8A969E] mb-1">
                    Target (IP, CIDR, Domain, URL)
                  </label>
                  <input
                    id="scope-target"
                    required
                    value={target}
                    onChange={(e) => setTarget(e.target.value)}
                    placeholder="192.0.2.0/24 or app.example.com"
                    className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-sm font-mono text-[#EDE7DC]"
                  />
                </div>
                <div>
                  <label htmlFor="scope-type" className="block text-xs text-[#8A969E] mb-1">
                    Target Type
                  </label>
                  <select
                    id="scope-type"
                    value={targetType}
                    onChange={(e) => setTargetType(e.target.value as ScopeEntry['target_type'])}
                    className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-sm text-[#EDE7DC]"
                  >
                    <option value="cidr">CIDR</option>
                    <option value="ip_address">IP Address</option>
                    <option value="domain">Domain</option>
                    <option value="url">URL</option>
                    <option value="hostname">Hostname</option>
                    <option value="other">Other</option>
                  </select>
                </div>
                <div className="sm:col-span-2 flex flex-wrap items-center justify-between gap-2">
                  <label className="inline-flex items-center gap-2 text-sm text-[#EDE7DC] cursor-pointer">
                    <input
                      type="checkbox"
                      checked={isExclusion}
                      onChange={(e) => setIsExclusion(e.target.checked)}
                    />
                    <span>Mark as Explicit Exclusion (overrides inclusions)</span>
                  </label>
                  <button
                    type="submit"
                    className="px-3 py-1.5 rounded text-sm font-semibold bg-[#2E6B72] text-[#EDE7DC] hover:bg-[#387F87]"
                  >
                    Add Scope Rule
                  </button>
                </div>
              </form>

              <div className="table-wrapper" tabIndex={0} role="region" aria-labelledby="scope-table-cap">
                <table className="pm-table">
                  <caption id="scope-table-cap" className="visually-hidden">
                    Scope entries and exclusions for {activeEng.name}
                  </caption>
                  <thead>
                    <tr>
                      <th scope="col">Rule</th>
                      <th scope="col">Target</th>
                      <th scope="col">Type</th>
                      <th scope="col">Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {scopeEntries.length === 0 ? (
                      <tr>
                        <td colSpan={4} className="text-[#8A969E]">
                          No scope rules recorded yet.
                        </td>
                      </tr>
                    ) : (
                      scopeEntries.map((entry) => (
                        <tr key={entry.id}>
                          <td data-label="Rule">
                            <StatusBadge
                              value={entry.exclusion_flag ? 'excluded' : 'in_scope'}
                              variant="scope"
                            />
                          </td>
                          <td data-label="Target" className="font-mono text-xs text-[#EDE7DC]">
                            {entry.target}
                          </td>
                          <td data-label="Type" className="text-xs text-[#8A969E]">
                            {entry.target_type}
                          </td>
                          <td data-label="Action">
                            <button
                              type="button"
                              aria-label={`Remove scope rule ${entry.target}`}
                              onClick={async () => {
                                await api.removeScope(activeEng.id, entry.id);
                                await onRefresh();
                              }}
                              className="text-[#8A969E] hover:text-[#F59B9B]"
                            >
                              <Trash2 className="w-4 h-4" aria-hidden="true" />
                            </button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>

              {/* Scope Checker */}
              <form onSubmit={handleValidate} className="pt-2 border-t border-[#2A3339] space-y-2">
                <label htmlFor="scope-check-input" className="block text-xs font-medium text-[#8A969E]">
                  Test Target Against Scope Rules
                </label>
                <div className="flex gap-2">
                  <input
                    id="scope-check-input"
                    value={checkTarget}
                    onChange={(e) => setCheckTarget(e.target.value)}
                    placeholder="e.g. 192.0.2.15 or https://admin.example.com/login"
                    className="flex-1 bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-sm font-mono text-[#EDE7DC]"
                  />
                  <button
                    type="submit"
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-sm font-medium bg-[#1B2228] border border-[#2A3339] hover:border-[#E8913C]"
                  >
                    <ShieldCheck className="w-4 h-4 text-[#E8913C]" aria-hidden="true" />
                    Validate
                  </button>
                </div>
                {checkResult && (
                  <div className="p-2.5 rounded border border-[#2A3339] bg-[#0A0C0E] text-xs flex items-center justify-between gap-2">
                    <div>
                      <span className="font-mono text-[#EDE7DC]">{checkResult.target}</span>
                      <p className="text-[#8A969E] m-0 mt-0.5">{checkResult.reason}</p>
                    </div>
                    <div className="flex items-center gap-2">
                      <StatusBadge value={checkResult.decision} variant="scope" />
                      {checkResult.authorized && (
                        <span className="inline-flex items-center gap-1 text-[#8EE0B8]">
                          <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                          Auth noted
                        </span>
                      )}
                    </div>
                  </div>
                )}
              </form>
            </>
          )}
        </section>
      </div>
    </div>
  );
};
