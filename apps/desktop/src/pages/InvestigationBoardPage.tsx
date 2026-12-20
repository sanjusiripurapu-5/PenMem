import React, { useCallback, useEffect, useState } from 'react';
import { Check, CheckSquare, Compass, Lightbulb, Sparkles, X } from 'lucide-react';
import type {
  Asset,
  ChecklistItem,
  CorrelationSuggestion,
  HypothesisItem,
  IntelligenceSummary,
} from '../types/api';
import { StatusBadge } from '../components/StatusBadge';
import { api } from '../services/api';

interface InvestigationBoardPageProps {
  engagementId: string | null;
  assets: Asset[];
  onRefreshGlobal: () => Promise<void>;
}

export const InvestigationBoardPage: React.FC<InvestigationBoardPageProps> = ({
  engagementId,
  assets,
  onRefreshGlobal,
}) => {
  const [intel, setIntel] = useState<IntelligenceSummary | null>(null);
  const [hypotheses, setHypotheses] = useState<HypothesisItem[]>([]);
  const [suggestions, setSuggestions] = useState<CorrelationSuggestion[]>([]);
  const [checklists, setChecklists] = useState<ChecklistItem[]>([]);
  const [frameworks, setFrameworks] = useState<Array<{ id: string; name: string; items_count: number }>>([]);

  const [hypTitle, setHypTitle] = useState('');
  const [hypDesc, setHypDesc] = useState('');
  const [hypAssetId, setHypAssetId] = useState('');

  const loadBoard = useCallback(async () => {
    if (!engagementId) return;
    const [i, h, s, chk, fw] = await Promise.all([
      api.getIntelligenceSummary(engagementId),
      api.listHypotheses(engagementId),
      api.listCorrelations(engagementId),
      api.listChecklists(engagementId),
      api.listChecklistFrameworks(),
    ]);
    setIntel(i);
    setHypotheses(h);
    setSuggestions(s);
    setChecklists(chk);
    setFrameworks(fw);
  }, [engagementId]);

  useEffect(() => {
    void loadBoard();
  }, [loadBoard]);

  if (!engagementId) {
    return (
      <div className="p-6 bg-[#151A1E] border border-[#2A3339] rounded-lg text-sm text-[#8A969E]">
        Select an engagement to open the Investigation Board, Hypotheses, Correlation Review Queue, and Checklists.
      </div>
    );
  }

  const handleCreateHypothesis = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!hypTitle.trim()) return;
    await api.createHypothesis(engagementId, {
      title: hypTitle.trim(),
      description: hypDesc.trim(),
      confidence: 0.5,
      linked_asset_id: hypAssetId || null,
    });
    setHypTitle('');
    setHypDesc('');
    await loadBoard();
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-[#EDE7DC] m-0 flex items-center gap-2">
          <Compass className="w-5 h-5 text-[#E8913C]" aria-hidden="true" />
          Investigation Board & Intelligence
        </h1>
        <p className="text-sm text-[#8A969E] m-0 mt-0.5">
          Coverage gaps, contextual risk prioritization, hypotheses, correlation proposals, and methodology checklists.
        </p>
      </div>

      {/* Coverage Score & Recommendations */}
      {intel && (
        <section className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          <div className="bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-2">
            <p className="text-xs uppercase tracking-wider text-[#8A969E] m-0">Engagement Progress Score</p>
            <p className="text-3xl font-bold text-[#E8913C] m-0">
              {intel.engagement_progress_score ?? intel.coverage_score} / 100
            </p>
            <p className="text-[11px] text-[#8A969E] m-0">{intel.coverage_disclaimer}</p>
            <dl className="grid grid-cols-2 gap-1 text-xs pt-2 border-t border-[#2A3339] m-0">
              {Object.entries(intel.coverage_factors).map(([k, v]) => (
                <React.Fragment key={k}>
                  <dt className="text-[#8A969E]">{k.replace(/_/g, ' ')}</dt>
                  <dd className="m-0 font-mono text-right">{v} pts</dd>
                </React.Fragment>
              ))}
            </dl>
          </div>

          <div className="lg:col-span-2 bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-3">
            <h2 className="text-sm font-semibold text-[#EDE7DC] m-0">Detected Gaps & Next Checks</h2>
            {intel.recommendations.length === 0 ? (
              <p className="text-xs text-[#8EE0B8] m-0">No immediate investigation gaps detected.</p>
            ) : (
              <ul className="space-y-1.5 text-xs list-disc pl-4 m-0">
                {intel.recommendations.map((rec, i) => (
                  <li key={i} className="text-[#EDE7DC]">{rec}</li>
                ))}
              </ul>
            )}
            {intel.prioritized_findings.length > 0 && (
              <div className="pt-2 border-t border-[#2A3339]">
                <h3 className="text-xs font-semibold text-[#8A969E] m-0 mb-1.5">Contextual Risk Prioritization (Top Findings)</h3>
                <ul className="space-y-1 text-xs list-none p-0 m-0">
                  {intel.prioritized_findings.slice(0, 5).map((pf) => (
                    <li key={pf.finding_id} className="flex items-center justify-between gap-2 bg-[#0A0C0E] px-2.5 py-1.5 rounded border border-[#2A3339]">
                      <span className="truncate">{pf.title}</span>
                      <span className="font-mono text-[#E8913C] shrink-0">Score {pf.final_score}/100 ({pf.severity})</span>
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {intel.suggested_tasks && intel.suggested_tasks.length > 0 && (
              <div className="pt-2 border-t border-[#2A3339] space-y-1.5">
                <h3 className="text-xs font-semibold text-[#86D1DA] m-0">
                  Suggested Investigation Leads (Human Approval Required)
                </h3>
                <ul className="space-y-1.5 text-xs list-none p-0 m-0 max-h-44 overflow-y-auto">
                  {intel.suggested_tasks.slice(0, 6).map((st, idx) => (
                    <li key={idx} className="flex items-center justify-between gap-2 bg-[#0A0C0E] px-2.5 py-2 rounded border border-[#2A3339]">
                      <div className="min-w-0">
                        <p className="font-medium text-[#EDE7DC] m-0 truncate">{st.title}</p>
                        <p className="text-[11px] text-[#8A969E] m-0 truncate">{st.rationale}</p>
                      </div>
                      <button
                        type="button"
                        onClick={async () => {
                          await api.createNote(engagementId, {
                            item_type: 'task',
                            title: st.title,
                            body: `${st.rationale}\nSource Asset ID: ${st.source_asset_id}${st.source_activity_id ? `\nSource Activity ID: ${st.source_activity_id}` : ''}`,
                            status: 'open',
                          });
                          await loadBoard();
                          await onRefreshGlobal();
                        }}
                        className="px-2 py-1 rounded text-[11px] font-semibold bg-[#2E6B72] text-[#EDE7DC] shrink-0 hover:bg-[#387F87]"
                      >
                        Approve & Add Task
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        </section>
      )}

      {/* Hypotheses & Correlation Queue */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <section className="bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-3">
          <h2 className="text-sm font-semibold text-[#EDE7DC] m-0 flex items-center gap-1.5">
            <Lightbulb className="w-4 h-4 text-[#F472B6]" aria-hidden="true" />
            Hypotheses (Distinct from Confirmed Findings)
          </h2>
          <form onSubmit={handleCreateHypothesis} className="space-y-2 text-xs">
            <input
              required
              value={hypTitle}
              onChange={(e) => setHypTitle(e.target.value)}
              placeholder="Hypothesis: Admin API may accept forged JWT..."
              className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-[#EDE7DC]"
            />
            <div className="flex gap-2">
              <select
                aria-label="Linked asset"
                value={hypAssetId}
                onChange={(e) => setHypAssetId(e.target.value)}
                className="flex-1 bg-[#0A0C0E] border border-[#2A3339] rounded px-2 py-1 text-[#EDE7DC]"
              >
                <option value="">Optional linked asset...</option>
                {assets.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.canonical_value}
                  </option>
                ))}
              </select>
              <button
                type="submit"
                className="px-3 py-1 rounded font-semibold bg-[#E8913C] text-[#0A0C0E]"
              >
                Add Hypothesis
              </button>
            </div>
          </form>

          <ul className="space-y-2 list-none p-0 m-0">
            {hypotheses.map((h) => (
              <li key={h.id} className="p-2.5 rounded bg-[#0A0C0E] border border-dashed border-[#F472B6]/60 text-xs space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-[#EDE7DC]">{h.title}</span>
                  <StatusBadge value={h.status} />
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <select
                    aria-label={`Status for hypothesis ${h.title}`}
                    value={h.status}
                    onChange={async (e) => {
                      await api.updateHypothesis(engagementId, h.id, { status: e.target.value });
                      await loadBoard();
                    }}
                    className="bg-[#151A1E] border border-[#2A3339] rounded px-2 py-0.5 text-[#EDE7DC]"
                  >
                    <option value="proposed">proposed</option>
                    <option value="investigating">investigating</option>
                    <option value="supported">supported</option>
                    <option value="rejected">rejected</option>
                    <option value="inconclusive">inconclusive</option>
                  </select>
                  {h.status === 'supported' && !h.promoted_finding_id && (
                    <button
                      type="button"
                      onClick={async () => {
                        await api.promoteHypothesis(engagementId, h.id, 'medium');
                        await loadBoard();
                        await onRefreshGlobal();
                      }}
                      className="px-2 py-0.5 rounded bg-[#4AA37A]/20 border border-[#4AA37A] text-[#8EE0B8]"
                    >
                      Promote to Finding
                    </button>
                  )}
                </div>
              </li>
            ))}
          </ul>
        </section>

        <section className="bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-[#EDE7DC] m-0 flex items-center gap-1.5">
              <Sparkles className="w-4 h-4 text-[#E8913C]" aria-hidden="true" />
              Correlation Review Queue
            </h2>
            <button
              type="button"
              onClick={async () => {
                await api.generateCorrelations(engagementId);
                await loadBoard();
              }}
              className="px-2.5 py-1 rounded text-xs font-semibold bg-[#2E6B72] text-[#EDE7DC]"
            >
              Scan for Correlations
            </button>
          </div>
          {suggestions.length === 0 ? (
            <p className="text-xs text-[#8A969E] m-0">No correlation proposals yet. Click Scan for Correlations.</p>
          ) : (
            <ul className="space-y-2 list-none p-0 m-0 max-h-80 overflow-y-auto">
              {suggestions.map((s) => (
                <li key={s.id} className="p-2.5 rounded bg-[#0A0C0E] border border-[#2A3339] text-xs space-y-1.5">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-[#86D1DA]">{s.suggestion_type} ({Math.round(s.confidence * 100)}%)</span>
                    <StatusBadge value={s.status} />
                  </div>
                  <p className="text-[#EDE7DC] m-0">{s.rationale}</p>
                  {s.status === 'pending' && (
                    <div className="flex gap-2">
                      <button
                        type="button"
                        onClick={async () => {
                          await api.reviewCorrelation(engagementId, s.id, 'accepted', 'Confirmed by tester');
                          await loadBoard();
                        }}
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#4AA37A]/20 border border-[#4AA37A] text-[#8EE0B8]"
                      >
                        <Check className="w-3 h-3" aria-hidden="true" /> Accept
                      </button>
                      <button
                        type="button"
                        onClick={async () => {
                          await api.reviewCorrelation(engagementId, s.id, 'rejected', 'Not related');
                          await loadBoard();
                        }}
                        className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-[#E05D5D]/15 border border-[#E05D5D]/60 text-[#F59B9B]"
                      >
                        <X className="w-3 h-3" aria-hidden="true" /> Reject
                      </button>
                    </div>
                  )}
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      {/* Methodology Checklists */}
      <section className="bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-[#EDE7DC] m-0 flex items-center gap-1.5">
            <CheckSquare className="w-4 h-4 text-[#2E6B72]" aria-hidden="true" />
            Methodology Checklists (Track What Has Not Been Tested)
          </h2>
          <div className="flex flex-wrap gap-2">
            {frameworks.map((fw) => (
              <button
                key={fw.id}
                type="button"
                onClick={async () => {
                  await api.seedChecklist(engagementId, fw.id);
                  await loadBoard();
                }}
                className="px-2.5 py-1 rounded text-xs border border-[#2A3339] bg-[#0A0C0E] hover:border-[#E8913C]"
              >
                + Load {fw.name} ({fw.items_count})
              </button>
            ))}
          </div>
        </div>

        <div className="table-wrapper" tabIndex={0} role="region" aria-labelledby="chk-cap">
          <table className="pm-table">
            <caption id="chk-cap" className="visually-hidden">Methodology checklist items</caption>
            <thead>
              <tr>
                <th scope="col">Code</th>
                <th scope="col">Check</th>
                <th scope="col">Framework</th>
                <th scope="col">Status</th>
              </tr>
            </thead>
            <tbody>
              {checklists.length === 0 ? (
                <tr>
                  <td colSpan={4} className="text-[#8A969E]">Load OWASP WSTG, ASVS, PTES, or Active Directory above to track coverage.</td>
                </tr>
              ) : (
                checklists.map((c) => (
                  <tr key={c.id}>
                    <td data-label="Code" className="font-mono text-xs text-[#86D1DA]">{c.item_code}</td>
                    <th scope="row" className="font-normal">
                      <p className="text-xs font-semibold text-[#EDE7DC] m-0">{c.title}</p>
                      <p className="text-[11px] text-[#8A969E] m-0">{c.description}</p>
                    </th>
                    <td data-label="Framework" className="text-xs text-[#8A969E]">{c.framework}</td>
                    <td data-label="Status">
                      <select
                        aria-label={`Checklist status for ${c.item_code}`}
                        value={c.status}
                        onChange={async (e) => {
                          await api.updateChecklist(engagementId, c.id, { status: e.target.value });
                          await loadBoard();
                        }}
                        className="bg-[#0A0C0E] border border-[#2A3339] rounded px-2 py-1 text-xs text-[#EDE7DC]"
                      >
                        <option value="not_tested">not tested</option>
                        <option value="in_progress">in progress</option>
                        <option value="tested">tested</option>
                        <option value="not_applicable">N/A</option>
                      </select>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
