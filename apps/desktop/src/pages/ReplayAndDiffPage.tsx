import React, { useCallback, useEffect, useState } from 'react';
import { GitCompare, History } from 'lucide-react';
import { StatusBadge } from '../components/StatusBadge';
import { api } from '../services/api';

interface ReplayAndDiffPageProps {
  engagementId: string | null;
}

export const ReplayAndDiffPage: React.FC<ReplayAndDiffPageProps> = ({ engagementId }) => {
  const [frames, setFrames] = useState<Array<{ timestamp: string; event_kind: string; id: string; label: string; detail: string }>>([]);
  const [selectedIndex, setSelectedIndex] = useState<number>(0);
  const [snapshotCounts, setSnapshotCounts] = useState<{ nodes: number; edges: number }>({ nodes: 0, edges: 0 });
  const [diffResult, setDiffResult] = useState<Record<string, unknown> | null>(null);

  const loadReplay = useCallback(async (asOf?: string) => {
    if (!engagementId) return;
    const [rep, diff] = await Promise.all([
      api.getReplay(engagementId, asOf),
      api.getTemporalDiff(engagementId),
    ]);
    setFrames(rep.frames);
    setSnapshotCounts(rep.snapshot_counts);
    setDiffResult(diff);
    if (!asOf && rep.frames.length > 0) {
      setSelectedIndex(rep.frames.length - 1);
    }
  }, [engagementId]);

  useEffect(() => {
    void loadReplay();
  }, [loadReplay]);

  if (!engagementId) {
    return (
      <div className="p-6 bg-[#151A1E] border border-[#2A3339] rounded-lg text-sm text-[#8A969E]">
        Select an engagement to replay historical investigation state and compare scan imports.
      </div>
    );
  }

  const handleSliderChange = (idx: number) => {
    setSelectedIndex(idx);
    const frame = frames[idx];
    if (frame) {
      void loadReplay(frame.timestamp);
    }
  };

  const visibleFrames = frames.slice(0, selectedIndex + 1);
  const summary = diffResult?.summary as
    | {
        newly_discovered_count: number;
        not_observed_this_time_count: number;
        changed_services_count?: number;
        persisting_count: number;
        dependent_findings_count: number;
      }
    | undefined;
  const changedServices = (diffResult?.changed_services as
    | Array<{ canonical_value: string; changes: Record<string, { before: unknown; after: unknown }> }>
    | undefined) ?? [];

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-[#EDE7DC] m-0 flex items-center gap-2">
          <History className="w-5 h-5 text-[#E8913C]" aria-hidden="true" />
          Engagement Replay & Attack Surface Diff
        </h1>
        <p className="text-sm text-[#8A969E] m-0 mt-0.5">
          Scrub through time to reconstruct historical graph state and compare repeated scan imports.
        </p>
      </div>

      {/* Replay Slider */}
      <section className="bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-semibold text-[#EDE7DC] m-0">Timeline Replay</h2>
          <span className="font-mono text-xs text-[#86D1DA]">
            Reconstructed Graph: {snapshotCounts.nodes} nodes · {snapshotCounts.edges} edges
          </span>
        </div>

        {frames.length === 0 ? (
          <p className="text-xs text-[#8A969E] m-0">No events recorded yet for replay.</p>
        ) : (
          <>
            <div className="space-y-1">
              <label htmlFor="replay-slider" className="block text-xs text-[#8A969E]">
                Step {selectedIndex + 1} of {frames.length}:{' '}
                <span className="font-mono text-[#EDE7DC]">
                  {new Date(frames[selectedIndex]?.timestamp ?? frames[0].timestamp).toLocaleString()}
                </span>
              </label>
              <input
                id="replay-slider"
                type="range"
                min={0}
                max={frames.length - 1}
                value={selectedIndex}
                onChange={(e) => handleSliderChange(Number(e.target.value))}
                className="w-full"
              />
            </div>
            <ol className="max-h-56 overflow-y-auto space-y-1.5 list-none p-0 m-0 text-xs">
              {visibleFrames.slice().reverse().map((f, i) => (
                <li
                  key={`${f.id}-${i}`}
                  className="p-2 rounded bg-[#0A0C0E] border border-[#2A3339] flex items-center justify-between gap-2"
                >
                  <div>
                    <StatusBadge value={f.event_kind} />{' '}
                    <span className="text-[#EDE7DC] font-medium ml-1.5">{f.label}</span>
                    <span className="text-[#8A969E] ml-2">({f.detail})</span>
                  </div>
                  <time className="font-mono text-[#8A969E]">{new Date(f.timestamp).toLocaleTimeString()}</time>
                </li>
              ))}
            </ol>
          </>
        )}
      </section>

      {/* Attack Surface Scan-to-Scan Diff */}
      <section className="bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-3">
        <h2 className="text-sm font-semibold text-[#EDE7DC] m-0 flex items-center gap-1.5">
          <GitCompare className="w-4 h-4 text-[#2E6B72]" aria-hidden="true" />
          Scan-to-Scan Attack Surface Change Intelligence
        </h2>
        {!diffResult?.comparable ? (
          <p className="text-xs text-[#8A969E] m-0">
            {String(diffResult?.reason ?? 'Import at least two scans to compare changes over time.')}
          </p>
        ) : (
          <div className="space-y-3 text-xs">
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
              <div className="p-2.5 rounded bg-[#0A0C0E] border border-[#4AA37A]/50">
                <p className="text-[#8A969E] m-0">Newly Discovered</p>
                <p className="text-lg font-bold text-[#8EE0B8] m-0">{summary?.newly_discovered_count ?? 0}</p>
              </div>
              <div className="p-2.5 rounded bg-[#0A0C0E] border border-[#E8913C]/50">
                <p className="text-[#8A969E] m-0">Changed Versions</p>
                <p className="text-lg font-bold text-[#E8913C] m-0">{summary?.changed_services_count ?? 0}</p>
              </div>
              <div className="p-2.5 rounded bg-[#0A0C0E] border border-[#E8913C]/50">
                <p className="text-[#8A969E] m-0">Not Observed This Time</p>
                <p className="text-lg font-bold text-[#F2B576] m-0">{summary?.not_observed_this_time_count ?? 0}</p>
              </div>
              <div className="p-2.5 rounded bg-[#0A0C0E] border border-[#2A3339]">
                <p className="text-[#8A969E] m-0">Persisting</p>
                <p className="text-lg font-bold text-[#EDE7DC] m-0">{summary?.persisting_count ?? 0}</p>
              </div>
              <div className="p-2.5 rounded bg-[#0A0C0E] border border-[#E05D5D]/50">
                <p className="text-[#8A969E] m-0">Affected Findings</p>
                <p className="text-lg font-bold text-[#F59B9B] m-0">{summary?.dependent_findings_count ?? 0}</p>
              </div>
            </div>
            {changedServices.length > 0 && (
              <ul className="space-y-1 list-none p-0 m-0">
                {changedServices.map((cs, i) => (
                  <li key={i} className="p-2 rounded bg-[#0A0C0E] border border-[#2A3339] font-mono text-[11px] flex items-center justify-between gap-2">
                    <span>
                      <span className="text-[#86D1DA]">{cs.canonical_value}</span>:{' '}
                      {Object.entries(cs.changes)
                        .map(([k, v]) => `${k} (${String(v.before || 'none')} -> ${String(v.after || 'none')})`)
                        .join(', ')}
                    </span>
                    <button
                      type="button"
                      onClick={() =>
                        void api.createNote(engagementId, {
                          item_type: 'task',
                          title: `Investigate changed asset ${cs.canonical_value}`,
                          body: `Observed changes in scan diff: ${JSON.stringify(cs.changes)}`,
                          status: 'open',
                        })
                      }
                      className="px-2 py-0.5 rounded bg-[#2E6B72] text-[#EDE7DC] font-sans shrink-0"
                    >
                      Create Task
                    </button>
                  </li>
                ))}
              </ul>
            )}
            <p className="text-[#8A969E] m-0">
              Note: &quot;Not observed this time&quot; indicates absence in the latest import and does not automatically mark an asset or finding as removed/fixed.
            </p>
          </div>
        )}
      </section>
    </div>
  );
};
