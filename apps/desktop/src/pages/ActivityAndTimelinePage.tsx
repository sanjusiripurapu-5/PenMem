import React, { useState } from 'react';
import { Clock, EyeOff, Plus } from 'lucide-react';
import type { Activity, NoteTask } from '../types/api';
import { StatusBadge } from '../components/StatusBadge';
import { api } from '../services/api';

interface ActivityAndTimelinePageProps {
  mode: 'activity' | 'timeline';
  engagementId: string | null;
  activities: Activity[];
  notes: NoteTask[];
  timeline: Array<{
    kind: string;
    id: string;
    title: string;
    subtitle: string;
    target: string | null;
    status: string;
    timestamp: string;
  }>;
  onRefresh: () => Promise<void>;
  onOpenNewActivity: () => void;
}

export const ActivityAndTimelinePage: React.FC<ActivityAndTimelinePageProps> = ({
  mode,
  engagementId,
  activities,
  notes,
  timeline,
  onRefresh,
  onOpenNewActivity,
}) => {
  const [selectedActivity, setSelectedActivity] = useState<Activity | null>(null);
  const [noteTitle, setNoteTitle] = useState('');
  const [noteBody, setNoteBody] = useState('');
  const [itemType, setItemType] = useState<'note' | 'task'>('task');
  const [toolFilter, setToolFilter] = useState('');

  if (!engagementId) {
    return (
      <div className="p-6 bg-[#151A1E] border border-[#2A3339] rounded-lg text-sm text-[#8A969E]">
        Select or create an engagement to record manual activities, tasks, and inspect the timeline.
      </div>
    );
  }

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!noteTitle.trim()) return;
    await api.createNote(engagementId, {
      item_type: itemType,
      title: noteTitle.trim(),
      body: noteBody.trim(),
      status: 'open',
    });
    setNoteTitle('');
    setNoteBody('');
    await onRefresh();
  };

  if (mode === 'timeline') {
    return (
      <div className="space-y-5">
        <div className="flex items-center justify-between">
          <div>
            <h1 className="text-xl font-semibold text-[#EDE7DC] m-0">Investigation Timeline</h1>
            <p className="text-sm text-[#8A969E] m-0 mt-0.5">
              Chronological cross-activity history across commands, imports, findings, and tasks.
            </p>
          </div>
          <button
            type="button"
            onClick={onOpenNewActivity}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-sm font-semibold bg-[#E8913C] text-[#0A0C0E] hover:bg-[#F1A052]"
          >
            <Plus className="w-4 h-4" aria-hidden="true" />
            Add Activity
          </button>
        </div>

        {timeline.length === 0 ? (
          <div className="p-6 bg-[#151A1E] border border-[#2A3339] rounded-lg text-sm text-[#8A969E]">
            Timeline is empty. Log a manual note or import a scan to start building investigation history.
          </div>
        ) : (
          <ol className="space-y-3 list-none p-0 m-0">
            {timeline.map((ev) => (
              <li
                key={`${ev.kind}-${ev.id}`}
                className="bg-[#151A1E] border border-[#2A3339] rounded-lg p-3.5 flex flex-wrap items-center justify-between gap-3"
              >
                <div className="flex items-start gap-3">
                  <Clock className="w-4 h-4 text-[#E8913C] mt-0.5 shrink-0" aria-hidden="true" />
                  <div>
                    <p className="text-sm font-semibold text-[#EDE7DC] m-0">{ev.title}</p>
                    <p className="text-xs text-[#8A969E] m-0 mt-0.5">
                      {ev.kind.toUpperCase()} · {ev.subtitle}
                      {ev.target ? (
                        <>
                          {' '}
                          · <span className="font-mono text-[#EDE7DC]">{ev.target}</span>
                        </>
                      ) : null}
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-2">
                  <StatusBadge value={ev.status} variant={ev.kind === 'activity' ? 'scope' : 'default'} />
                  <time className="font-mono text-xs text-[#8A969E]">
                    {new Date(ev.timestamp).toLocaleString()}
                  </time>
                </div>
              </li>
            ))}
          </ol>
        )}
      </div>
    );
  }

  const visibleActivities = toolFilter
    ? activities.filter((a) => (a.source_tool ?? '').toLowerCase().includes(toolFilter.toLowerCase()))
    : activities;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-[#EDE7DC] m-0">Activity Log & Follow-up Tasks</h1>
          <p className="text-sm text-[#8A969E] m-0 mt-0.5">
            Capture manual notes, command metadata, and review secret redaction & AI exclusions.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <input
            aria-label="Filter activities by tool"
            value={toolFilter}
            onChange={(e) => setToolFilter(e.target.value)}
            placeholder="Filter by tool (nmap, manual...)"
            className="bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-sm text-[#EDE7DC]"
          />
          <button
            type="button"
            onClick={onOpenNewActivity}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-sm font-semibold bg-[#E8913C] text-[#0A0C0E] hover:bg-[#F1A052]"
          >
            <Plus className="w-4 h-4" aria-hidden="true" />
            Log Activity
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="lg:col-span-2 space-y-4">
          <div className="table-wrapper" tabIndex={0} role="region" aria-labelledby="act-cap">
            <table className="pm-table">
              <caption id="act-cap" className="visually-hidden">
                Activities
              </caption>
              <thead>
                <tr>
                  <th scope="col">Title</th>
                  <th scope="col">Tool</th>
                  <th scope="col">Target</th>
                  <th scope="col">Scope</th>
                  <th scope="col">AI Privacy</th>
                </tr>
              </thead>
              <tbody>
                {visibleActivities.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="text-[#8A969E]">
                      No activities match your filters.
                    </td>
                  </tr>
                ) : (
                  visibleActivities.map((act) => (
                    <tr
                      key={act.id}
                      className={selectedActivity?.id === act.id ? 'bg-[#E8913C]/10' : ''}
                    >
                      <th scope="row" className="font-normal">
                        <button
                          type="button"
                          onClick={() => setSelectedActivity(act)}
                          className="text-left text-sm font-medium text-[#EDE7DC] hover:text-[#E8913C]"
                        >
                          {act.title}
                        </button>
                      </th>
                      <td data-label="Tool" className="text-xs text-[#8A969E]">
                        {act.source_tool || 'manual'}
                      </td>
                      <td data-label="Target" className="font-mono text-xs text-[#EDE7DC]">
                        {act.target || '—'}
                      </td>
                      <td data-label="Scope">
                        <StatusBadge value={act.scope_decision} variant="scope" />
                      </td>
                      <td data-label="AI Privacy">
                        <button
                          type="button"
                          onClick={async () => {
                            await api.updateActivity(engagementId, act.id, {
                              exclude_from_ai: !act.exclude_from_ai,
                            });
                            await onRefresh();
                          }}
                          className="inline-flex items-center gap-1 text-xs px-2 py-0.5 rounded border border-[#2A3339] text-[#EDE7DC] hover:border-[#E8913C]"
                        >
                          <EyeOff className="w-3.5 h-3.5" aria-hidden="true" />
                          {act.exclude_from_ai ? 'Excluded' : 'Included'}
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {selectedActivity && (
            <section className="pm-card bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-2">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-[#EDE7DC] m-0">{selectedActivity.title}</h2>
                <span className="text-xs text-[#8A969E]">Retention: {selectedActivity.retention_mode}</span>
              </div>
              {selectedActivity.command_redacted && (
                <pre className="p-2.5 rounded bg-[#0A0C0E] border border-[#2A3339] font-mono text-xs text-[#86D1DA] overflow-x-auto m-0">
                  {selectedActivity.command_redacted}
                </pre>
              )}
              {selectedActivity.output_redacted && (
                <pre className="p-2.5 rounded bg-[#0A0C0E] border border-[#2A3339] font-mono text-xs text-[#EDE7DC] max-h-48 overflow-auto m-0">
                  {selectedActivity.output_redacted}
                </pre>
              )}
              {selectedActivity.notes && (
                <p className="text-xs text-[#EDE7DC]/90 m-0">{selectedActivity.notes}</p>
              )}
            </section>
          )}
        </div>

        {/* Notes & Follow-up Tasks Panel */}
        <section className="pm-card bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-4">
          <h2 className="text-sm font-semibold text-[#EDE7DC] m-0">Notes & Follow-up Tasks</h2>
          <form onSubmit={handleAddNote} className="space-y-2">
            <div className="flex gap-2">
              <select
                aria-label="Note or task type"
                value={itemType}
                onChange={(e) => setItemType(e.target.value as 'note' | 'task')}
                className="bg-[#0A0C0E] border border-[#2A3339] rounded px-2 py-1 text-xs text-[#EDE7DC]"
              >
                <option value="task">Task</option>
                <option value="note">Note</option>
              </select>
              <input
                required
                aria-label="Title"
                value={noteTitle}
                onChange={(e) => setNoteTitle(e.target.value)}
                placeholder="Validate admin endpoint auth..."
                className="flex-1 bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1 text-sm text-[#EDE7DC]"
              />
            </div>
            <textarea
              aria-label="Details"
              rows={2}
              value={noteBody}
              onChange={(e) => setNoteBody(e.target.value)}
              placeholder="Optional notes (secrets are automatically redacted)"
              className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-xs text-[#EDE7DC]"
            />
            <button
              type="submit"
              className="w-full px-3 py-1.5 rounded text-xs font-semibold bg-[#2E6B72] text-[#EDE7DC] hover:bg-[#387F87]"
            >
              Save {itemType === 'task' ? 'Task' : 'Note'}
            </button>
          </form>

          <ul className="space-y-2 list-none p-0 m-0">
            {notes.map((n) => (
              <li key={n.id} className="p-2.5 rounded bg-[#0A0C0E] border border-[#2A3339] text-xs space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-semibold text-[#EDE7DC]">{n.title}</span>
                  <button
                    type="button"
                    onClick={async () => {
                      const nextStatus = n.status === 'done' ? 'open' : 'done';
                      await api.updateNote(engagementId, n.id, { status: nextStatus });
                      await onRefresh();
                    }}
                    className="px-1.5 py-0.5 rounded border border-[#2A3339] hover:border-[#E8913C]"
                  >
                    {n.status}
                  </button>
                </div>
                {n.body && <p className="text-[#8A969E] m-0">{n.body}</p>}
              </li>
            ))}
          </ul>
        </section>
      </div>
    </div>
  );
};
