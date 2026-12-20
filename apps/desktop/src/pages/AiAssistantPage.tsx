import React, { useState } from 'react';
import { Bot, Eye, Send, Shield } from 'lucide-react';
import type { AiCopilotMode, AiStructuredResponse, Engagement } from '../types/api';
import { StatusBadge } from '../components/StatusBadge';
import { api } from '../services/api';

interface AiAssistantPageProps {
  engagement: Engagement | null;
}

const AI_MODES: Array<{ id: AiCopilotMode; label: string; hint: string }> = [
  { id: 'engagement_analyst', label: 'Engagement Analyst', hint: 'Summarize assessment state, gaps, and discoveries.' },
  { id: 'graph_analyst', label: 'Graph Analyst', hint: 'Explain relationships, attack paths, and supporting evidence.' },
  { id: 'evidence_analyst', label: 'Evidence Analyst', hint: 'Correlate evidence, detect contradictions, and find missing context.' },
  { id: 'finding_assistant', label: 'Finding Assistant', hint: 'Draft description/impact/remediation strictly from recorded evidence.' },
  { id: 'retest_analyst', label: 'Retest Analyst', hint: 'Compare prior findings against new observations and retests.' },
];

export const AiAssistantPage: React.FC<AiAssistantPageProps> = ({ engagement }) => {
  const [question, setQuestion] = useState('');
  const [mode, setMode] = useState<AiCopilotMode>('engagement_analyst');
  const [allowCloud, setAllowCloud] = useState(false);
  const [previewedForQuestion, setPreviewedForQuestion] = useState('');
  const [loading, setLoading] = useState(false);
  const [preview, setPreview] = useState<{
    sensitivity: string;
    provider_route: string;
    cloud_allowed: boolean;
    reason: string;
    records_included: number;
    records_excluded_by_user: number;
    sanitized_preview: string;
  } | null>(null);
  const [responses, setResponses] = useState<AiStructuredResponse[]>([]);
  const [error, setError] = useState<string | null>(null);

  if (!engagement) {
    return (
      <div className="p-6 bg-[#151A1E] border border-[#2A3339] rounded-lg text-sm text-[#8A969E]">
        Select an engagement first to query the privacy-aware investigation assistant.
      </div>
    );
  }

  const handlePreview = async () => {
    if (!question.trim()) return;
    setError(null);
    try {
      const res = await api.previewAi({
        engagement_id: engagement.id,
        question: question.trim(),
        mode,
        allow_cloud: allowCloud,
      });
      setPreview(res);
      setPreviewedForQuestion(question.trim());
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Preview failed');
    }
  };

  const handleAsk = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!question.trim()) return;
    if (allowCloud && previewedForQuestion !== question.trim()) {
      setError('Review the sanitized context via "Preview Routing & Context" before sending to an external cloud provider.');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await api.askAi({
        engagement_id: engagement.id,
        question: question.trim(),
        mode,
        allow_cloud: allowCloud,
      });
      setResponses((prev) => [res, ...prev]);
      setQuestion('');
      setPreview(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Assistant request failed');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-[#EDE7DC] m-0">Investigation AI Assistant</h1>
          <p className="text-sm text-[#8A969E] m-0 mt-0.5">
            Read-only advisory retrieval grounded in recorded facts for <strong className="text-[#EDE7DC]">{engagement.name}</strong>.
          </p>
        </div>
        <div className="flex items-center gap-2 text-xs">
          <StatusBadge value={engagement.ai_cloud_opt_in ? 'cloud_opt_in_enabled' : 'local_only'} />
        </div>
      </div>

      {error && (
        <div role="alert" className="p-3 rounded border border-[#E05D5D] bg-[#E05D5D]/15 text-sm text-[#F59B9B]">
          {error}
        </div>
      )}

      <form onSubmit={handleAsk} className="bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <label htmlFor="ai-mode-select" className="text-xs font-medium text-[#8A969E]">
            Copilot Mode:
          </label>
          <select
            id="ai-mode-select"
            value={mode}
            onChange={(e) => setMode(e.target.value as AiCopilotMode)}
            className="bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1 text-xs text-[#EDE7DC]"
          >
            {AI_MODES.map((m) => (
              <option key={m.id} value={m.id}>
                {m.label}
              </option>
            ))}
          </select>
          <span className="text-xs text-[#8A969E]">
            {AI_MODES.find((m) => m.id === mode)?.hint}
          </span>
        </div>
        <label htmlFor="ai-question-input" className="block text-xs font-medium text-[#8A969E]">
          Ask about discovered hosts, tested services, unverified findings, or next checks
        </label>
        <textarea
          id="ai-question-input"
          rows={3}
          required
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          placeholder="e.g. What has been discovered so far, which findings remain unverified, and what should we check next?"
          className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-3 py-2 text-sm text-[#EDE7DC]"
        />
        <div className="flex flex-wrap items-center justify-between gap-3">
          <label className="inline-flex items-center gap-2 text-xs text-[#EDE7DC] cursor-pointer">
            <input
              type="checkbox"
              checked={allowCloud}
              onChange={(e) => setAllowCloud(e.target.checked)}
              disabled={!engagement.ai_cloud_opt_in}
            />
            <span>
              Allow sanitized cloud routing for this query
              {!engagement.ai_cloud_opt_in && ' (blocked: enable engagement Cloud AI opt-in first)'}
            </span>
          </label>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handlePreview}
              disabled={!question.trim()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-medium bg-[#0A0C0E] border border-[#2A3339] text-[#EDE7DC] hover:border-[#2E6B72] disabled:opacity-50"
            >
              <Eye className="w-3.5 h-3.5" aria-hidden="true" />
              Preview Routing & Context
            </button>
            <button
              type="submit"
              disabled={loading || !question.trim()}
              className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded text-sm font-semibold bg-[#E8913C] text-[#0A0C0E] hover:bg-[#F1A052] disabled:opacity-50"
            >
              <Send className="w-4 h-4" aria-hidden="true" />
              {loading ? 'Retrieving…' : 'Ask Assistant'}
            </button>
          </div>
        </div>
      </form>

      {preview && (
        <section className="bg-[#151A1E] border border-[#2E6B72] rounded-lg p-4 space-y-2 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="font-semibold text-[#86D1DA] flex items-center gap-1.5">
              <Shield className="w-4 h-4" aria-hidden="true" />
              Privacy & Routing Disclosure
            </span>
            <div className="flex items-center gap-2">
              <StatusBadge value={preview.sensitivity} />
              <StatusBadge value={preview.provider_route} />
            </div>
          </div>
          <p className="text-[#EDE7DC] m-0">{preview.reason}</p>
          <p className="text-[#8A969E] m-0">
            Included records: {preview.records_included} · Excluded by user: {preview.records_excluded_by_user}
          </p>
          <pre className="p-2.5 rounded bg-[#0A0C0E] border border-[#2A3339] font-mono text-[11px] text-[#EDE7DC] max-h-40 overflow-auto m-0">
            {preview.sanitized_preview}
          </pre>
        </section>
      )}

      {responses.length === 0 ? (
        <div className="p-6 bg-[#151A1E] border border-[#2A3339] rounded-lg text-sm text-[#8A969E] flex items-center gap-2">
          <Bot className="w-4 h-4 text-[#E8913C]" aria-hidden="true" />
          <span>
            Ask a question above. Responses separate <strong>Recorded evidence</strong> from{' '}
            <strong>Interpretation</strong>, <strong>Unknowns</strong>, and <strong>Suggested follow-up</strong>.
          </span>
        </div>
      ) : (
        <div className="space-y-4">
          {responses.map((res) => (
            <article key={res.message_id} className="bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#2A3339] pb-2">
                <span className="text-xs font-mono text-[#86D1DA]">
                  {res.mode ? `[${res.mode}] · ` : ''}Route: {res.provider_route} ({res.model_name}) · {res.cloud_used ? 'Cloud (sanitized)' : 'Local'}
                </span>
                <div className="flex items-center gap-2">
                  {res.uncertainty && <StatusBadge value={res.uncertainty} />}
                  <StatusBadge value={res.sensitivity} />
                </div>
              </div>
              <div>
                <h2 className="text-xs uppercase tracking-wider text-[#E8913C] m-0">Answer</h2>
                <p className="text-sm text-[#EDE7DC] mt-1 mb-0">{res.answer}</p>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                <div className="p-3 rounded bg-[#0A0C0E] border border-[#2A3339]">
                  <h3 className="text-xs font-semibold text-[#86D1DA] m-0 mb-1.5">Recorded Evidence</h3>
                  {res.recorded_evidence.length === 0 ? (
                    <p className="text-[#8A969E] m-0">No recorded evidence cited.</p>
                  ) : (
                    <ul className="space-y-1 list-disc pl-4 m-0">
                      {res.recorded_evidence.map((ev, i) => (
                        <li key={i}>{ev}</li>
                      ))}
                    </ul>
                  )}
                </div>
                <div className="p-3 rounded bg-[#0A0C0E] border border-[#2A3339]">
                  <h3 className="text-xs font-semibold text-[#E8913C] m-0 mb-1.5">Unknowns & Gaps</h3>
                  <ul className="space-y-1 list-disc pl-4 m-0">
                    {res.unknowns.map((u, i) => (
                      <li key={i}>{u}</li>
                    ))}
                  </ul>
                </div>
              </div>
              <div className="text-xs">
                <h3 className="text-xs font-semibold text-[#8A969E] m-0 mb-1">Interpretation</h3>
                <p className="text-[#EDE7DC]/90 m-0">{res.interpretation}</p>
              </div>
              <div className="text-xs">
                <h3 className="text-xs font-semibold text-[#8A969E] m-0 mb-1">Suggested Follow-up (Advisory)</h3>
                <ul className="space-y-1 list-disc pl-4 m-0">
                  {res.suggested_followup.map((s, i) => (
                    <li key={i}>{s}</li>
                  ))}
                </ul>
              </div>
              {res.citations.length > 0 && (
                <div className="pt-2 border-t border-[#2A3339] flex flex-wrap gap-1.5">
                  {res.citations.map((c) => (
                    <span
                      key={c.ref_id}
                      className="px-2 py-0.5 rounded bg-[#0A0C0E] border border-[#2E6B72] font-mono text-[11px] text-[#86D1DA]"
                    >
                      [{c.ref_id}] {c.title}
                    </span>
                  ))}
                </div>
              )}
            </article>
          ))}
        </div>
      )}
    </div>
  );
};
