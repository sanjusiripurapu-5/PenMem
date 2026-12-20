import React, { useCallback, useEffect, useState } from 'react';
import { BookOpen, Calculator, Download, FileText, Wrench } from 'lucide-react';
import { api, downloadAuthenticated } from '../services/api';

interface ReportsAndToolsPageProps {
  engagementId: string | null;
}

export const ReportsAndToolsPage: React.FC<ReportsAndToolsPageProps> = ({ engagementId }) => {
  const [includeUnconfirmed, setIncludeUnconfirmed] = useState(false);
  const [reportType, setReportType] = useState<'technical' | 'executive'>('technical');
  const [reviewStatus, setReviewStatus] = useState<'draft' | 'reviewer_approved' | 'final'>('draft');

  // Offline Micro-Utilities
  const [utilOp, setUtilOp] = useState('jwt_decode');
  const [utilInput, setUtilInput] = useState('');
  const [utilOutput, setUtilOutput] = useState('');
  const [utilError, setUtilError] = useState<string | null>(null);

  // CVSS Calculator
  const [cvss, setCvss] = useState({ av: 'N', ac: 'L', pr: 'N', ui: 'N', s: 'U', c: 'H', i: 'L', a: 'N' });
  const [cvssResult, setCvssResult] = useState<{ score: number; severity: string; vector: string } | null>(null);

  // Knowledge Base
  const [kbNotes, setKbNotes] = useState<Array<{ id: string; title: string; category: string; tags: string; content: string }>>([]);
  const [kbTitle, setKbTitle] = useState('');
  const [kbTags, setKbTags] = useState('');
  const [kbContent, setKbContent] = useState('');

  const loadKb = useCallback(async () => {
    setKbNotes(await api.listKb());
  }, []);

  useEffect(() => {
    void loadKb();
  }, [loadKb]);

  const handleRunUtil = async (e: React.FormEvent) => {
    e.preventDefault();
    setUtilError(null);
    try {
      const res = await api.runUtility(utilOp, utilInput);
      setUtilOutput(res.result);
    } catch (err) {
      setUtilError(err instanceof Error ? err.message : 'Transform failed');
    }
  };

  const handleCalcCvss = async () => {
    setCvssResult(await api.calculateCvss(cvss));
  };

  const handleAddKb = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!kbTitle.trim()) return;
    await api.createKb({ title: kbTitle.trim(), category: 'technique', tags: kbTags.trim(), content: kbContent });
    setKbTitle('');
    setKbTags('');
    setKbContent('');
    await loadKb();
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-[#EDE7DC] m-0 flex items-center gap-2">
          <FileText className="w-5 h-5 text-[#E8913C]" aria-hidden="true" />
          Reports, Offline Utilities & Knowledge Base
        </h1>
        <p className="text-sm text-[#8A969E] m-0 mt-0.5">
          One-click assessment reports, local CyberChef-style decoders, CVSS v3.1 calculator, and reusable methodology notes.
        </p>
      </div>

      {/* Report Export */}
      <section className="bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-3">
        <h2 className="text-sm font-semibold text-[#EDE7DC] m-0">One-Click Report Export</h2>
        {!engagementId ? (
          <p className="text-xs text-[#8A969E] m-0">Select an engagement to export its Markdown or HTML report.</p>
        ) : (
          <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="flex flex-wrap items-center gap-3">
              <label className="inline-flex items-center gap-1.5">
                <span className="text-[#8A969E]">Report Type:</span>
                <select
                  aria-label="Report type"
                  value={reportType}
                  onChange={(e) => setReportType(e.target.value as 'technical' | 'executive')}
                  className="bg-[#0A0C0E] border border-[#2A3339] rounded px-2 py-1 text-[#EDE7DC]"
                >
                  <option value="technical">Technical Report</option>
                  <option value="executive">Executive Summary</option>
                </select>
              </label>
              <label className="inline-flex items-center gap-1.5">
                <span className="text-[#8A969E]">Status:</span>
                <select
                  aria-label="Publication status"
                  value={reviewStatus}
                  onChange={(e) => setReviewStatus(e.target.value as 'draft' | 'reviewer_approved' | 'final')}
                  className="bg-[#0A0C0E] border border-[#2A3339] rounded px-2 py-1 text-[#EDE7DC]"
                >
                  <option value="draft">Draft</option>
                  <option value="reviewer_approved">Reviewer Approved</option>
                  <option value="final">Final</option>
                </select>
              </label>
              <label className="inline-flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={includeUnconfirmed}
                  onChange={(e) => setIncludeUnconfirmed(e.target.checked)}
                />
                <span>Include unverified / needs-validation findings (confirmed only by default)</span>
              </label>
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() =>
                  void downloadAuthenticated(
                    `/engagements/${engagementId}/reports/export?format=markdown&report_type=${reportType}&review_status=${reviewStatus}&include_unconfirmed=${includeUnconfirmed}`,
                    `assessment-${reportType}-report.md`,
                  )
                }
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded font-semibold bg-[#E8913C] text-[#0A0C0E]"
              >
                <Download className="w-3.5 h-3.5" aria-hidden="true" />
                Export Markdown (.md)
              </button>
              <button
                type="button"
                onClick={() =>
                  void downloadAuthenticated(
                    `/engagements/${engagementId}/reports/export?format=html&report_type=${reportType}&review_status=${reviewStatus}&include_unconfirmed=${includeUnconfirmed}`,
                    `assessment-${reportType}-report.html`,
                  )
                }
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded font-semibold bg-[#2E6B72] text-[#EDE7DC]"
              >
                <Download className="w-3.5 h-3.5" aria-hidden="true" />
                Export Print-Ready HTML (.html)
              </button>
            </div>
          </div>
        )}
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {/* Offline Micro-Utilities */}
        <section className="bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-3">
          <h2 className="text-sm font-semibold text-[#EDE7DC] m-0 flex items-center gap-1.5">
            <Wrench className="w-4 h-4 text-[#E8913C]" aria-hidden="true" />
            Offline Micro-Utilities (No External Web Requests)
          </h2>
          <form onSubmit={handleRunUtil} className="space-y-2 text-xs">
            <select
              aria-label="Utility operation"
              value={utilOp}
              onChange={(e) => setUtilOp(e.target.value)}
              className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-[#EDE7DC]"
            >
              <option value="jwt_decode">Decode JWT Header & Payload</option>
              <option value="base64_decode">Base64 Decode</option>
              <option value="base64_encode">Base64 Encode</option>
              <option value="url_decode">URL Decode</option>
              <option value="url_encode">URL Encode</option>
              <option value="identify_hash">Identify Hash Type</option>
              <option value="epoch_to_iso">Unix Epoch to UTC ISO</option>
            </select>
            <textarea
              aria-label="Utility input"
              rows={3}
              value={utilInput}
              onChange={(e) => setUtilInput(e.target.value)}
              placeholder="Paste token, hash, or encoded string safely locally..."
              className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 font-mono text-[#EDE7DC]"
            />
            <button type="submit" className="px-3 py-1.5 rounded font-semibold bg-[#2E6B72] text-[#EDE7DC]">
              Run Locally
            </button>
          </form>
          {utilError && <p className="text-xs text-[#F59B9B] m-0">{utilError}</p>}
          {utilOutput && (
            <pre className="p-2.5 rounded bg-[#0A0C0E] border border-[#2A3339] font-mono text-xs text-[#86D1DA] max-h-44 overflow-auto m-0">
              {utilOutput}
            </pre>
          )}
        </section>

        {/* CVSS v3.1 Calculator */}
        <section className="bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-3 text-xs">
          <h2 className="text-sm font-semibold text-[#EDE7DC] m-0 flex items-center gap-1.5">
            <Calculator className="w-4 h-4 text-[#2E6B72]" aria-hidden="true" />
            CVSS v3.1 Base Score Calculator
          </h2>
          <div className="grid grid-cols-4 gap-2">
            {(
              [
                ['av', 'AV', ['N', 'A', 'L', 'P']],
                ['ac', 'AC', ['L', 'H']],
                ['pr', 'PR', ['N', 'L', 'H']],
                ['ui', 'UI', ['N', 'R']],
                ['s', 'Scope', ['U', 'C']],
                ['c', 'Conf', ['N', 'L', 'H']],
                ['i', 'Integ', ['N', 'L', 'H']],
                ['a', 'Avail', ['N', 'L', 'H']],
              ] as Array<[keyof typeof cvss, string, string[]]>
            ).map(([key, label, opts]) => (
              <div key={key}>
                <label className="block text-[#8A969E] mb-1">{label}</label>
                <select
                  value={cvss[key]}
                  onChange={(e) => setCvss((prev) => ({ ...prev, [key]: e.target.value }))}
                  className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-2 py-1 text-[#EDE7DC]"
                >
                  {opts.map((o) => (
                    <option key={o} value={o}>{o}</option>
                  ))}
                </select>
              </div>
            ))}
          </div>
          <button
            type="button"
            onClick={() => void handleCalcCvss()}
            className="px-3 py-1.5 rounded font-semibold bg-[#E8913C] text-[#0A0C0E]"
          >
            Calculate CVSS v3.1
          </button>
          {cvssResult && (
            <div className="p-2.5 rounded bg-[#0A0C0E] border border-[#2A3339] font-mono">
              Score: <strong className="text-[#E8913C]">{cvssResult.score}</strong> ({cvssResult.severity}) · {cvssResult.vector}
            </div>
          )}
        </section>
      </div>

      {/* Reusable Knowledge Base */}
      <section className="bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-3 text-xs">
        <h2 className="text-sm font-semibold text-[#EDE7DC] m-0 flex items-center gap-1.5">
          <BookOpen className="w-4 h-4 text-[#E8913C]" aria-hidden="true" />
          Personal Knowledge Base (Separate from Engagement Facts)
        </h2>
        <form onSubmit={handleAddKb} className="grid grid-cols-1 md:grid-cols-3 gap-2">
          <input
            required
            value={kbTitle}
            onChange={(e) => setKbTitle(e.target.value)}
            placeholder="Note title (e.g. Kerberoasting checks)"
            className="bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-[#EDE7DC]"
          />
          <input
            value={kbTags}
            onChange={(e) => setKbTags(e.target.value)}
            placeholder="Tags (ad, kerberos, windows)"
            className="bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-[#EDE7DC]"
          />
          <button type="submit" className="px-3 py-1.5 rounded font-semibold bg-[#2E6B72] text-[#EDE7DC]">
            Save KB Note
          </button>
          <textarea
            rows={2}
            value={kbContent}
            onChange={(e) => setKbContent(e.target.value)}
            placeholder="Reusable commands, checklists, or methodology references..."
            className="md:col-span-3 bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-[#EDE7DC]"
          />
        </form>
        <ul className="grid grid-cols-1 md:grid-cols-2 gap-2 list-none p-0 m-0">
          {kbNotes.map((n) => (
            <li key={n.id} className="p-2.5 rounded bg-[#0A0C0E] border border-[#2A3339]">
              <p className="font-semibold text-[#EDE7DC] m-0">{n.title}</p>
              {n.tags && <p className="text-[#86D1DA] m-0 mt-0.5">{n.tags}</p>}
              <p className="text-[#8A969E] m-0 mt-1 whitespace-pre-wrap">{n.content}</p>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
};
