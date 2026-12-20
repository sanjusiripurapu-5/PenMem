import React, { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, ClipboardPaste, Download, Eye, FileLock2, KeyRound, Plus, RotateCw, ShieldCheck, Trash2, Upload } from 'lucide-react';
import type { Activity, Asset, CredentialItem, Evidence, Finding } from '../types/api';
import { StatusBadge } from '../components/StatusBadge';
import { ModalDialog } from '../components/ModalDialog';
import { api, downloadAuthenticated } from '../services/api';

interface FindingsAndEvidencePageProps {
  mode: 'findings' | 'evidence';
  engagementId: string | null;
  findings: Finding[];
  evidenceList: Evidence[];
  assets: Asset[];
  activities: Activity[];
  onRefresh: () => Promise<void>;
}

export const FindingsAndEvidencePage: React.FC<FindingsAndEvidencePageProps> = ({
  mode,
  engagementId,
  findings,
  evidenceList,
  assets,
  activities,
  onRefresh,
}) => {
  const [showNewFinding, setShowNewFinding] = useState(false);
  const [fTitle, setFTitle] = useState('');
  const [fSeverity, setFSeverity] = useState<Finding['severity']>('medium');
  const [fValidation, setFValidation] = useState<Finding['validation_status']>('needs_validation');
  const [fAssetId, setFAssetId] = useState('');
  const [fDesc, setFDesc] = useState('');
  const [fImpact, setFImpact] = useState('');
  const [fRemediation, setFRemediation] = useState('');

  const [evFile, setEvFile] = useState<File | null>(null);
  const [evType, setEvType] = useState('terminal_output');
  const [evFindingId, setEvFindingId] = useState('');
  const [evActivityId, setEvActivityId] = useState('');
  const [verifyMsg, setVerifyMsg] = useState<string | null>(null);
  const [previewData, setPreviewData] = useState<{
    evidence: Evidence;
    is_redacted_derivative: boolean;
    preview_text: string;
  } | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Finding Templates & Retest state
  const [templates, setTemplates] = useState<Array<{ id: string; title: string; severity: string; description: string; impact: string; remediation: string }>>([]);
  const [evCorrelations, setEvCorrelations] = useState<{
    exact_duplicates: Array<{ sha256: string; count: number; items: Array<{ id: string; filename: string; created_at: string }> }>;
    modified_versions: Array<{ filename: string; distinct_hashes: number; items: Array<{ id: string; sha256: string; created_at: string }> }>;
  } | null>(null);
  const [retestTarget, setRetestTarget] = useState<Finding | null>(null);
  const [retestResult, setRetestResult] = useState('fixed');
  const [retestNotes, setRetestNotes] = useState('');

  // Encrypted Credentials Vault state
  const [credentials, setCredentials] = useState<CredentialItem[]>([]);
  const [credLabel, setCredLabel] = useState('');
  const [credUser, setCredUser] = useState('');
  const [credType, setCredType] = useState('password');
  const [credSecret, setCredSecret] = useState('');
  const [credAssetId, setCredAssetId] = useState('');
  const [revealedSecret, setRevealedSecret] = useState<{ id: string; secret: string } | null>(null);

  const loadExtras = useCallback(async () => {
    const tmpls = await api.listFindingTemplates();
    setTemplates(tmpls);
    if (engagementId) {
      const [creds, corr] = await Promise.all([
        api.listCredentials(engagementId),
        api.getEvidenceCorrelations(engagementId),
      ]);
      setCredentials(creds);
      setEvCorrelations(corr);
    }
  }, [engagementId]);

  useEffect(() => {
    void loadExtras();
  }, [loadExtras]);

  // Ctrl+V clipboard screenshot paste directly into encrypted Evidence Vault
  useEffect(() => {
    if (mode !== 'evidence' || !engagementId) return;
    const onPaste = async (e: ClipboardEvent) => {
      const items = e.clipboardData?.items;
      if (!items) return;
      for (const item of Array.from(items)) {
        if (item.type.startsWith('image/')) {
          const blob = item.getAsFile();
          if (blob) {
            const file = new File([blob], `clipboard-${Date.now()}.png`, { type: item.type });
            await api.uploadEvidence(engagementId, file, { evidence_type: 'screenshot' });
            setVerifyMsg('Pasted screenshot encrypted and stored in Evidence Vault.');
            await onRefresh();
          }
        }
      }
    };
    window.addEventListener('paste', onPaste);
    return () => window.removeEventListener('paste', onPaste);
  }, [mode, engagementId, onRefresh]);

  if (!engagementId) {
    return (
      <div className="p-6 bg-[#151A1E] border border-[#2A3339] rounded-lg text-sm text-[#8A969E]">
        Select or create an engagement to manage findings and encrypted evidence artefacts.
      </div>
    );
  }

  const handleCreateFinding = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await api.createFinding(engagementId, {
        title: fTitle.trim(),
        severity: fSeverity,
        validation_status: fValidation,
        asset_id: fAssetId || null,
        description: fDesc || null,
        impact: fImpact || null,
        remediation: fRemediation || null,
      });
      setShowNewFinding(false);
      setFTitle('');
      setFDesc('');
      setFImpact('');
      setFRemediation('');
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create finding');
    }
  };

  const handleUploadEvidence = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!evFile) return;
    setError(null);
    try {
      await api.uploadEvidence(engagementId, evFile, {
        evidence_type: evType,
        finding_id: evFindingId || undefined,
        activity_id: evActivityId || undefined,
      });
      setEvFile(null);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Evidence upload failed');
    }
  };

  const handleVerify = async (evId: string) => {
    setVerifyMsg(null);
    const res = await api.verifyEvidence(engagementId, evId);
    setVerifyMsg(
      res.verified
        ? `Verified SHA-256 integrity (${res.computed_sha256.slice(0, 16)}...)`
        : `INTEGRITY MISMATCH! Expected ${res.stored_sha256.slice(0, 12)}, got ${res.computed_sha256}`,
    );
  };

  const handlePreview = async (evId: string, preferRedacted = true) => {
    const res = await api.previewEvidence(engagementId, evId, preferRedacted);
    setPreviewData({
      evidence: res.evidence,
      is_redacted_derivative: res.is_redacted_derivative,
      preview_text: res.preview_text,
    });
  };

  const handleCreateCred = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!engagementId || !credLabel.trim() || !credSecret) return;
    await api.createCredential(engagementId, {
      label: credLabel.trim(),
      username: credUser.trim(),
      credential_type: credType,
      secret_value: credSecret,
      asset_id: credAssetId || null,
    });
    setCredLabel('');
    setCredUser('');
    setCredSecret('');
    await loadExtras();
  };

  const handleRecordRetest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!engagementId || !retestTarget) return;
    const res = await api.recordRetest(engagementId, retestTarget.id, {
      result: retestResult,
      notes: retestNotes.trim() || undefined,
    });
    if (res.regression_detected) {
      setVerifyMsg(`Regression detected on "${retestTarget.title}": finding reopened.`);
    }
    setRetestTarget(null);
    setRetestNotes('');
    await onRefresh();
  };

  if (mode === 'evidence') {
    return (
      <div className="space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h1 className="text-xl font-semibold text-[#EDE7DC] m-0">Encrypted Evidence & Credentials Vault</h1>
            <p className="text-sm text-[#8A969E] m-0 mt-0.5">
              AES-256-GCM encrypted originals with SHA-256 verification. Press <kbd className="px-1 bg-[#151A1E] border border-[#2A3339] rounded">Ctrl+V</kbd> anywhere here to paste a screenshot directly.
            </p>
          </div>
          <span className="inline-flex items-center gap-1.5 text-xs text-[#86D1DA] px-2.5 py-1 rounded bg-[#151A1E] border border-[#2A3339]">
            <ClipboardPaste className="w-3.5 h-3.5" aria-hidden="true" />
            Clipboard paste active
          </span>
        </div>

        {error && (
          <div role="alert" className="p-3 rounded border border-[#E05D5D] bg-[#E05D5D]/15 text-sm text-[#F59B9B]">
            {error}
          </div>
        )}
        {verifyMsg && (
          <div role="status" className="p-3 rounded border border-[#4AA37A] bg-[#4AA37A]/15 text-sm text-[#8EE0B8] flex items-center gap-2">
            <ShieldCheck className="w-4 h-4" aria-hidden="true" />
            <span>{verifyMsg}</span>
          </div>
        )}

        {evCorrelations &&
          (evCorrelations.exact_duplicates.length > 0 || evCorrelations.modified_versions.length > 0) && (
            <div className="p-3 rounded border border-[#E8913C]/60 bg-[#E8913C]/10 text-xs space-y-1">
              <p className="font-semibold text-[#E8913C] m-0">
                Evidence Correlation Notice (All Originals Preserved)
              </p>
              {evCorrelations.exact_duplicates.map((d) => (
                <p key={d.sha256} className="text-[#EDE7DC] m-0">
                  • Exact SHA-256 duplicate ({d.count}x): {d.items.map((i) => i.filename).join(', ')} ({d.sha256.slice(0, 12)}…)
                </p>
              ))}
              {evCorrelations.modified_versions.map((mv) => (
                <p key={mv.filename} className="text-[#F2B576] m-0">
                  • Modified version detected for &quot;{mv.filename}&quot; ({mv.distinct_hashes} distinct hashes — verify provenance).
                </p>
              ))}
            </div>
          )}

        <form onSubmit={handleUploadEvidence} className="bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 grid grid-cols-1 md:grid-cols-4 gap-3 items-end">
          <div>
            <label htmlFor="ev-file-input" className="block text-xs text-[#8A969E] mb-1">
              Evidence File (max 25 MiB)
            </label>
            <input
              id="ev-file-input"
              type="file"
              required
              onChange={(e) => setEvFile(e.target.files?.[0] ?? null)}
              className="w-full text-xs text-[#EDE7DC]"
            />
          </div>
          <div>
            <label htmlFor="ev-type-select" className="block text-xs text-[#8A969E] mb-1">
              Evidence Type
            </label>
            <select
              id="ev-type-select"
              value={evType}
              onChange={(e) => setEvType(e.target.value)}
              className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-sm text-[#EDE7DC]"
            >
              <option value="terminal_output">Terminal Output</option>
              <option value="request_response">Request / Response</option>
              <option value="screenshot">Screenshot</option>
              <option value="scan_report">Scan Report</option>
              <option value="packet_log_excerpt">Packet / Log Excerpt</option>
              <option value="note">Note</option>
              <option value="attachment">Attachment</option>
            </select>
          </div>
          <div>
            <label htmlFor="ev-finding-select" className="block text-xs text-[#8A969E] mb-1">
              Link to Finding (optional)
            </label>
            <select
              id="ev-finding-select"
              value={evFindingId}
              onChange={(e) => setEvFindingId(e.target.value)}
              className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-sm text-[#EDE7DC]"
            >
              <option value="">None</option>
              {findings.map((f) => (
                <option key={f.id} value={f.id}>
                  {f.title}
                </option>
              ))}
            </select>
          </div>
          <button
            type="submit"
            disabled={!evFile}
            className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded text-sm font-semibold bg-[#E8913C] text-[#0A0C0E] hover:bg-[#F1A052] disabled:opacity-50"
          >
            <Upload className="w-4 h-4" aria-hidden="true" />
            Encrypt & Store
          </button>
        </form>

        <div className="table-wrapper" tabIndex={0} role="region" aria-labelledby="ev-cap">
          <table className="pm-table">
            <caption id="ev-cap" className="visually-hidden">
              Evidence artefacts
            </caption>
            <thead>
              <tr>
                <th scope="col">Filename</th>
                <th scope="col">Type</th>
                <th scope="col">SHA-256</th>
                <th scope="col">Redaction</th>
                <th scope="col">Actions</th>
              </tr>
            </thead>
            <tbody>
              {evidenceList.length === 0 ? (
                <tr>
                  <td colSpan={5} className="text-[#8A969E]">
                    No evidence stored yet.
                  </td>
                </tr>
              ) : (
                evidenceList.map((ev) => (
                  <tr key={ev.id}>
                    <th scope="row" className="font-normal">
                      <span className="inline-flex items-center gap-1.5 text-sm text-[#EDE7DC]">
                        <FileLock2 className="w-4 h-4 text-[#2E6B72]" aria-hidden="true" />
                        {ev.filename}
                      </span>
                    </th>
                    <td data-label="Type" className="text-xs text-[#8A969E]">
                      {ev.evidence_type}
                    </td>
                    <td data-label="SHA-256" className="font-mono text-xs text-[#86D1DA]">
                      {ev.sha256.slice(0, 16)}…
                    </td>
                    <td data-label="Redaction">
                      <StatusBadge value={ev.redaction_status} />
                    </td>
                    <td data-label="Actions">
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          onClick={() => handleVerify(ev.id)}
                          className="inline-flex items-center gap-1 text-xs px-2 py-1 rounded border border-[#2A3339] hover:border-[#4AA37A]"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5 text-[#4AA37A]" aria-hidden="true" />
                          Verify
                        </button>
                        <button
                          type="button"
                          onClick={() => handlePreview(ev.id, true)}
                          className="inline-flex items-center gap-1 text-xs px-2 py-1 rounded border border-[#2A3339] hover:border-[#E8913C]"
                        >
                          <Eye className="w-3.5 h-3.5" aria-hidden="true" />
                          Preview
                        </button>
                        <button
                          type="button"
                          onClick={() =>
                            void downloadAuthenticated(
                              `/engagements/${engagementId}/evidence/${ev.id}/download?redacted=${ev.has_redacted_derivative}`,
                              ev.has_redacted_derivative ? `redacted_${ev.filename}` : ev.filename,
                            )
                          }
                          className="inline-flex items-center gap-1 text-xs px-2 py-1 rounded border border-[#2A3339] text-[#86D1DA] hover:border-[#2E6B72]"
                        >
                          <Download className="w-3.5 h-3.5" aria-hidden="true" />
                          Export
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        <ModalDialog
          open={Boolean(previewData)}
          onClose={() => setPreviewData(null)}
          title={previewData ? `Evidence Preview: ${previewData.evidence.filename}` : 'Evidence Preview'}
        >
          {previewData && (
            <div className="space-y-3 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2 text-[#8A969E]">
                <span>
                  View: {previewData.is_redacted_derivative ? 'Redacted Derivative' : 'Original Artefact'}
                </span>
                <span className="font-mono">SHA-256: {previewData.evidence.sha256}</span>
              </div>
              <pre className="p-3 rounded bg-[#0A0C0E] border border-[#2A3339] font-mono text-xs text-[#EDE7DC] max-h-80 overflow-auto whitespace-pre-wrap">
                {previewData.preview_text}
              </pre>
            </div>
          )}
        </ModalDialog>

        {/* Dedicated Encrypted Credentials Vault */}
        <section className="bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-4">
          <div>
            <h2 className="text-sm font-semibold text-[#EDE7DC] m-0 flex items-center gap-1.5">
              <KeyRound className="w-4 h-4 text-[#FACC15]" aria-hidden="true" />
              Encrypted Credentials Vault (Excluded from AI & Graph Secrets)
            </h2>
            <p className="text-xs text-[#8A969E] m-0 mt-0.5">
              Store NTLM hashes, SSH keys, JWTs, or service accounts encrypted at rest; only safe identity references appear in the graph.
            </p>
          </div>
          <form onSubmit={handleCreateCred} className="grid grid-cols-1 md:grid-cols-5 gap-2 text-xs items-end">
            <input
              required
              aria-label="Credential label"
              placeholder="Label (e.g. svc_backup)"
              value={credLabel}
              onChange={(e) => setCredLabel(e.target.value)}
              className="bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-[#EDE7DC]"
            />
            <input
              aria-label="Username"
              placeholder="Username / account"
              value={credUser}
              onChange={(e) => setCredUser(e.target.value)}
              className="bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 font-mono text-[#EDE7DC]"
            />
            <select
              aria-label="Credential type"
              value={credType}
              onChange={(e) => setCredType(e.target.value)}
              className="bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-[#EDE7DC]"
            >
              <option value="password">Password</option>
              <option value="ntlm">NTLM Hash</option>
              <option value="ssh_key">SSH Key</option>
              <option value="jwt">JWT / Token</option>
              <option value="api_key">API Key</option>
              <option value="kerberos">Kerberos Ticket</option>
            </select>
            <input
              required
              type="password"
              aria-label="Secret value"
              placeholder="Secret / Hash / Token"
              value={credSecret}
              onChange={(e) => setCredSecret(e.target.value)}
              className="bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 font-mono text-[#EDE7DC]"
            />
            <div className="flex gap-1.5">
              <select
                aria-label="Linked asset"
                value={credAssetId}
                onChange={(e) => setCredAssetId(e.target.value)}
                className="flex-1 bg-[#0A0C0E] border border-[#2A3339] rounded px-2 py-1.5 text-[#EDE7DC]"
              >
                <option value="">Asset (opt)</option>
                {assets.map((a) => (
                  <option key={a.id} value={a.id}>{a.canonical_value}</option>
                ))}
              </select>
              <button type="submit" className="px-3 py-1.5 rounded font-semibold bg-[#E8913C] text-[#0A0C0E]">
                Store
              </button>
            </div>
          </form>

          {revealedSecret && (
            <div className="p-2.5 rounded bg-[#0A0C0E] border border-[#FACC15] text-xs flex items-center justify-between gap-2">
              <span className="font-mono text-[#EDE7DC]">Decrypted Secret: {revealedSecret.secret}</span>
              <button type="button" onClick={() => setRevealedSecret(null)} className="text-[#8A969E] hover:text-[#EDE7DC]">
                Hide
              </button>
            </div>
          )}

          {credentials.length > 0 && (
            <div className="table-wrapper" tabIndex={0} role="region" aria-labelledby="cred-cap">
              <table className="pm-table">
                <caption id="cred-cap" className="visually-hidden">Stored credentials</caption>
                <thead>
                  <tr>
                    <th scope="col">Label</th>
                    <th scope="col">Username</th>
                    <th scope="col">Type</th>
                    <th scope="col">Secret</th>
                    <th scope="col">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {credentials.map((c) => (
                    <tr key={c.id}>
                      <td data-label="Label" className="text-xs font-semibold">{c.label}</td>
                      <td data-label="Username" className="font-mono text-xs">{c.username || '—'}</td>
                      <td data-label="Type" className="text-xs text-[#8A969E]">{c.credential_type}</td>
                      <td data-label="Secret" className="font-mono text-xs text-[#8A969E]">{c.masked_preview}</td>
                      <td data-label="Actions" className="flex gap-2">
                        <button
                          type="button"
                          onClick={async () => {
                            setRevealedSecret(await api.revealCredential(engagementId, c.id));
                          }}
                          className="text-xs px-2 py-0.5 rounded border border-[#2A3339] hover:border-[#E8913C]"
                        >
                          Reveal
                        </button>
                        <button
                          type="button"
                          aria-label={`Delete credential ${c.label}`}
                          onClick={async () => {
                            await api.deleteCredential(engagementId, c.id);
                            await loadExtras();
                          }}
                          className="text-[#8A969E] hover:text-[#F59B9B]"
                        >
                          <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-[#EDE7DC] m-0">Findings & Validation Queue</h1>
          <p className="text-sm text-[#8A969E] m-0 mt-0.5">
            Track validation state separately from lifecycle status, linked to assets and integrity-verified evidence.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowNewFinding(true)}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-sm font-semibold bg-[#E8913C] text-[#0A0C0E] hover:bg-[#F1A052]"
        >
          <Plus className="w-4 h-4" aria-hidden="true" />
          New Finding
        </button>
      </div>

      {error && (
        <div role="alert" className="p-3 rounded border border-[#E05D5D] bg-[#E05D5D]/15 text-sm text-[#F59B9B]">
          {error}
        </div>
      )}

      <div className="table-wrapper" tabIndex={0} role="region" aria-labelledby="findings-cap">
        <table className="pm-table">
          <caption id="findings-cap" className="visually-hidden">
            Security findings
          </caption>
          <thead>
            <tr>
              <th scope="col">Title</th>
              <th scope="col">Severity</th>
              <th scope="col">Validation</th>
              <th scope="col">Lifecycle</th>
              <th scope="col">Asset</th>
              <th scope="col">Retest</th>
            </tr>
          </thead>
          <tbody>
            {findings.length === 0 ? (
              <tr>
                <td colSpan={6} className="text-[#8A969E]">
                  No findings recorded yet. Create a finding from an observed asset or activity.
                </td>
              </tr>
            ) : (
              findings.map((f) => {
                const asset = assets.find((a) => a.id === f.asset_id);
                return (
                  <tr key={f.id}>
                    <th scope="row" className="font-normal">
                      <p className="text-sm font-semibold text-[#EDE7DC] m-0">{f.title}</p>
                      {f.description && (
                        <p className="text-xs text-[#8A969E] m-0 mt-0.5 line-clamp-2">{f.description}</p>
                      )}
                    </th>
                    <td data-label="Severity">
                      <StatusBadge value={f.severity} variant="severity" />
                    </td>
                    <td data-label="Validation">
                      <select
                        aria-label={`Validation state for ${f.title}`}
                        value={f.validation_status}
                        onChange={async (e) => {
                          await api.updateFinding(engagementId, f.id, {
                            validation_status: e.target.value as Finding['validation_status'],
                          });
                          await onRefresh();
                        }}
                        className="bg-[#0A0C0E] border border-[#2A3339] rounded px-2 py-1 text-xs text-[#EDE7DC]"
                      >
                        <option value="unverified">unverified</option>
                        <option value="needs_validation">needs validation</option>
                        <option value="confirmed">confirmed</option>
                        <option value="rejected">rejected</option>
                        <option value="inconclusive">inconclusive</option>
                      </select>
                    </td>
                    <td data-label="Lifecycle">
                      <select
                        aria-label={`Lifecycle status for ${f.title}`}
                        value={f.status}
                        onChange={async (e) => {
                          await api.updateFinding(engagementId, f.id, {
                            status: e.target.value as Finding['status'],
                          });
                          await onRefresh();
                        }}
                        className="bg-[#0A0C0E] border border-[#2A3339] rounded px-2 py-1 text-xs text-[#EDE7DC]"
                      >
                        <option value="discovered">discovered</option>
                        <option value="triage">triage</option>
                        <option value="validation">validation</option>
                        <option value="documented">documented</option>
                        <option value="remediation_pending">remediation pending</option>
                        <option value="retest">retest</option>
                        <option value="closed">closed</option>
                        <option value="reopened">reopened</option>
                      </select>
                    </td>
                    <td data-label="Asset" className="font-mono text-xs text-[#86D1DA]">
                      {asset ? asset.canonical_value : '—'}
                    </td>
                    <td data-label="Retest">
                      <button
                        type="button"
                        onClick={() => setRetestTarget(f)}
                        className="inline-flex items-center gap-1 text-xs px-2 py-1 rounded border border-[#2A3339] hover:border-[#E8913C]"
                      >
                        <RotateCw className="w-3 h-3" aria-hidden="true" />
                        Retest
                      </button>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>

      <ModalDialog
        open={showNewFinding}
        onClose={() => setShowNewFinding(false)}
        title="Create Finding"
      >
        <form onSubmit={handleCreateFinding} className="space-y-3 text-sm">
          {templates.length > 0 && (
            <div>
              <label htmlFor="f-template" className="block text-xs text-[#8A969E] mb-1">
                Apply Reusable Finding Template (Optional)
              </label>
              <select
                id="f-template"
                defaultValue=""
                onChange={(e) => {
                  const tmpl = templates.find((t) => t.id === e.target.value);
                  if (tmpl) {
                    setFTitle(tmpl.title);
                    setFSeverity(tmpl.severity as Finding['severity']);
                    setFDesc(tmpl.description);
                    setFImpact(tmpl.impact);
                    setFRemediation(tmpl.remediation);
                  }
                }}
                className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-xs text-[#EDE7DC]"
              >
                <option value="">Custom finding...</option>
                {templates.map((t) => (
                  <option key={t.id} value={t.id}>
                    [{t.severity.toUpperCase()}] {t.title}
                  </option>
                ))}
              </select>
            </div>
          )}
          <div>
            <label htmlFor="f-title" className="block text-xs text-[#8A969E] mb-1">
              Finding Title
            </label>
            <input
              id="f-title"
              required
              autoFocus
              value={fTitle}
              onChange={(e) => setFTitle(e.target.value)}
              placeholder="Outdated OpenSSH service / Unauthenticated Admin Console"
              className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-3 py-1.5 text-[#EDE7DC]"
            />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="f-severity" className="block text-xs text-[#8A969E] mb-1">
                Severity
              </label>
              <select
                id="f-severity"
                value={fSeverity}
                onChange={(e) => setFSeverity(e.target.value as Finding['severity'])}
                className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-[#EDE7DC]"
              >
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
            </div>
            <div>
              <label htmlFor="f-val" className="block text-xs text-[#8A969E] mb-1">
                Validation Status
              </label>
              <select
                id="f-val"
                value={fValidation}
                onChange={(e) => setFValidation(e.target.value as Finding['validation_status'])}
                className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-[#EDE7DC]"
              >
                <option value="unverified">Unverified</option>
                <option value="needs_validation">Needs Validation</option>
                <option value="confirmed">Confirmed</option>
                <option value="inconclusive">Inconclusive</option>
                <option value="rejected">Rejected</option>
              </select>
            </div>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="f-asset" className="block text-xs text-[#8A969E] mb-1">
                Affected Asset
              </label>
              <select
                id="f-asset"
                value={fAssetId}
                onChange={(e) => setFAssetId(e.target.value)}
                className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-[#EDE7DC]"
              >
                <option value="">None</option>
                {assets.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.canonical_value} ({a.asset_type})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="f-act" className="block text-xs text-[#8A969E] mb-1">
                Source Activity (optional)
              </label>
              <select
                id="f-act"
                value={evActivityId}
                onChange={(e) => setEvActivityId(e.target.value)}
                className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-[#EDE7DC]"
              >
                <option value="">None</option>
                {activities.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.title}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div>
            <label htmlFor="f-desc" className="block text-xs text-[#8A969E] mb-1">
              Description
            </label>
            <textarea
              id="f-desc"
              rows={3}
              value={fDesc}
              onChange={(e) => setFDesc(e.target.value)}
              className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-3 py-1.5 text-[#EDE7DC]"
            />
          </div>
          <div>
            <label htmlFor="f-remediation" className="block text-xs text-[#8A969E] mb-1">
              Remediation
            </label>
            <textarea
              id="f-remediation"
              rows={2}
              value={fRemediation}
              onChange={(e) => setFRemediation(e.target.value)}
              className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-3 py-1.5 text-[#EDE7DC]"
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={() => setShowNewFinding(false)}
              className="px-3 py-1.5 rounded border border-[#2A3339] text-[#EDE7DC]"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-1.5 rounded font-semibold bg-[#E8913C] text-[#0A0C0E] hover:bg-[#F1A052]"
            >
              Save Finding
            </button>
          </div>
        </form>
      </ModalDialog>

      <ModalDialog
        open={Boolean(retestTarget)}
        onClose={() => setRetestTarget(null)}
        title={retestTarget ? `Record Retest: ${retestTarget.title}` : 'Record Retest'}
      >
        <form onSubmit={handleRecordRetest} className="space-y-3 text-sm">
          <div>
            <label htmlFor="ret-result" className="block text-xs text-[#8A969E] mb-1">
              Retest Outcome
            </label>
            <select
              id="ret-result"
              value={retestResult}
              onChange={(e) => setRetestResult(e.target.value)}
              className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-[#EDE7DC]"
            >
              <option value="fixed">Fixed (verified resolved)</option>
              <option value="still_vulnerable">Still Vulnerable (reopens if previously closed)</option>
              <option value="partially_fixed">Partially Fixed</option>
              <option value="inconclusive">Inconclusive</option>
            </select>
          </div>
          <div>
            <label htmlFor="ret-notes" className="block text-xs text-[#8A969E] mb-1">
              Verification Notes
            </label>
            <textarea
              id="ret-notes"
              rows={3}
              value={retestNotes}
              onChange={(e) => setRetestNotes(e.target.value)}
              placeholder="Document retest observations..."
              className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-[#EDE7DC]"
            />
          </div>
          <div className="flex justify-end gap-2">
            <button type="button" onClick={() => setRetestTarget(null)} className="px-3 py-1.5 rounded border border-[#2A3339]">
              Cancel
            </button>
            <button type="submit" className="px-4 py-1.5 rounded font-semibold bg-[#E8913C] text-[#0A0C0E]">
              Save Retest
            </button>
          </div>
        </form>
      </ModalDialog>
    </div>
  );
};
