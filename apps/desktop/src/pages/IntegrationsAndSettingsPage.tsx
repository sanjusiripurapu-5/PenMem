import React, { useState } from 'react';
import { Download, FileUp, Monitor, Plug, RefreshCw, ShieldAlert, Terminal, Trash2, Upload } from 'lucide-react';
import type { CollectorDevice, DiagnosticsInfo, NavTab } from '../types/api';
import { StatusBadge } from '../components/StatusBadge';
import { api, downloadAuthenticated } from '../services/api';

export type ImportToolKind =
  | 'nmap'
  | 'windows'
  | 'burp'
  | 'nuclei'
  | 'projectdiscovery'
  | 'web_fuzz'
  | 'sarif'
  | 'owasp_zap'
  | 'session_log';

interface IntegrationsAndSettingsPageProps {
  mode: 'integrations' | 'settings';
  activeEngagementId: string | null;
  devices: CollectorDevice[];
  integrations: Array<{ id: string; connector_type: string; enabled: boolean; health_status: string; config: Record<string, unknown> }>;
  diagnostics: DiagnosticsInfo | null;
  settings: {
    ollama_url: string;
    ollama_model: string;
    cloud_ai_enabled: boolean;
    cloud_endpoint_url: string;
    cloud_model: string;
    cloud_api_key_configured: boolean;
    auto_redact_on_import: boolean;
  } | null;
  auditEvents: Array<{ id: string; actor: string; action: string; object_type: string; outcome: string; created_at: string }>;
  onRefresh: () => Promise<void>;
  onOpenImport?: (kind: ImportToolKind) => void;
  onNavigate?: (tab: NavTab) => void;
  onOpenNewActivity?: () => void;
}

const INTEGRATION_DESCRIPTIONS: Record<
  string,
  { title: string; desc: string; actionLabel?: string; importKind?: ImportToolKind; navTab?: NavTab; isActivity?: boolean }
> = {
  windows_recon: {
    title: 'Windows Recon & AD Importer',
    desc: 'Import BloodHound/SharpHound JSON, PowerShell Get-NetTCPConnection/Get-ADComputer JSON, or systeminfo/ipconfig/netstat text.',
    actionLabel: 'Import Windows Recon',
    importKind: 'windows',
  },
  terminal_wrapper: {
    title: 'Windows & Kali CLI Wrapper (pm)',
    desc: 'Explicit per-command capture from PowerShell (pm.ps1) or Kali/Linux bash without silent shell monitoring.',
    actionLabel: 'Use Pairing Form Below',
  },
  nmap: {
    title: 'Nmap XML Importer',
    desc: 'Safely parse Nmap -oX scan XML into hosts, domains, ports, services, and relationships with scope verification.',
    actionLabel: 'Import Nmap XML',
    importKind: 'nmap',
  },
  burp: {
    title: 'Burp Suite XML Importer',
    desc: 'Import Burp Suite <items> HTTP history or <issues> XML reports into web apps, endpoints, and unverified findings.',
    actionLabel: 'Import Burp XML',
    importKind: 'burp',
  },
  nuclei: {
    title: 'Nuclei JSONL Importer',
    desc: 'Import Nuclei (-jsonl) template matches into web/endpoint assets and unverified findings with template metadata.',
    actionLabel: 'Import Nuclei JSONL',
    importKind: 'nuclei',
  },
  projectdiscovery: {
    title: 'ProjectDiscovery Recon',
    desc: 'Import subfinder, httpx, naabu, and dnsx JSONL outputs into domains, subdomains, IPs, services, and technologies.',
    actionLabel: 'Import Recon JSONL',
    importKind: 'projectdiscovery',
  },
  web_fuzz: {
    title: 'ffuf / feroxbuster JSON',
    desc: 'Import web content discovery JSON/JSONL outputs into discovered endpoints, status codes, and content lengths.',
    actionLabel: 'Import Fuzz JSON',
    importKind: 'web_fuzz',
  },
  sarif: {
    title: 'SARIF 2.1.0 Universal',
    desc: 'One adapter for Semgrep, CodeQL, Trivy, Gitleaks, and Nuclei SARIF exports.',
    actionLabel: 'Import SARIF 2.1.0',
    importKind: 'sarif',
  },
  owasp_zap: {
    title: 'OWASP ZAP JSON / XML',
    desc: 'Open-source web proxy alternative to Burp Suite for site-tree endpoints and unverified alert ingestion.',
    actionLabel: 'Import ZAP Report',
    importKind: 'owasp_zap',
  },
  session_log: {
    title: 'Session Log & History Importer',
    desc: 'Opt-in importer for tmux captures, script logs, ~/.bash_history, ~/.zsh_history, and PowerShell history (auto-redacted).',
    actionLabel: 'Import Session Log',
    importKind: 'session_log',
  },
  mcp_server: {
    title: 'Read-Only Local MCP Server',
    desc: 'Run `uv run python -m backend.mcp_server` so local AI tools can query engagements, graph, and findings read-only.',
  },
  wireshark: {
    title: 'Wireshark / PCAP Evidence',
    desc: 'Store packet captures and sanitized log excerpts in the AES-256-GCM encrypted Evidence Vault with SHA-256 hashes.',
    actionLabel: 'Open Evidence Vault',
    navTab: 'evidence',
  },
  metasploit: {
    title: 'Metasploit / Manual Validation',
    desc: 'Record selected module checks and validation steps manually in the Activity Log without autonomous execution.',
    actionLabel: 'Log Manual Activity',
    isActivity: true,
  },
};

export const IntegrationsAndSettingsPage: React.FC<IntegrationsAndSettingsPageProps> = ({
  mode,
  activeEngagementId,
  devices,
  integrations,
  diagnostics,
  settings,
  auditEvents,
  onRefresh,
  onOpenImport,
  onNavigate,
  onOpenNewActivity,
}) => {
  const [platform, setPlatform] = useState('windows-11');
  const [deviceName, setDeviceName] = useState('windows-workstation');
  const [allowAllEngagements, setAllowAllEngagements] = useState(false);
  const [pairedSecret, setPairedSecret] = useState<{ device_id: string; device_token: string; platform: string; allowed: string[] } | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [ollamaUrl, setOllamaUrl] = useState(settings?.ollama_url ?? 'http://127.0.0.1:11434');
  const [ollamaModel, setOllamaModel] = useState(settings?.ollama_model ?? 'llama3.2:3b');
  const [cloudEnabled, setCloudEnabled] = useState(settings?.cloud_ai_enabled ?? false);
  const [cloudEndpoint, setCloudEndpoint] = useState(settings?.cloud_endpoint_url ?? '');
  const [cloudModel, setCloudModel] = useState(settings?.cloud_model ?? 'gpt-4o-mini');
  const [cloudKey, setCloudKey] = useState('');
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [restoreFile, setRestoreFile] = useState<File | null>(null);

  const handlePlatformChange = (nextPlatform: string) => {
    setPlatform(nextPlatform);
    if (nextPlatform.startsWith('windows') && deviceName === 'kali-workstation') {
      setDeviceName('windows-workstation');
    } else if (nextPlatform === 'kali-linux' && deviceName === 'windows-workstation') {
      setDeviceName('kali-workstation');
    }
  };

  const handlePair = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const allowedIds = allowAllEngagements
      ? ['*']
      : activeEngagementId
        ? [activeEngagementId]
        : [];
    if (allowedIds.length === 0) {
      setError('Select an active engagement first (or explicitly allow all engagements) before pairing a collector.');
      return;
    }
    try {
      const res = await api.pairDevice({
        device_name: deviceName.trim(),
        platform,
        allowed_engagement_ids: allowedIds,
      });
      setPairedSecret({
        device_id: res.device_id,
        device_token: res.device_token,
        platform,
        allowed: res.allowed_engagement_ids,
      });
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Pairing failed');
    }
  };

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    const body: Record<string, unknown> = {
      ollama_url: ollamaUrl,
      ollama_model: ollamaModel,
      cloud_ai_enabled: cloudEnabled,
      cloud_endpoint_url: cloudEndpoint,
      cloud_model: cloudModel,
    };
    if (cloudKey.trim()) body.cloud_api_key = cloudKey.trim();
    await api.updateSettings(body);
    setCloudKey('');
    setStatusMsg('Settings saved locally.');
    await onRefresh();
  };

  const handleRestore = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!restoreFile) return;
    const res = await api.restoreBackup(restoreFile);
    setStatusMsg(`Backup restored (${res.vault_files_restored} vault files restored).`);
    setRestoreFile(null);
    await onRefresh();
  };

  if (mode === 'integrations') {
    const engArg = activeEngagementId ?? '<ENGAGEMENT_UUID>';

    return (
      <div className="space-y-6">
        <div>
          <h1 className="text-xl font-semibold text-[#EDE7DC] m-0">Integrations & Companion Collectors</h1>
          <p className="text-sm text-[#8A969E] m-0 mt-0.5">
            Import files directly from Windows, Nmap, or Burp Suite, or pair a Windows / Kali Linux CLI collector below.
          </p>
        </div>

        {error && (
          <div role="alert" className="p-3 rounded border border-[#E05D5D] bg-[#E05D5D]/15 text-sm text-[#F59B9B]">
            {error}
          </div>
        )}

        {/* Tool Adapters Grid */}
        <section className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
          {integrations.map((intg) => {
            const meta = INTEGRATION_DESCRIPTIONS[intg.connector_type] ?? {
              title: intg.connector_type,
              desc: String(intg.config.mode ?? 'adapter'),
            };
            return (
              <div
                key={intg.id}
                className="bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 flex flex-col justify-between gap-3"
              >
                <div>
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2">
                      {intg.connector_type === 'windows_recon' ? (
                        <Monitor className="w-4 h-4 text-[#E8913C] shrink-0" aria-hidden="true" />
                      ) : intg.connector_type === 'terminal_wrapper' ? (
                        <Terminal className="w-4 h-4 text-[#E8913C] shrink-0" aria-hidden="true" />
                      ) : (
                        <Plug className="w-4 h-4 text-[#E8913C] shrink-0" aria-hidden="true" />
                      )}
                      <h2 className="text-sm font-semibold text-[#EDE7DC] m-0">{meta.title}</h2>
                    </div>
                    <StatusBadge value={intg.health_status} />
                  </div>
                  <p className="text-xs text-[#8A969E] m-0 mt-2">{meta.desc}</p>
                </div>

                <div>
                  {meta.importKind && onOpenImport && (
                    <button
                      type="button"
                      disabled={!activeEngagementId}
                      onClick={() => onOpenImport(meta.importKind!)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-semibold bg-[#2E6B72] text-[#EDE7DC] hover:bg-[#387F87] disabled:opacity-40"
                    >
                      <FileUp className="w-3.5 h-3.5" aria-hidden="true" />
                      {activeEngagementId ? meta.actionLabel : 'Select Engagement First'}
                    </button>
                  )}
                  {meta.navTab && onNavigate && (
                    <button
                      type="button"
                      onClick={() => onNavigate(meta.navTab!)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-medium bg-[#0A0C0E] border border-[#2A3339] text-[#EDE7DC] hover:border-[#E8913C]"
                    >
                      {meta.actionLabel}
                    </button>
                  )}
                  {meta.isActivity && onOpenNewActivity && (
                    <button
                      type="button"
                      disabled={!activeEngagementId}
                      onClick={onOpenNewActivity}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-medium bg-[#0A0C0E] border border-[#2A3339] text-[#EDE7DC] hover:border-[#E8913C] disabled:opacity-40"
                    >
                      {meta.actionLabel}
                    </button>
                  )}
                </div>
              </div>
            );
          })}
        </section>

        {/* Pair Companion Collector (Windows / Kali / Linux) */}
        <section className="bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-4">
          <div>
            <h2 className="text-sm font-semibold text-[#EDE7DC] m-0">
              Pair Companion Collector (Windows / Kali Linux)
            </h2>
            <p className="text-xs text-[#8A969E] m-0 mt-0.5">
              Only needed if you want to stream commands via the <code className="font-mono text-[#EDE7DC]">pm</code> CLI wrapper. For file imports (Nmap, Burp, Windows Recon), use the buttons above instead.
            </p>
          </div>

          <form onSubmit={handlePair} className="flex flex-wrap items-end gap-3">
            <div>
              <label htmlFor="dev-platform" className="block text-xs text-[#8A969E] mb-1">
                Collector OS / Platform
              </label>
              <select
                id="dev-platform"
                value={platform}
                onChange={(e) => handlePlatformChange(e.target.value)}
                className="bg-[#0A0C0E] border border-[#2A3339] rounded px-3 py-1.5 text-sm text-[#EDE7DC]"
              >
                <option value="windows-11">Windows 11 / PowerShell</option>
                <option value="windows-10">Windows 10 / PowerShell</option>
                <option value="kali-linux">Kali Linux</option>
                <option value="ubuntu-linux">Ubuntu / Debian Linux</option>
                <option value="macos">macOS</option>
              </select>
            </div>
            <div>
              <label htmlFor="dev-name" className="block text-xs text-[#8A969E] mb-1">
                Machine Label
              </label>
              <input
                id="dev-name"
                required
                value={deviceName}
                onChange={(e) => setDeviceName(e.target.value)}
                placeholder="windows-workstation"
                className="bg-[#0A0C0E] border border-[#2A3339] rounded px-3 py-1.5 text-sm text-[#EDE7DC]"
              />
            </div>
            <label className="inline-flex items-center gap-1.5 text-xs text-[#EDE7DC] cursor-pointer pb-1.5">
              <input
                type="checkbox"
                checked={allowAllEngagements}
                onChange={(e) => setAllowAllEngagements(e.target.checked)}
              />
              <span>Allow all engagements (default: bound to active engagement only)</span>
            </label>
            <button
              type="submit"
              className="px-3.5 py-1.5 rounded text-sm font-semibold bg-[#E8913C] text-[#0A0C0E] hover:bg-[#F1A052]"
            >
              Generate Pairing Token
            </button>
          </form>

          {pairedSecret && (
            <div className="p-3.5 rounded bg-[#0A0C0E] border border-[#E8913C] text-xs space-y-2.5">
              <p className="font-semibold text-[#E8913C] m-0">
                Token generated (bound to: {pairedSecret.allowed.join(', ')}). Run these commands in your terminal:
              </p>
              {pairedSecret.platform.startsWith('windows') ? (
                <div className="space-y-1.5">
                  <p className="text-[#8A969E] m-0">Windows PowerShell (from <code className="font-mono">C:\PROJECTS\PenMem</code>):</p>
                  <pre className="font-mono text-[#86D1DA] overflow-x-auto m-0 p-2 rounded bg-[#151A1E]">
                    {`.\\scripts\\pm.ps1 configure --url http://127.0.0.1:8742 --device-id ${pairedSecret.device_id} --token ${pairedSecret.device_token} --engagement ${engArg}\n.\\scripts\\pm.ps1 run -- cmd /c systeminfo`}
                  </pre>
                </div>
              ) : (
                <div className="space-y-1.5">
                  <p className="text-[#8A969E] m-0">Kali / Linux Shell (HTTPS + pinned cert required for non-loopback):</p>
                  <pre className="font-mono text-[#86D1DA] overflow-x-auto m-0 p-2 rounded bg-[#151A1E]">
                    {`python3 -m apps.collector.agent.cli configure --url https://<WINDOWS_HOST>:8742 --tls-pin <CERT_SHA256> --device-id ${pairedSecret.device_id} --token ${pairedSecret.device_token} --engagement ${engArg}\npython3 -m apps.collector.agent.cli run -- nmap -sV 192.0.2.10`}
                  </pre>
                </div>
              )}
            </div>
          )}

          <div className="table-wrapper" tabIndex={0} role="region" aria-labelledby="dev-cap">
            <table className="pm-table">
              <caption id="dev-cap" className="visually-hidden">
                Paired collector devices
              </caption>
              <thead>
                <tr>
                  <th scope="col">Device</th>
                  <th scope="col">Platform</th>
                  <th scope="col">Allowed Engagements</th>
                  <th scope="col">Status</th>
                  <th scope="col">Action</th>
                </tr>
              </thead>
              <tbody>
                {devices.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="text-[#8A969E]">
                      No paired collectors yet.
                    </td>
                  </tr>
                ) : (
                  devices.map((d) => (
                    <tr key={d.id}>
                      <th scope="row" className="font-normal">
                        <p className="text-sm text-[#EDE7DC] m-0">{d.device_name}</p>
                        <p className="font-mono text-[11px] text-[#8A969E] m-0">{d.id}</p>
                      </th>
                      <td data-label="Platform" className="text-xs text-[#8A969E]">
                        {d.platform}
                      </td>
                      <td data-label="Allowed Engagements" className="font-mono text-[11px] text-[#86D1DA]">
                        {d.allowed_engagement_ids?.length ? d.allowed_engagement_ids.join(', ') : 'none'}
                      </td>
                      <td data-label="Status">
                        <StatusBadge value={d.revoked ? 'revoked' : 'active'} />
                      </td>
                      <td data-label="Action">
                        {!d.revoked ? (
                          <button
                            type="button"
                            onClick={async () => {
                              await api.revokeDevice(d.id);
                              await onRefresh();
                            }}
                            className="inline-flex items-center gap-1 text-xs px-2 py-1 rounded border border-[#E05D5D]/50 text-[#F59B9B] hover:bg-[#E05D5D]/15"
                          >
                            <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                            Revoke
                          </button>
                        ) : (
                          <button
                            type="button"
                            onClick={async () => {
                              await api.deleteDevice(d.id);
                              await onRefresh();
                            }}
                            className="inline-flex items-center gap-1 text-xs px-2 py-1 rounded border border-[#2A3339] text-[#8A969E] hover:text-[#EDE7DC]"
                          >
                            <Trash2 className="w-3.5 h-3.5" aria-hidden="true" />
                            Remove
                          </button>
                        )}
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
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold text-[#EDE7DC] m-0">Settings, Backup & Diagnostics</h1>
          <p className="text-sm text-[#8A969E] m-0 mt-0.5">
            Local AI runtime configuration, global cloud AI kill switch, backup/restore, and audit trail.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void onRefresh()}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-medium bg-[#151A1E] border border-[#2A3339] hover:border-[#E8913C]"
        >
          <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
          Refresh Diagnostics
        </button>
      </div>

      {statusMsg && (
        <div role="status" className="p-3 rounded border border-[#4AA37A] bg-[#4AA37A]/15 text-sm text-[#8EE0B8]">
          {statusMsg}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <form onSubmit={handleSaveSettings} className="bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-3 text-sm">
          <h2 className="text-sm font-semibold text-[#EDE7DC] m-0">AI Privacy & Provider Settings</h2>
          <div>
            <label htmlFor="set-ollama-url" className="block text-xs text-[#8A969E] mb-1">
              Local Ollama URL
            </label>
            <input
              id="set-ollama-url"
              value={ollamaUrl}
              onChange={(e) => setOllamaUrl(e.target.value)}
              className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-3 py-1.5 font-mono text-xs text-[#EDE7DC]"
            />
          </div>
          <div>
            <label htmlFor="set-ollama-model" className="block text-xs text-[#8A969E] mb-1">
              Local Ollama Model
            </label>
            <input
              id="set-ollama-model"
              value={ollamaModel}
              onChange={(e) => setOllamaModel(e.target.value)}
              className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-3 py-1.5 font-mono text-xs text-[#EDE7DC]"
            />
          </div>
          <label className="flex items-center gap-2 text-xs text-[#EDE7DC] pt-1 cursor-pointer">
            <input
              type="checkbox"
              checked={cloudEnabled}
              onChange={(e) => setCloudEnabled(e.target.checked)}
            />
            <span>Enable opt-in Cloud AI provider globally (still requires per-engagement opt-in & sanitization)</span>
          </label>
          {cloudEnabled && (
            <div className="space-y-2 pt-2 border-t border-[#2A3339]">
              <input
                aria-label="Cloud Endpoint URL"
                placeholder="https://api.openai.com/v1"
                value={cloudEndpoint}
                onChange={(e) => setCloudEndpoint(e.target.value)}
                className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-3 py-1.5 font-mono text-xs text-[#EDE7DC]"
              />
              <input
                aria-label="Cloud Model"
                placeholder="gpt-4o-mini"
                value={cloudModel}
                onChange={(e) => setCloudModel(e.target.value)}
                className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-3 py-1.5 font-mono text-xs text-[#EDE7DC]"
              />
              <input
                type="password"
                aria-label="Cloud API Key"
                placeholder={settings?.cloud_api_key_configured ? '•••••••• (configured)' : 'Paste API key'}
                value={cloudKey}
                onChange={(e) => setCloudKey(e.target.value)}
                className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-3 py-1.5 font-mono text-xs text-[#EDE7DC]"
              />
            </div>
          )}
          <button
            type="submit"
            className="px-4 py-1.5 rounded text-sm font-semibold bg-[#E8913C] text-[#0A0C0E] hover:bg-[#F1A052]"
          >
            Save Configuration
          </button>
        </form>

        <div className="space-y-4">
          <section className="bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-3">
            <h2 className="text-sm font-semibold text-[#EDE7DC] m-0">Backup & Restore</h2>
            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={() => void downloadAuthenticated('/backup/export', 'pentest-memory-backup.zip')}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-sm font-medium bg-[#2E6B72] text-[#EDE7DC] hover:bg-[#387F87]"
              >
                <Download className="w-4 h-4" aria-hidden="true" />
                Export Verified Backup (.zip)
              </button>
            </div>
            <form onSubmit={handleRestore} className="flex flex-wrap items-center gap-2 pt-2 border-t border-[#2A3339]">
              <input
                type="file"
                accept=".zip"
                onChange={(e) => setRestoreFile(e.target.files?.[0] ?? null)}
                className="text-xs text-[#EDE7DC]"
              />
              <button
                type="submit"
                disabled={!restoreFile}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-semibold bg-[#1B2228] border border-[#2A3339] text-[#EDE7DC] hover:border-[#E8913C] disabled:opacity-50"
              >
                <Upload className="w-3.5 h-3.5" aria-hidden="true" />
                Restore Backup
              </button>
            </form>
          </section>

          <section className="bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-2 text-xs">
            <h2 className="text-sm font-semibold text-[#EDE7DC] m-0">Local Diagnostics</h2>
            {diagnostics ? (
              <dl className="grid grid-cols-2 gap-y-1.5 m-0">
                <dt className="text-[#8A969E]">Version</dt>
                <dd className="m-0 font-mono">{diagnostics.app_version}</dd>
                <dt className="text-[#8A969E]">Migrations</dt>
                <dd className="m-0 font-mono">{diagnostics.applied_migrations.join(', ')}</dd>
                <dt className="text-[#8A969E]">Database Size</dt>
                <dd className="m-0 font-mono">{diagnostics.storage.database_bytes} bytes</dd>
                <dt className="text-[#8A969E]">Encrypted Vault Size</dt>
                <dd className="m-0 font-mono">{diagnostics.storage.vault_bytes} bytes</dd>
              </dl>
            ) : (
              <p className="text-[#8A969E] m-0">Loading diagnostics...</p>
            )}
          </section>
        </div>
      </div>

      <section className="bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-3">
        <h2 className="text-sm font-semibold text-[#EDE7DC] m-0">Audit Log (Recent Actions)</h2>
        <div className="table-wrapper" tabIndex={0} role="region" aria-labelledby="audit-cap">
          <table className="pm-table">
            <caption id="audit-cap" className="visually-hidden">
              Audit events
            </caption>
            <thead>
              <tr>
                <th scope="col">Time</th>
                <th scope="col">Actor</th>
                <th scope="col">Action</th>
                <th scope="col">Object</th>
                <th scope="col">Outcome</th>
              </tr>
            </thead>
            <tbody>
              {auditEvents.slice(0, 20).map((ev) => (
                <tr key={ev.id}>
                  <td data-label="Time" className="font-mono text-xs text-[#8A969E]">
                    {new Date(ev.created_at).toLocaleString()}
                  </td>
                  <td data-label="Actor" className="text-xs text-[#EDE7DC]">
                    {ev.actor}
                  </td>
                  <td data-label="Action" className="font-mono text-xs text-[#86D1DA]">
                    {ev.action}
                  </td>
                  <td data-label="Object" className="text-xs text-[#8A969E]">
                    {ev.object_type}
                  </td>
                  <td data-label="Outcome">
                    <StatusBadge value={ev.outcome} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
};
