import React, { useState } from 'react';
import { Crosshair, FileUp, GitBranch, Plus } from 'lucide-react';
import type { Asset, AssetDetail } from '../types/api';
import { StatusBadge } from '../components/StatusBadge';
import { api } from '../services/api';

interface AssetsPageProps {
  engagementId: string | null;
  assets: Asset[];
  onRefresh: () => Promise<void>;
  onOpenImportNmap: () => void;
}

export const AssetsPage: React.FC<AssetsPageProps> = ({
  engagementId,
  assets,
  onRefresh,
  onOpenImportNmap,
}) => {
  const [typeFilter, setTypeFilter] = useState<string>('');
  const [selectedDetail, setSelectedDetail] = useState<AssetDetail | null>(null);
  const [newType, setNewType] = useState('host');
  const [newVal, setNewVal] = useState('');
  const [error, setError] = useState<string | null>(null);

  if (!engagementId) {
    return (
      <div className="p-6 bg-[#151A1E] border border-[#2A3339] rounded-lg text-sm text-[#8A969E]">
        Select or create an engagement first to inspect discovered targets and assets.
      </div>
    );
  }

  const filtered = typeFilter ? assets.filter((a) => a.asset_type === typeFilter) : assets;

  const handleSelectAsset = async (assetId: string) => {
    try {
      const detail = await api.getAssetDetail(engagementId, assetId);
      setSelectedDetail(detail);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load asset details');
    }
  };

  const handleCreateAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newVal.trim()) return;
    setError(null);
    try {
      await fetch(`/api/v1/engagements/${engagementId}/assets`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ asset_type: newType, original_value: newVal.trim() }),
      });
      setNewVal('');
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to create asset');
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-[#EDE7DC] m-0">Targets & Assets</h1>
          <p className="text-sm text-[#8A969E] m-0 mt-0.5">
            Canonicalized hosts, IPs, domains, services, and endpoints with source activity provenance.
          </p>
        </div>
        <button
          type="button"
          onClick={onOpenImportNmap}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-sm font-semibold bg-[#2E6B72] text-[#EDE7DC] hover:bg-[#387F87]"
        >
          <FileUp className="w-4 h-4" aria-hidden="true" />
          Import Nmap XML
        </button>
      </div>

      {error && (
        <div role="alert" className="p-3 rounded border border-[#E05D5D] bg-[#E05D5D]/15 text-sm text-[#F59B9B]">
          {error}
        </div>
      )}

      {/* Manual Asset Add + Filter */}
      <div className="flex flex-wrap items-end justify-between gap-3 bg-[#151A1E] border border-[#2A3339] rounded-lg p-3.5">
        <form onSubmit={handleCreateAsset} className="flex flex-wrap items-end gap-2">
          <div>
            <label htmlFor="asset-type-add" className="block text-xs text-[#8A969E] mb-1">
              Asset Type
            </label>
            <select
              id="asset-type-add"
              value={newType}
              onChange={(e) => setNewType(e.target.value)}
              className="bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-sm text-[#EDE7DC]"
            >
              <option value="host">Host</option>
              <option value="ip">IP</option>
              <option value="domain">Domain</option>
              <option value="subdomain">Subdomain</option>
              <option value="service">Service</option>
              <option value="web_application">Web Application</option>
              <option value="endpoint">Endpoint</option>
            </select>
          </div>
          <div>
            <label htmlFor="asset-value-add" className="block text-xs text-[#8A969E] mb-1">
              Value
            </label>
            <input
              id="asset-value-add"
              value={newVal}
              onChange={(e) => setNewVal(e.target.value)}
              placeholder="192.0.2.10 or https://app.example.com"
              className="bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-sm font-mono text-[#EDE7DC] w-64"
            />
          </div>
          <button
            type="submit"
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded text-sm font-medium bg-[#E8913C] text-[#0A0C0E] hover:bg-[#F1A052]"
          >
            <Plus className="w-4 h-4" aria-hidden="true" />
            Add Asset
          </button>
        </form>

        <div>
          <label htmlFor="asset-filter-type" className="block text-xs text-[#8A969E] mb-1">
            Filter by Type
          </label>
          <select
            id="asset-filter-type"
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            className="bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-sm text-[#EDE7DC]"
          >
            <option value="">All ({assets.length})</option>
            <option value="ip">IP</option>
            <option value="domain">Domain</option>
            <option value="host">Host</option>
            <option value="service">Service</option>
            <option value="web_application">Web App</option>
            <option value="endpoint">Endpoint</option>
          </select>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        <div className="lg:col-span-2 table-wrapper" tabIndex={0} role="region" aria-labelledby="assets-cap">
          <table className="pm-table">
            <caption id="assets-cap" className="visually-hidden">
              Discovered assets
            </caption>
            <thead>
              <tr>
                <th scope="col">Canonical Value</th>
                <th scope="col">Type</th>
                <th scope="col">Details</th>
                <th scope="col">Confidence</th>
              </tr>
            </thead>
            <tbody>
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={4} className="text-[#8A969E]">
                    No assets discovered yet. Import an Nmap XML scan or add an asset manually.
                  </td>
                </tr>
              ) : (
                filtered.map((asset) => {
                  const isSel = selectedDetail?.asset.id === asset.id;
                  return (
                    <tr key={asset.id} className={isSel ? 'bg-[#E8913C]/10' : ''}>
                      <th scope="row" className="font-normal">
                        <button
                          type="button"
                          onClick={() => handleSelectAsset(asset.id)}
                          className="font-mono text-xs text-[#EDE7DC] hover:text-[#E8913C] text-left font-semibold"
                        >
                          {asset.canonical_value}
                        </button>
                      </th>
                      <td data-label="Type">
                        <StatusBadge value={asset.asset_type} />
                      </td>
                      <td data-label="Details" className="text-xs text-[#8A969E]">
                        {asset.metadata.service
                          ? `${asset.metadata.service} ${asset.metadata.product ?? ''} ${asset.metadata.version ?? ''}`.trim()
                          : asset.original_value !== asset.canonical_value
                            ? `raw: ${asset.original_value}`
                            : '—'}
                      </td>
                      <td data-label="Confidence" className="font-mono text-xs text-[#86D1DA]">
                        {Math.round(asset.confidence * 100)}%
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        {/* Asset Detail Inspector */}
        <section className="pm-card bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-3">
          <h2 className="text-sm font-semibold text-[#EDE7DC] m-0 flex items-center gap-2">
            <Crosshair className="w-4 h-4 text-[#E8913C]" aria-hidden="true" />
            Asset Detail & Provenance
          </h2>
          {!selectedDetail ? (
            <p className="text-xs text-[#8A969E] m-0">
              Select an asset row to inspect its observations, relationships, source activities, and linked findings.
            </p>
          ) : (
            <div className="space-y-3 text-xs">
              <div className="p-2.5 rounded bg-[#0A0C0E] border border-[#2A3339]">
                <p className="font-mono text-sm font-semibold text-[#EDE7DC] m-0">
                  {selectedDetail.asset.canonical_value}
                </p>
                <p className="text-[#8A969E] m-0 mt-1">
                  Original: <span className="font-mono">{selectedDetail.asset.original_value}</span>
                </p>
                <p className="text-[#8A969E] m-0 mt-0.5">
                  Observations: {selectedDetail.observations.length}
                </p>
              </div>

              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wider text-[#8A969E] m-0 mb-1 flex items-center gap-1">
                  <GitBranch className="w-3.5 h-3.5" aria-hidden="true" />
                  Relationships ({selectedDetail.relationships.length})
                </h3>
                {selectedDetail.relationships.length === 0 ? (
                  <p className="text-[#8A969E] m-0">None recorded.</p>
                ) : (
                  <ul className="space-y-1 list-none p-0 m-0">
                    {selectedDetail.relationships.map((r) => (
                      <li key={r.id} className="font-mono text-[11px] text-[#EDE7DC]">
                        {r.source_canonical} —[{r.relationship_type}]→ {r.target_canonical}
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wider text-[#8A969E] m-0 mb-1">
                  Source Activities ({selectedDetail.activities.length})
                </h3>
                {selectedDetail.activities.length === 0 ? (
                  <p className="text-[#8A969E] m-0">Manual creation.</p>
                ) : (
                  <ul className="space-y-1 list-none p-0 m-0">
                    {selectedDetail.activities.map((a) => (
                      <li key={a.id} className="text-[#EDE7DC]">
                        {a.title} ({a.source_tool || 'manual'})
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div>
                <h3 className="text-xs font-semibold uppercase tracking-wider text-[#8A969E] m-0 mb-1">
                  Linked Findings ({selectedDetail.findings.length})
                </h3>
                {selectedDetail.findings.length === 0 ? (
                  <p className="text-[#8A969E] m-0">No findings linked yet.</p>
                ) : (
                  <ul className="space-y-1 list-none p-0 m-0">
                    {selectedDetail.findings.map((f) => (
                      <li key={f.id} className="flex items-center justify-between gap-2">
                        <span className="truncate">{f.title}</span>
                        <StatusBadge value={f.severity} variant="severity" />
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
};
