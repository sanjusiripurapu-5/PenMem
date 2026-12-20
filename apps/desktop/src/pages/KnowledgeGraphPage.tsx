import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Bookmark, Download, GitBranch, Network, RefreshCw, Route, Table2 } from 'lucide-react';
import type { GraphEdge, GraphNode, KnowledgeGraphData } from '../types/api';
import { StatusBadge } from '../components/StatusBadge';
import { api, subscribeGraphEvents } from '../services/api';

interface KnowledgeGraphPageProps {
  engagementId: string | null;
}

const TYPE_COLORS: Record<string, string> = {
  engagement: '#E8913C',
  domain: '#86D1DA',
  host: '#4AA37A',
  service: '#5B8DEF',
  endpoint: '#A78BFA',
  technology: '#38BDF8',
  activity: '#8A969E',
  finding: '#E05D5D',
  evidence: '#F2B576',
  hypothesis: '#F472B6',
  identity_ref: '#FACC15',
};

export const KnowledgeGraphPage: React.FC<KnowledgeGraphPageProps> = ({ engagementId }) => {
  const [graph, setGraph] = useState<KnowledgeGraphData | null>(null);
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<GraphEdge | null>(null);
  const [graphView, setGraphView] = useState<'all' | 'infrastructure' | 'evidence' | 'attack_path'>('all');
  const [nodeTypeFilter, setNodeTypeFilter] = useState('');
  const [searchFilter, setSearchFilter] = useState('');
  const [validationFilter, setValidationFilter] = useState<string>('');
  const [centerKey, setCenterKey] = useState<string>('');
  const [depth, setDepth] = useState(2);
  const [viewMode, setViewMode] = useState<'graph' | 'table'>('graph');
  const [pathSource, setPathSource] = useState('');
  const [pathTarget, setPathTarget] = useState('');
  const [paths, setPaths] = useState<Array<{ path_type: string; hops: number; explanation: string; nodes?: Array<{ id: string; label: string }> }>>([]);
  const [bookmarks, setBookmarks] = useState<Array<{ id: string; name: string; state: Record<string, unknown> }>>([]);
  const [bookmarkName, setBookmarkName] = useState('');
  const [liveEventsCount, setLiveEventsCount] = useState(0);

  const loadGraph = useCallback(async () => {
    if (!engagementId) return;
    const [g, bm] = await Promise.all([
      api.getGraph(engagementId, {
        view: graphView,
        centerKey: centerKey || undefined,
        depth,
        nodeTypes: nodeTypeFilter || undefined,
        validationStates: validationFilter || undefined,
        search: searchFilter || undefined,
      }),
      api.listBookmarks(engagementId),
    ]);
    setGraph(g);
    setBookmarks(bm);
  }, [engagementId, graphView, centerKey, depth, nodeTypeFilter, validationFilter, searchFilter]);

  useEffect(() => {
    void loadGraph();
  }, [loadGraph]);

  // Authenticated SSE live updates with since_seq reconnect recovery
  useEffect(() => {
    if (!engagementId) return;
    return subscribeGraphEvents(engagementId, () => {
      setLiveEventsCount((c) => c + 1);
      void loadGraph();
    });
  }, [engagementId, loadGraph]);

  // Deterministic radial/layered layout by entity_type
  const positionedNodes = useMemo(() => {
    if (!graph) return [];
    const groups: Record<string, GraphNode[]> = {};
    for (const n of graph.nodes) {
      groups[n.entity_type] = groups[n.entity_type] ?? [];
      groups[n.entity_type].push(n);
    }
    const order = [
      'engagement',
      'domain',
      'host',
      'service',
      'endpoint',
      'technology',
      'identity_ref',
      'finding',
      'hypothesis',
      'evidence',
      'activity',
    ];
    const width = 900;
    const height = 520;
    const placed: Array<GraphNode & { x: number; y: number }> = [];
    const activeTypes = order.filter((t) => groups[t]?.length);
    const colGap = width / Math.max(activeTypes.length, 1);

    activeTypes.forEach((t, colIdx) => {
      const list = groups[t];
      const rowGap = height / (list.length + 1);
      list.forEach((node, rowIdx) => {
        placed.push({
          ...node,
          x: Math.round(colGap * (colIdx + 0.5)),
          y: Math.round(rowGap * (rowIdx + 1)),
        });
      });
    });
    return placed;
  }, [graph]);

  const posById = useMemo(() => {
    const m: Record<string, { x: number; y: number }> = {};
    for (const n of positionedNodes) m[n.id] = { x: n.x, y: n.y };
    return m;
  }, [positionedNodes]);

  if (!engagementId) {
    return (
      <div className="p-6 bg-[#151A1E] border border-[#2A3339] rounded-lg text-sm text-[#8A969E]">
        Select or create an engagement to explore the live Knowledge Graph and attack paths.
      </div>
    );
  }

  const handleFindPaths = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pathSource || !pathTarget) return;
    const res = await api.findPaths(engagementId, pathSource, pathTarget, true);
    setPaths(res);
  };

  const handleExportSubgraph = () => {
    if (!graph) return;
    const blob = new Blob([JSON.stringify(graph, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `knowledge-graph-${engagementId.slice(0, 8)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleSaveBookmark = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!bookmarkName.trim()) return;
    await api.createBookmark(engagementId, {
      name: bookmarkName.trim(),
      view_type: 'graph',
      state: { centerKey, depth, searchFilter, validationFilter },
    });
    setBookmarkName('');
    await loadGraph();
  };

  const selectedEdges: GraphEdge[] = graph
    ? graph.edges.filter((e) => selectedNode && (e.source === selectedNode.id || e.target === selectedNode.id))
    : [];

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-[#EDE7DC] m-0 flex items-center gap-2">
            <Network className="w-5 h-5 text-[#E8913C]" aria-hidden="true" />
            Live Knowledge Graph & Attack Paths
          </h1>
          <p className="text-xs text-[#8A969E] m-0 mt-0.5">
            Derived provenance-aware graph. Solid = confirmed, dashed = inferred, dotted = suggested, diamond = hypothesis.
            {liveEventsCount > 0 ? ` · Live updates received: ${liveEventsCount}` : ''}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setViewMode(viewMode === 'graph' ? 'table' : 'graph')}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-medium bg-[#151A1E] border border-[#2A3339] hover:border-[#E8913C]"
          >
            <Table2 className="w-3.5 h-3.5" aria-hidden="true" />
            {viewMode === 'graph' ? 'Accessible Table View' : 'Visual Graph View'}
          </button>
          <button
            type="button"
            onClick={handleExportSubgraph}
            disabled={!graph}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-medium bg-[#151A1E] border border-[#2A3339] hover:border-[#2E6B72]"
          >
            <Download className="w-3.5 h-3.5" aria-hidden="true" />
            Export Subgraph JSON
          </button>
          <button
            type="button"
            onClick={() => void loadGraph()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-medium bg-[#2E6B72] text-[#EDE7DC]"
          >
            <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
            Refresh
          </button>
        </div>
      </div>

      {/* Separated Graph View Tabs & Guardrail */}
      <div className="bg-[#151A1E] border border-[#2A3339] rounded-lg p-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
        <div className="flex flex-wrap gap-1.5" role="tablist" aria-label="Graph semantic views">
          {(
            [
              ['all', 'Combined Model'],
              ['infrastructure', 'Infrastructure Only'],
              ['evidence', 'Evidence & Provenance'],
              ['attack_path', 'Attack Path Traversal'],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={graphView === id}
              onClick={() => {
                setGraphView(id);
                setSelectedEdge(null);
              }}
              className={`px-3 py-1 rounded font-medium border ${
                graphView === id
                  ? 'bg-[#E8913C]/15 border-[#E8913C] text-[#E8913C]'
                  : 'bg-[#0A0C0E] border-[#2A3339] text-[#EDE7DC]'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
        {graph?.view_guardrail && <span className="text-[#8A969E]">{graph.view_guardrail}</span>}
      </div>

      {/* Filter & Progressive Expansion Controls */}
      <div className="bg-[#151A1E] border border-[#2A3339] rounded-lg p-3 flex flex-wrap items-end gap-3 text-xs">
        <div>
          <label htmlFor="graph-search" className="block text-[#8A969E] mb-1">
            Filter Nodes
          </label>
          <input
            id="graph-search"
            value={searchFilter}
            onChange={(e) => setSearchFilter(e.target.value)}
            placeholder="IP, host, finding..."
            className="bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-[#EDE7DC] w-40"
          />
        </div>
        <div>
          <label htmlFor="graph-node-type" className="block text-[#8A969E] mb-1">
            Node Type
          </label>
          <select
            id="graph-node-type"
            value={nodeTypeFilter}
            onChange={(e) => setNodeTypeFilter(e.target.value)}
            className="bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-[#EDE7DC]"
          >
            <option value="">All Types</option>
            <option value="domain">Domain</option>
            <option value="host">Host</option>
            <option value="service">Service</option>
            <option value="endpoint">Endpoint</option>
            <option value="finding">Finding</option>
            <option value="evidence">Evidence</option>
            <option value="hypothesis">Hypothesis</option>
            <option value="activity">Activity</option>
          </select>
        </div>
        <div>
          <label htmlFor="graph-val-filter" className="block text-[#8A969E] mb-1">
            Edge Validation
          </label>
          <select
            id="graph-val-filter"
            value={validationFilter}
            onChange={(e) => setValidationFilter(e.target.value)}
            className="bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-[#EDE7DC]"
          >
            <option value="">All (Confirmed + Inferred + Proposed)</option>
            <option value="confirmed">Confirmed Only</option>
            <option value="proposed">Pending Suggestions Only</option>
            <option value="contradicted">Contradicted Only</option>
          </select>
        </div>
        <div>
          <label htmlFor="graph-depth" className="block text-[#8A969E] mb-1">
            Expansion Hops
          </label>
          <select
            id="graph-depth"
            value={depth}
            onChange={(e) => setDepth(Number(e.target.value))}
            className="bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-[#EDE7DC]"
          >
            <option value={1}>1 hop</option>
            <option value={2}>2 hops</option>
            <option value={3}>3 hops</option>
          </select>
        </div>
        {centerKey && (
          <button
            type="button"
            onClick={() => setCenterKey('')}
            className="px-2.5 py-1.5 rounded border border-[#E8913C] text-[#E8913C]"
          >
            Reset Center ({centerKey.split(':')[0]})
          </button>
        )}
        <form onSubmit={handleSaveBookmark} className="flex items-end gap-1.5 ml-auto">
          <input
            aria-label="Bookmark view name"
            value={bookmarkName}
            onChange={(e) => setBookmarkName(e.target.value)}
            placeholder="Save view bookmark..."
            className="bg-[#0A0C0E] border border-[#2A3339] rounded px-2.5 py-1.5 text-[#EDE7DC] w-40"
          />
          <button
            type="submit"
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded border border-[#2A3339] text-[#EDE7DC] hover:border-[#E8913C]"
          >
            <Bookmark className="w-3.5 h-3.5" aria-hidden="true" />
            Save
          </button>
        </form>
      </div>

      {bookmarks.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="text-[#8A969E]">Bookmarks:</span>
          {bookmarks.map((bm) => (
            <button
              key={bm.id}
              type="button"
              onClick={() => {
                setCenterKey(String(bm.state.centerKey || ''));
                setSearchFilter(String(bm.state.searchFilter || ''));
                setValidationFilter(String(bm.state.validationFilter || ''));
              }}
              className="px-2 py-0.5 rounded bg-[#151A1E] border border-[#2A3339] text-[#86D1DA] hover:border-[#E8913C]"
            >
              {bm.name}
            </button>
          ))}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2">
          {viewMode === 'graph' ? (
            <div className="bg-[#0A0C0E] border border-[#2A3339] rounded-lg overflow-hidden">
              {!graph || graph.nodes.length === 0 ? (
                <p className="p-6 text-sm text-[#8A969E] m-0">
                  No graph nodes yet. Import an Nmap/Burp/Windows scan or add assets/findings to populate the graph.
                </p>
              ) : (
                <svg viewBox="0 0 900 520" className="w-full h-[480px] block" role="img" aria-label="Knowledge graph visualization">
                  {graph.edges.map((edge) => {
                    const p1 = posById[edge.source];
                    const p2 = posById[edge.target];
                    if (!p1 || !p2) return null;
                    const highlightedPath = paths[0]?.nodes?.map((pn) => pn.id) ?? [];
                    const isOnPath =
                      highlightedPath.includes(edge.source) && highlightedPath.includes(edge.target);
                    const isEdgeSelected = selectedEdge?.id === edge.id;
                    const strokeDash =
                      edge.validation_status === 'proposed'
                        ? '3 4'
                        : edge.validation_status === 'inferred'
                          ? '7 4'
                          : undefined;
                    const color = isEdgeSelected
                      ? '#FFFFFF'
                      : isOnPath
                        ? '#86D1DA'
                        : edge.validation_status === 'contradicted'
                          ? '#E05D5D'
                          : edge.validation_status === 'proposed'
                            ? '#E8913C'
                            : '#3A464E';
                    return (
                      <g
                        key={edge.id}
                        onClick={() => setSelectedEdge(edge)}
                        className="cursor-pointer"
                      >
                        <line
                          x1={p1.x}
                          y1={p1.y}
                          x2={p2.x}
                          y2={p2.y}
                          stroke="transparent"
                          strokeWidth={10}
                        />
                        <line
                          x1={p1.x}
                          y1={p1.y}
                          x2={p2.x}
                          y2={p2.y}
                          stroke={color}
                          strokeWidth={isEdgeSelected || isOnPath ? 2.6 : edge.validation_status === 'confirmed' ? 1.8 : 1.3}
                          strokeDasharray={strokeDash}
                        />
                      </g>
                    );
                  })}
                  {positionedNodes.map((n) => {
                    const color = TYPE_COLORS[n.entity_type] ?? '#EDE7DC';
                    const isSelected = selectedNode?.id === n.id;
                    return (
                      <g
                        key={n.id}
                        transform={`translate(${n.x},${n.y})`}
                        onClick={() => setSelectedNode(n)}
                        className="cursor-pointer"
                      >
                        {n.entity_type === 'hypothesis' ? (
                          <polygon
                            points="0,-13 13,0 0,13 -13,0"
                            fill="#151A1E"
                            stroke={isSelected ? '#FFFFFF' : color}
                            strokeWidth={isSelected ? 2.5 : 1.8}
                            strokeDasharray="3 2"
                          />
                        ) : (
                          <circle
                            r={n.entity_type === 'engagement' ? 14 : 10}
                            fill="#151A1E"
                            stroke={isSelected ? '#FFFFFF' : color}
                            strokeWidth={isSelected ? 2.8 : 2}
                          />
                        )}
                        <text
                          y={22}
                          textAnchor="middle"
                          fill="#EDE7DC"
                          fontSize="10"
                          fontFamily="Inter, system-ui, sans-serif"
                        >
                          {n.label.length > 22 ? `${n.label.slice(0, 20)}…` : n.label}
                        </text>
                      </g>
                    );
                  })}
                </svg>
              )}
              {graph && (
                <div className="px-3 py-2 border-t border-[#2A3339] bg-[#151A1E] text-xs text-[#8A969E] flex justify-between">
                  <span>
                    Showing {graph.nodes.length} of {graph.total_nodes} nodes · {graph.edges.length} edges
                    {graph.truncated ? ' (capped — use filters or click a node to expand)' : ''}
                  </span>
                  <span>Click any node to inspect provenance or expand neighborhood</span>
                </div>
              )}
            </div>
          ) : (
            <div className="table-wrapper" tabIndex={0} role="region" aria-labelledby="graph-table-cap">
              <table className="pm-table">
                <caption id="graph-table-cap" className="visually-hidden">
                  Knowledge Graph Relationships
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Source</th>
                    <th scope="col">Relationship</th>
                    <th scope="col">Target</th>
                    <th scope="col">Validation</th>
                  </tr>
                </thead>
                <tbody>
                  {(graph?.edges ?? []).map((e) => (
                    <tr key={e.id}>
                      <td data-label="Source" className="font-mono text-xs">{e.source}</td>
                      <td data-label="Relationship" className="font-mono text-xs text-[#86D1DA]">{e.relationship_type}</td>
                      <td data-label="Target" className="font-mono text-xs">{e.target}</td>
                      <td data-label="Validation"><StatusBadge value={e.validation_status} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Contextual Node Inspector + Path Explorer */}
        <div className="space-y-4">
          <section className="bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-2.5 text-xs">
            <h2 className="text-sm font-semibold text-[#EDE7DC] m-0 flex items-center gap-1.5">
              <GitBranch className="w-4 h-4 text-[#E8913C]" aria-hidden="true" />
              Node Inspector
            </h2>
            {!selectedNode ? (
              <p className="text-[#8A969E] m-0">Select a node in the graph to inspect provenance, connected edges, and focus expansion.</p>
            ) : (
              <div className="space-y-2">
                <p className="font-mono text-sm font-semibold text-[#EDE7DC] m-0">{selectedNode.label}</p>
                <div className="flex flex-wrap gap-1.5">
                  <StatusBadge value={selectedNode.entity_type} />
                  <StatusBadge value={selectedNode.status} />
                  {selectedNode.severity && <StatusBadge value={selectedNode.severity} variant="severity" />}
                </div>
                <button
                  type="button"
                  onClick={() => setCenterKey(selectedNode.id)}
                  className="px-2.5 py-1 rounded bg-[#2E6B72] text-[#EDE7DC]"
                >
                  Focus {depth}-Hop Neighborhood
                </button>
                <div className="pt-2 border-t border-[#2A3339]">
                  <p className="font-semibold text-[#8A969E] m-0 mb-1">Connected Edges ({selectedEdges.length})</p>
                    <ul className="space-y-1 max-h-36 overflow-y-auto list-none p-0 m-0">
                    {selectedEdges.map((e) => (
                      <li key={e.id}>
                        <button
                          type="button"
                          onClick={() => setSelectedEdge(e)}
                          className="text-left w-full font-mono text-[11px] text-[#EDE7DC] hover:text-[#86D1DA]"
                        >
                          {e.relationship_type} ({e.validation_status}) · {Math.round(e.confidence * 100)}% · {e.provenance}
                        </button>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            )}
          </section>

          {selectedEdge && (
            <section className="bg-[#151A1E] border border-[#2E6B72] rounded-lg p-4 space-y-2 text-xs">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-[#86D1DA] m-0">Edge Explanation Panel</h2>
                <StatusBadge value={selectedEdge.validation_status} />
              </div>
              <dl className="grid grid-cols-2 gap-1.5 m-0 text-[11px]">
                <dt className="text-[#8A969E]">Relationship</dt>
                <dd className="m-0 font-mono text-[#EDE7DC] text-right">{selectedEdge.relationship_type}</dd>
                <dt className="text-[#8A969E]">Source</dt>
                <dd className="m-0 font-mono text-[#EDE7DC] text-right truncate">{selectedEdge.source}</dd>
                <dt className="text-[#8A969E]">Target</dt>
                <dd className="m-0 font-mono text-[#EDE7DC] text-right truncate">{selectedEdge.target}</dd>
                <dt className="text-[#8A969E]">Confidence</dt>
                <dd className="m-0 font-mono text-[#E8913C] text-right">{Math.round(selectedEdge.confidence * 100)}%</dd>
                <dt className="text-[#8A969E]">Provenance</dt>
                <dd className="m-0 font-mono text-[#EDE7DC] text-right">{selectedEdge.provenance}</dd>
                {selectedEdge.first_seen_at && (
                  <>
                    <dt className="text-[#8A969E]">First / Last Seen</dt>
                    <dd className="m-0 font-mono text-[#8A969E] text-right">
                      {new Date(selectedEdge.first_seen_at).toLocaleDateString()}
                    </dd>
                  </>
                )}
              </dl>
              {selectedEdge.rationale && (
                <p className="text-[#EDE7DC] m-0 pt-1.5 border-t border-[#2A3339]">
                  {selectedEdge.rationale}
                </p>
              )}
              {(selectedEdge.source_evidence_id || selectedEdge.source_activity_id) && (
                <p className="font-mono text-[10px] text-[#86D1DA] m-0">
                  Refs: {selectedEdge.source_evidence_id ? `EVD:${selectedEdge.source_evidence_id.slice(0, 8)}` : ''}{' '}
                  {selectedEdge.source_activity_id ? `ACT:${selectedEdge.source_activity_id.slice(0, 8)}` : ''}
                </p>
              )}
            </section>
          )}

          <section className="bg-[#151A1E] border border-[#2A3339] rounded-lg p-4 space-y-2.5 text-xs">
            <h2 className="text-sm font-semibold text-[#EDE7DC] m-0 flex items-center gap-1.5">
              <Route className="w-4 h-4 text-[#2E6B72]" aria-hidden="true" />
              Attack Path Analysis
            </h2>
            <form onSubmit={handleFindPaths} className="space-y-2">
              <select
                aria-label="Source node"
                value={pathSource}
                onChange={(e) => setPathSource(e.target.value)}
                className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-2 py-1 text-[#EDE7DC]"
              >
                <option value="">Select source node...</option>
                {(graph?.nodes ?? []).map((n) => (
                  <option key={n.id} value={n.id}>
                    [{n.entity_type}] {n.label}
                  </option>
                ))}
              </select>
              <select
                aria-label="Target node"
                value={pathTarget}
                onChange={(e) => setPathTarget(e.target.value)}
                className="w-full bg-[#0A0C0E] border border-[#2A3339] rounded px-2 py-1 text-[#EDE7DC]"
              >
                <option value="">Select target node...</option>
                {(graph?.nodes ?? []).map((n) => (
                  <option key={n.id} value={n.id}>
                    [{n.entity_type}] {n.label}
                  </option>
                ))}
              </select>
              <button
                type="submit"
                disabled={!pathSource || !pathTarget}
                className="w-full px-3 py-1.5 rounded font-semibold bg-[#E8913C] text-[#0A0C0E] disabled:opacity-40"
              >
                Trace Paths
              </button>
            </form>
            {paths.length > 0 && (
              <ul className="space-y-2 list-none p-0 m-0 pt-2 border-t border-[#2A3339]">
                {paths.map((p, i) => (
                  <li key={i} className="p-2 rounded bg-[#0A0C0E] border border-[#2A3339]">
                    <div className="flex items-center justify-between mb-1">
                      <StatusBadge value={p.path_type} />
                      <span className="text-[#8A969E]">{p.hops} hops</span>
                    </div>
                    <p className="font-mono text-[11px] text-[#EDE7DC] m-0">{p.explanation}</p>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </div>
      </div>
    </div>
  );
};
