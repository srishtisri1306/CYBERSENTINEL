import React, { useEffect, useMemo, useState } from 'react';
import { Share2, ExternalLink, RefreshCw, ArrowRight } from 'lucide-react';
import { api } from '../services/api';
import { InfoCallout } from '../components/StatusBadge';

const TYPE_META = {
  cve: { label: 'Software Flaw (CVE)', color: '#E11D48', bg: 'bg-rose-50 border-rose-200 text-rose-700' },
  domain: { label: 'Domain', color: '#0284C7', bg: 'bg-sky-50 border-sky-200 text-sky-700' },
  ip: { label: 'IP Address', color: '#2563EB', bg: 'bg-blue-50 border-blue-200 text-blue-700' },
  url: { label: 'Web Link', color: '#0284C7', bg: 'bg-sky-50 border-sky-200 text-sky-700' },
  malware: { label: 'Malware Family', color: '#7C3AED', bg: 'bg-purple-50 border-purple-200 text-purple-700' },
  technology: { label: 'Affected Software', color: '#D97706', bg: 'bg-amber-50 border-amber-200 text-amber-700' },
  mitre_technique: { label: 'Attack Technique', color: '#059669', bg: 'bg-emerald-50 border-emerald-200 text-emerald-700' },
  advisory: { label: 'Security Report', color: '#475569', bg: 'bg-slate-100 border-slate-200 text-slate-700' },
};

const RELATION_LABELS = {
  REFERENCES_CVE: 'mentions flaw',
  AFFECTS_TECHNOLOGY: 'affects software',
  'MAPS_TO_ATT&CK': 'uses attack technique',
  MENTIONS_MALWARE: 'linked to malware',
  CORROBORATED_BY_ADVISORY: 'confirmed in report',
  DOCUMENTED_IN: 'documented in',
  RELATED_ADVISORY: 'shares software with',
  LINKED_INVESTIGATION: 'connected to past check',
};

export default function ThreatCorrelationPage() {
  const [graph, setGraph] = useState({ nodes: [], edges: [] });
  const [investigations, setInvestigations] = useState([]);
  const [selectedInv, setSelectedInv] = useState('');
  const [selectedNode, setSelectedNode] = useState(null);
  const [loading, setLoading] = useState(true);

  const loadData = async (invId = selectedInv) => {
    setLoading(true);
    try {
      const [corr, invList] = await Promise.all([
        api.getCorrelations(invId || null),
        api.listInvestigations(),
      ]);
      setGraph({ nodes: corr.nodes || [], edges: corr.edges || [] });
      setInvestigations(invList.items || []);
      setSelectedNode(null);
    } catch {
      // handled cleanly in empty state
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData('');
  }, []);

  const layered = useMemo(() => {
    const leftNodes = [];
    const midNodes = [];
    const rightNodes = [];

    graph.nodes.slice(0, 24).forEach((n) => {
      if (['domain', 'ip', 'url', 'advisory'].includes(n.type)) {
        leftNodes.push(n);
      } else if (['cve', 'malware'].includes(n.type)) {
        midNodes.push(n);
      } else {
        rightNodes.push(n);
      }
    });

    const cols = [leftNodes, midNodes, rightNodes].filter((c) => c.length > 0);
    if (cols.length === 1 && cols[0].length > 1) {
      const all = cols[0];
      const half = Math.ceil(all.length / 2);
      leftNodes.splice(0, leftNodes.length, ...all.slice(0, half));
      midNodes.splice(0, midNodes.length, ...all.slice(half));
      rightNodes.splice(0, rightNodes.length);
    }

    const colX = [130, 390, 650];
    const maxRows = Math.max(leftNodes.length, midNodes.length, rightNodes.length, 1);
    const rowHeight = 58;
    const height = Math.max(320, maxRows * rowHeight + 60);
    const map = {};

    [leftNodes, midNodes, rightNodes].forEach((col, cIdx) => {
      const totalH = col.length * rowHeight;
      const startY = (height - totalH) / 2 + rowHeight / 2;
      col.forEach((n, rIdx) => {
        map[n.id] = {
          ...n,
          x: colX[cIdx],
          y: startY + rIdx * rowHeight,
        };
      });
    });

    return { width: 780, height, nodes: Object.values(map), map };
  }, [graph.nodes]);

  const visibleEdges = useMemo(() => {
    if (!selectedNode) return graph.edges;
    return graph.edges.filter(
      (e) => e.source_node === selectedNode || e.target_node === selectedNode
    );
  }, [graph.edges, selectedNode]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900 tracking-tight">How Threats Connect</h1>
          <p className="text-sm text-slate-500 mt-1">
            See how software flaws, websites, malware families, and advisories connect to each other based on verified evidence.
          </p>
        </div>

        <div className="flex items-center gap-2.5">
          <select
            value={selectedInv}
            onChange={(e) => {
              setSelectedInv(e.target.value);
              loadData(e.target.value);
            }}
            className="bg-white border border-slate-200 rounded-xl px-3 py-2 text-xs text-slate-700 outline-none"
          >
            <option value="">All Saved Connections</option>
            {investigations.map((inv) => (
              <option key={inv.id} value={inv.id}>
                {inv.target} ({inv.id})
              </option>
            ))}
          </select>
          <button
            onClick={() => loadData(selectedInv)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-white hover:bg-slate-50 border border-slate-200 text-xs font-medium text-slate-700"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {loading ? (
        <div className="surface-card p-10 text-center text-sm text-slate-500">
          Loading threat connections...
        </div>
      ) : graph.nodes.length === 0 ? (
        <div className="space-y-4">
          <div className="surface-card p-10 text-center space-y-2">
            <Share2 className="w-8 h-8 text-slate-400 mx-auto" />
            <p className="text-sm text-slate-800 font-semibold">No threat connections recorded yet</p>
            <p className="text-xs text-slate-500 max-w-md mx-auto leading-relaxed">
              Whenever you scan the threat feed or investigate a CVE, domain, or IP, CyberSentry automatically links shared flaws, affected software, and advisories here.
            </p>
          </div>
          <InfoCallout title="Why connections matter">
            If two independent security reports mention the same CVE, or a suspicious domain connects to a known software flaw, CyberSentry highlights the overlap with links to the exact proof.
          </InfoCallout>
        </div>
      ) : (
        <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
          <div className="xl:col-span-2 surface-card p-5 space-y-4">
            <div className="flex items-center justify-between flex-wrap gap-2">
              <div className="text-xs font-semibold text-slate-900">
                Click any item below to filter its connections ({graph.nodes.length} items, {graph.edges.length} links)
              </div>
              {selectedNode && (
                <button
                  onClick={() => setSelectedNode(null)}
                  className="text-xs text-indigo-600 hover:text-indigo-800 font-medium"
                >
                  Show all connections
                </button>
              )}
            </div>

            <div className="surface-inset overflow-x-auto p-2">
              <svg
                viewBox={`0 0 ${layered.width} ${layered.height}`}
                className="w-full min-w-[640px]"
                style={{ height: `${Math.min(520, layered.height)}px` }}
              >
                {graph.edges.map((edge, idx) => {
                  const s = layered.map[edge.source_node];
                  const t = layered.map[edge.target_node];
                  if (!s || !t) return null;
                  const active =
                    !selectedNode ||
                    edge.source_node === selectedNode ||
                    edge.target_node === selectedNode;
                  const midX = (s.x + t.x) / 2;
                  const d = `M ${s.x} ${s.y} C ${midX} ${s.y}, ${midX} ${t.y}, ${t.x} ${t.y}`;
                  return (
                    <path
                      key={idx}
                      d={d}
                      fill="none"
                      stroke={active ? '#4F46E5' : '#CBD5E1'}
                      strokeOpacity={active ? 0.65 : 0.45}
                      strokeWidth={active ? 1.8 : 1}
                    />
                  );
                })}

                {layered.nodes.map((node) => {
                  const meta = TYPE_META[node.type] || TYPE_META.advisory;
                  const isSelected = selectedNode === node.id;
                  const shortLabel =
                    node.label.length > 21 ? `${node.label.slice(0, 20)}…` : node.label;
                  return (
                    <g
                      key={node.id}
                      className="cursor-pointer"
                      onClick={() => setSelectedNode(isSelected ? null : node.id)}
                    >
                      <rect
                        x={node.x - 95}
                        y={node.y - 17}
                        width={190}
                        height={34}
                        rx={8}
                        fill="#FFFFFF"
                        stroke={isSelected ? '#0F172A' : meta.color}
                        strokeWidth={isSelected ? 2 : 1.3}
                      />
                      <circle cx={node.x - 79} cy={node.y} r={4} fill={meta.color} />
                      <text
                        x={node.x - 67}
                        y={node.y + 4}
                        fill="#0F172A"
                        fontSize="11"
                        fontFamily="Inter, sans-serif"
                        fontWeight="600"
                      >
                        {shortLabel}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>

            <div className="flex flex-wrap gap-2 text-[11px]">
              {Object.entries(TYPE_META).map(([type, meta]) => (
                <span key={type} className={`px-2.5 py-0.5 rounded-full border font-medium ${meta.bg}`}>
                  {meta.label}
                </span>
              ))}
            </div>
          </div>

          <div className="surface-card p-5 space-y-3 max-h-[600px] overflow-y-auto">
            <h2 className="text-sm font-bold text-slate-900">
              Verified Connections ({visibleEdges.length})
            </h2>
            <div className="space-y-2.5">
              {visibleEdges.map((edge, idx) => (
                <div key={idx} className="surface-inset p-3.5 space-y-1.5 text-xs">
                  <div className="flex items-center gap-1.5 flex-wrap font-medium text-slate-900">
                    <span className="font-mono text-indigo-700 break-all">{edge.source_node}</span>
                    <ArrowRight className="w-3 h-3 text-slate-400 shrink-0" />
                    <span className="text-slate-500">
                      {RELATION_LABELS[edge.relationship] || edge.relationship}
                    </span>
                    <ArrowRight className="w-3 h-3 text-slate-400 shrink-0" />
                    <span className="font-mono text-emerald-700 break-all">{edge.target_node}</span>
                  </div>
                  <p className="text-slate-600 leading-relaxed">{edge.evidence_ref}</p>
                  {edge.evidence_url && (
                    <a
                      href={edge.evidence_url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="inline-flex items-center gap-1 text-indigo-600 hover:text-indigo-800 font-medium"
                    >
                      Verify source <ExternalLink className="w-3 h-3" />
                    </a>
                  )}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
