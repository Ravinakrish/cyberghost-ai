import { useMemo, useState } from 'react';
import {
  Crosshair,
  Link as LinkIcon,
  Network,
  RotateCcw,
  ShieldAlert,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import { Card, CardHeader } from '../components/common/Card';
import { RiskBadge } from '../components/common/RiskBadge';
import { StatCard } from '../components/common/StatCard';
import { ThreatGraph } from '../components/network/ThreatGraph';
import { NETWORK_EDGES, NETWORK_NODES } from '../data/networkData';
import { NetworkNodeType } from '../types/threat';
import { getNodeTypeColor, getNodeTypeLabel } from '../utils/formatters';

const NODE_TYPE_FILTERS: { value: 'all' | NetworkNodeType; label: string }[] = [
  { value: 'all', label: 'All Types' },
  { value: 'actor', label: 'Threat Actors' },
  { value: 'domain', label: 'Domains' },
  { value: 'sms', label: 'SMS Relays' },
  { value: 'profile', label: 'Fake Profiles' },
  { value: 'brand', label: 'Brands' },
];

export function ThreatMapPage() {
  const [typeFilter, setTypeFilter] = useState<'all' | NetworkNodeType>('all');
  const [minRisk, setMinRisk] = useState<number>(0);
  const [zoom, setZoom] = useState<number>(1);
  const [selectedNodeId, setSelectedNodeId] = useState<string>('n-actor-1');

  const visibleNodes = useMemo(() => {
    return NETWORK_NODES.filter((node) => {
      const matchesType = typeFilter === 'all' || node.type === typeFilter;
      const matchesRisk = node.score >= minRisk;
      return matchesType && matchesRisk;
    });
  }, [typeFilter, minRisk]);

  const visibleEdges = useMemo(() => {
    const ids = new Set(visibleNodes.map((n) => n.id));
    return NETWORK_EDGES.filter((e) => ids.has(e.source) && ids.has(e.target));
  }, [visibleNodes]);

  const selectedNode =
    NETWORK_NODES.find((n) => n.id === selectedNodeId) ?? NETWORK_NODES[0];

  const connectedItems = useMemo(() => {
    return NETWORK_EDGES.filter(
      (e) => e.source === selectedNode.id || e.target === selectedNode.id
    )
      .map((edge) => {
        const otherId =
          edge.source === selectedNode.id ? edge.target : edge.source;
        const otherNode = NETWORK_NODES.find((n) => n.id === otherId);
        return otherNode ? { edge, node: otherNode } : null;
      })
      .filter((item): item is { edge: (typeof NETWORK_EDGES)[number]; node: (typeof NETWORK_NODES)[number] } =>
        Boolean(item)
      );
  }, [selectedNode]);

  const criticalCount = visibleNodes.filter((n) => n.score >= 80).length;

  return (
    <div className="page-stack">
      {/* Summary Metrics */}
      <section className="stat-grid">
        <StatCard
          label="Visible Nodes"
          value={String(visibleNodes.length)}
          delta={`of ${NETWORK_NODES.length}`}
          trend="neutral"
          note="matching active filters"
          accent="blue"
          icon={<Network size={20} />}
        />
        <StatCard
          label="Active Links"
          value={String(visibleEdges.length)}
          delta="correlated"
          trend="up"
          note="shared kits & relays"
          accent="purple"
          icon={<LinkIcon size={20} />}
        />
        <StatCard
          label="High-Risk Entities"
          value={String(criticalCount)}
          delta="score >= 80"
          trend="down"
          note="priority triage nodes"
          accent="danger"
          icon={<ShieldAlert size={20} />}
        />
        <StatCard
          label="Central Hub Node"
          value="PhantomRelay"
          delta="6 links"
          trend="neutral"
          note="highest connectivity"
          accent="safe"
          icon={<Crosshair size={20} />}
        />
      </section>

      {/* Interactive Graph + Inspector */}
      <div className="network-layout">
        <Card className="network-canvas-card">
          <div className="network-controls">
            <div className="chip-group">
              {NODE_TYPE_FILTERS.map((f) => (
                <button
                  key={f.value}
                  type="button"
                  className={`chip ${typeFilter === f.value ? 'active' : ''}`}
                  onClick={() => setTypeFilter(f.value)}
                >
                  {f.value !== 'all' && (
                    <span
                      className="legend-dot"
                      style={{ backgroundColor: getNodeTypeColor(f.value) }}
                    />
                  )}
                  {f.label}
                </button>
              ))}
            </div>

            <div className="zoom-controls">
              <button
                type="button"
                className="icon-btn"
                onClick={() => setZoom((z) => Math.max(0.7, Number((z - 0.15).toFixed(2))))}
                aria-label="Zoom out"
              >
                <ZoomOut size={16} />
              </button>
              <span className="mono text-muted" style={{ fontSize: '0.78rem', minWidth: 42, textAlign: 'center' }}>
                {Math.round(zoom * 100)}%
              </span>
              <button
                type="button"
                className="icon-btn"
                onClick={() => setZoom((z) => Math.min(1.6, Number((z + 0.15).toFixed(2))))}
                aria-label="Zoom in"
              >
                <ZoomIn size={16} />
              </button>
              <button
                type="button"
                className="icon-btn"
                onClick={() => {
                  setZoom(1);
                  setTypeFilter('all');
                  setMinRisk(0);
                }}
                aria-label="Reset graph view"
              >
                <RotateCcw size={15} />
              </button>
            </div>
          </div>

          <div className="toolbar-row" style={{ marginBottom: 12 }}>
            <label
              htmlFor="risk-slider"
              className="text-muted"
              style={{ fontSize: '0.8rem', display: 'flex', alignItems: 'center', gap: 10 }}
            >
              Minimum Risk Score: <strong className="mono text-blue">{minRisk}</strong>
              <input
                id="risk-slider"
                type="range"
                min={0}
                max={90}
                step={5}
                value={minRisk}
                onChange={(e) => setMinRisk(Number(e.target.value))}
                style={{ accentColor: '#3b82f6' }}
              />
            </label>
            <span className="text-subtle" style={{ fontSize: '0.75rem' }}>
              Click any node to isolate its direct relationships
            </span>
          </div>

          <ThreatGraph
            nodes={visibleNodes}
            edges={visibleEdges}
            selectedNodeId={selectedNodeId}
            zoom={zoom}
            onSelectNode={(id) => setSelectedNodeId(id)}
          />
        </Card>

        {/* Node Inspector Sidebar */}
        <Card>
          <CardHeader
            title="Node Inspector"
            subtitle={getNodeTypeLabel(selectedNode.type)}
            action={<RiskBadge risk={selectedNode.risk} />}
          />

          <div style={{ marginBottom: 16 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 8 }}>
              <span
                className="legend-dot"
                style={{
                  width: 12,
                  height: 12,
                  backgroundColor: getNodeTypeColor(selectedNode.type),
                }}
              />
              <h4 style={{ fontSize: '1.1rem', fontWeight: 700 }}>{selectedNode.label}</h4>
            </div>
            <p className="text-muted" style={{ fontSize: '0.85rem' }}>
              {selectedNode.description}
            </p>
          </div>

          <div className="meta-grid" style={{ marginBottom: 16 }}>
            <div className="meta-tile">
              <span>Risk Score</span>
              <strong>{selectedNode.score}/100</strong>
            </div>
            <div className="meta-tile">
              <span>First Seen</span>
              <strong>{selectedNode.firstSeen}</strong>
            </div>
            <div className="meta-tile" style={{ gridColumn: '1 / -1' }}>
              <span>Identifier / Indicator</span>
              <strong>{selectedNode.identifier}</strong>
            </div>
            <div className="meta-tile" style={{ gridColumn: '1 / -1' }}>
              <span>Region / Platform</span>
              <strong>{selectedNode.location}</strong>
            </div>
          </div>

          <div>
            <div className="text-subtle" style={{ fontSize: '0.74rem', fontWeight: 600 }}>
              LINKED INDICATORS ({connectedItems.length})
            </div>
            <div className="connected-list">
              {connectedItems.map(({ edge, node }) => (
                <button
                  key={edge.id}
                  type="button"
                  className="connected-node-btn"
                  onClick={() => setSelectedNodeId(node.id)}
                >
                  <div>
                    <div style={{ fontSize: '0.84rem', fontWeight: 600 }}>{node.label}</div>
                    <div className="text-subtle" style={{ fontSize: '0.73rem' }}>
                      {edge.relation} · {getNodeTypeLabel(node.type)}
                    </div>
                  </div>
                  <RiskBadge risk={node.risk} label={`${node.score}`} />
                </button>
              ))}
            </div>
          </div>
        </Card>
      </div>
    </div>
  );
}
