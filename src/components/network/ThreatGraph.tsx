import { useState } from 'react';
import { NetworkEdge, NetworkNode } from '../../types/threat';
import { getNodeTypeColor, getNodeTypeLabel } from '../../utils/formatters';

interface ThreatGraphProps {
  nodes: NetworkNode[];
  edges: NetworkEdge[];
  selectedNodeId: string | null;
  zoom: number;
  onSelectNode: (nodeId: string) => void;
}

export function ThreatGraph({
  nodes,
  edges,
  selectedNodeId,
  zoom,
  onSelectNode,
}: ThreatGraphProps) {
  const [hoveredNode, setHoveredNode] = useState<NetworkNode | null>(null);

  const nodeMap = new Map(nodes.map((n) => [n.id, n]));
  const visibleEdges = edges.filter(
    (edge) => nodeMap.has(edge.source) && nodeMap.has(edge.target)
  );

  // Connected nodes of the currently selected node
  const activeNeighborIds = new Set<string>();
  if (selectedNodeId) {
    activeNeighborIds.add(selectedNodeId);
    visibleEdges.forEach((edge) => {
      if (edge.source === selectedNodeId) activeNeighborIds.add(edge.target);
      if (edge.target === selectedNodeId) activeNeighborIds.add(edge.source);
    });
  }

  return (
    <div className="network-svg-wrap">
      <svg className="network-svg" viewBox="0 0 860 490" role="img" aria-label="Digital threat network graph">
        <g
          transform={`translate(430 245) scale(${zoom}) translate(-430 -245)`}
          style={{ transition: 'transform 220ms ease' }}
        >
          {/* Edges */}
          {visibleEdges.map((edge) => {
            const source = nodeMap.get(edge.source);
            const target = nodeMap.get(edge.target);
            if (!source || !target) return null;

            const isConnected =
              selectedNodeId === edge.source || selectedNodeId === edge.target;
            const dimmed = Boolean(selectedNodeId) && !isConnected;
            const midX = (source.x + target.x) / 2;
            const midY = (source.y + target.y) / 2;

            return (
              <g key={edge.id} className="graph-edge" opacity={dimmed ? 0.16 : isConnected ? 1 : 0.55}>
                <line
                  x1={source.x}
                  y1={source.y}
                  x2={target.x}
                  y2={target.y}
                  stroke={isConnected ? '#8b5cf6' : '#475569'}
                  strokeWidth={isConnected ? 2.4 : 1.4}
                  strokeDasharray={edge.relation === 'shares kit' ? '5 4' : undefined}
                />
                {isConnected && (
                  <g transform={`translate(${midX}, ${midY})`}>
                    <rect
                      x="-38"
                      y="-10"
                      width="76"
                      height="18"
                      rx="9"
                      fill="#0f172a"
                      stroke="#6366f1"
                      strokeWidth="0.9"
                    />
                    <text
                      textAnchor="middle"
                      y="3"
                      fill="#cbd5e1"
                      fontSize="9.5"
                      fontFamily="Inter, sans-serif"
                    >
                      {edge.relation}
                    </text>
                  </g>
                )}
              </g>
            );
          })}

          {/* Nodes */}
          {nodes.map((node) => {
            const color = getNodeTypeColor(node.type);
            const isSelected = node.id === selectedNodeId;
            const dimmed = Boolean(selectedNodeId) && !activeNeighborIds.has(node.id);
            const radius = node.type === 'actor' ? 24 : node.type === 'brand' ? 22 : 19;

            return (
              <g
                key={node.id}
                className="graph-node"
                transform={`translate(${node.x}, ${node.y})`}
                opacity={dimmed ? 0.25 : 1}
                onClick={() => onSelectNode(node.id)}
                onMouseEnter={() => setHoveredNode(node)}
                onMouseLeave={() => setHoveredNode(null)}
              >
                {isSelected && (
                  <circle
                    r={radius + 10}
                    fill="none"
                    stroke={color}
                    strokeWidth="1.5"
                    strokeOpacity="0.65"
                  />
                )}
                <circle
                  className="node-ring"
                  r={radius}
                  fill="#0b1222"
                  stroke={color}
                  strokeWidth={isSelected ? 3.2 : 2}
                  style={{ filter: `drop-shadow(0 0 10px ${color}55)` }}
                />
                <circle r={radius * 0.44} fill={color} />
                <text
                  y={radius + 16}
                  textAnchor="middle"
                  fill="#e2e8f0"
                  fontSize="11.5"
                  fontWeight={isSelected ? 700 : 500}
                  fontFamily="Inter, sans-serif"
                >
                  {node.label}
                </text>
                <text
                  y={radius + 29}
                  textAnchor="middle"
                  fill="#94a3b8"
                  fontSize="9.5"
                  fontFamily="JetBrains Mono, monospace"
                >
                  Risk {node.score}
                </text>
              </g>
            );
          })}
        </g>
      </svg>

      {hoveredNode && (
        <div className="graph-tooltip">
          <strong>{hoveredNode.label}</strong>
          <div className="text-muted">
            {getNodeTypeLabel(hoveredNode.type)} · Risk Score {hoveredNode.score}/100
          </div>
        </div>
      )}
    </div>
  );
}
