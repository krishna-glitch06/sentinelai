import { Network } from 'lucide-react';
import { useMemo, useState } from 'react';
import type { GraphData } from '../api/types';
import { formatPercent } from '../lib/format';
import { GRAPH_NODE_COLORS, layoutGraph, nodeColor, nodeGlyph } from '../lib/graph';
import { Badge, EmptyState, SeverityBadge, SourceBadge } from './ui';

const LEGEND: { label: string; color: string }[] = [
  { label: 'Critical alert', color: GRAPH_NODE_COLORS['alert:critical'] },
  { label: 'High alert', color: GRAPH_NODE_COLORS['alert:high'] },
  { label: 'Medium alert', color: GRAPH_NODE_COLORS['alert:medium'] },
  { label: 'External IP', color: GRAPH_NODE_COLORS['ip:external'] },
  { label: 'Internal IP', color: GRAPH_NODE_COLORS['ip:internal'] },
  { label: 'Domain / URL', color: GRAPH_NODE_COLORS.domain },
  { label: 'Host', color: GRAPH_NODE_COLORS.host },
  { label: 'User', color: GRAPH_NODE_COLORS.user },
];

function clip(text: string, max = 19): string {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

export function KnowledgeGraph({ graph }: { graph: GraphData | null | undefined }) {
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [hoveredId, setHoveredId] = useState<string | null>(null);

  const layout = useMemo(() => layoutGraph(graph ?? { nodes: [], edges: [] }), [graph]);
  const nodeById = useMemo(() => new Map(layout.nodes.map((node) => [node.id, node])), [layout]);

  if (!graph || layout.nodes.length === 0) {
    return (
      <EmptyState
        icon={Network}
        title="No entity graph available"
        description="The graph is built from correlated alerts once an incident contains linked entities."
      />
    );
  }

  const focusId = hoveredId ?? selectedId;
  const focusNode = focusId ? nodeById.get(focusId) : null;
  const related = focusId
    ? layout.edges.filter((edge) => edge.source === focusId || edge.target === focusId)
    : [];
  const relatedIds = new Set<string>();
  if (focusId) {
    relatedIds.add(focusId);
    related.forEach((edge) => {
      relatedIds.add(edge.source);
      relatedIds.add(edge.target);
    });
  }

  const toggle = (id: string) => setSelectedId((current) => (current === id ? null : id));

  return (
    <div className="kg">
      <div className="kg-scroll">
        <svg
          viewBox={`0 0 ${layout.width} ${layout.height}`}
          className="kg-svg"
          style={{ minWidth: 640 }}
          role="img"
          aria-label="Incident entity relationship graph"
          onClick={(event) => {
            if (event.target === event.currentTarget) setSelectedId(null);
          }}
        >
          <defs>
            <marker id="kg-arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
              <path d="M 0 0 L 10 5 L 0 10 z" fill="rgba(148,163,184,.55)" />
            </marker>
          </defs>

          {layout.columns.map((column) => (
            <g key={column.key}>
              <text x={column.x} y={20} textAnchor="middle" className="kg-col-title">
                {column.label}
              </text>
              <text x={column.x} y={34} textAnchor="middle" className="kg-col-count">
                {column.count} {column.count === 1 ? 'node' : 'nodes'}
              </text>
            </g>
          ))}

          {layout.edges.map((edge, index) => {
            const active = focusId ? edge.source === focusId || edge.target === focusId : true;
            const source = nodeById.get(edge.source);
            const color = source ? nodeColor(source) : '#64748b';
            return (
              <line
                key={`${edge.source}-${edge.target}-${index}`}
                x1={edge.x1}
                y1={edge.y1}
                x2={edge.x2}
                y2={edge.y2}
                stroke={active ? color : 'rgba(100,116,139,.45)'}
                strokeWidth={active ? 1.5 : 1}
                strokeOpacity={focusId ? (active ? 0.8 : 0.16) : 0.32}
                markerEnd="url(#kg-arrow)"
              >
                <title>{edge.relation}</title>
              </line>
            );
          })}

          {layout.nodes.map((node) => {
            const color = nodeColor(node);
            const dimmed = Boolean(focusId) && !relatedIds.has(node.id);
            const selected = selectedId === node.id;
            return (
              <g
                key={node.id}
                className="kg-node"
                transform={`translate(${node.x} ${node.y})`}
                opacity={dimmed ? 0.28 : 1}
                tabIndex={0}
                role="button"
                aria-label={`${node.type}: ${node.label}`}
                onClick={(event) => {
                  event.stopPropagation();
                  toggle(node.id);
                }}
                onMouseEnter={() => setHoveredId(node.id)}
                onMouseLeave={() => setHoveredId((current) => (current === node.id ? null : current))}
                onFocus={() => setHoveredId(node.id)}
                onBlur={() => setHoveredId((current) => (current === node.id ? null : current))}
                onKeyDown={(event) => {
                  if (event.key === 'Enter' || event.key === ' ') {
                    event.preventDefault();
                    toggle(node.id);
                  }
                }}
              >
                <title>
                  {node.type}
                  {node.subtype ? ` (${node.subtype})` : ''}: {node.label}
                  {node.detail ? ` — ${node.detail}` : ''}
                </title>
                {selected && <circle r={node.r + 6} fill="none" stroke={color} strokeWidth="1.5" strokeDasharray="3 3" />}
                <circle r={node.r} fill={`${color}2b`} stroke={color} strokeWidth={selected ? 3 : 2} />
                <text y="4" textAnchor="middle" className="kg-glyph" fill={color}>
                  {nodeGlyph(node)}
                </text>
                <text y={node.r + 14} textAnchor="middle" className="kg-label">
                  {clip(node.label, node.type === 'alert' ? 20 : 18)}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      <div className="kg-legend">
        {LEGEND.map((item) => (
          <span key={item.label} className="kg-legend-item">
            <span className="legend-dot" style={{ background: item.color }} />
            {item.label}
          </span>
        ))}
        <span className="kg-hint">Hover to isolate · click a node to pin its connections</span>
      </div>

      <div className="kg-detail">
        {focusNode ? (
          <>
            <div className="kg-detail-head">
              <div>
                <span className="eyebrow">
                  {focusNode.type}
                  {focusNode.subtype ? ` · ${focusNode.subtype}` : ''}
                </span>
                <h4>{focusNode.label}</h4>
              </div>
              <div className="chip-row">
                {focusNode.severity && <SeverityBadge severity={focusNode.severity} />}
                {focusNode.source && <SourceBadge source={focusNode.source} />}
                {focusNode.category && (
                  <Badge color="#a78bfa" bg="rgba(167,139,250,.15)">
                    {focusNode.category.replaceAll('_', ' ')}
                  </Badge>
                )}
                {typeof focusNode.confidence === 'number' && (
                  <Badge>{formatPercent(focusNode.confidence, 0)} confidence</Badge>
                )}
              </div>
            </div>
            {focusNode.detail && <p className="kg-detail-text">{focusNode.detail}</p>}
            <ul className="kg-links">
              {related.length === 0 && <li className="muted">No connected edges.</li>}
              {related.slice(0, 10).map((edge, index) => {
                const otherId = edge.source === focusNode.id ? edge.target : edge.source;
                const other = nodeById.get(otherId);
                const outgoing = edge.source === focusNode.id;
                if (!other) return null;
                return (
                  <li key={`${otherId}-${index}`}>
                    <span className="kg-rel">{outgoing ? `${edge.relation} →` : `← ${edge.relation}`}</span>
                    <button type="button" className="link-btn" onClick={() => toggle(other.id)}>
                      {other.label}
                    </button>
                    <span className="muted">({other.type})</span>
                  </li>
                );
              })}
            </ul>
          </>
        ) : (
          <p className="muted kg-placeholder">
            Select any node to inspect its entity, detection context and connected relationships.
          </p>
        )}
      </div>
    </div>
  );
}
