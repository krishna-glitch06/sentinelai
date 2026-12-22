/** Deterministic layered layout for the incident entity graph (pure functions, testable). */

import type { GraphData, GraphEdge, GraphNode } from '../api/types';
import { SEVERITY_RANK } from './constants';

export const GRAPH_WIDTH = 760;
export const GRAPH_MIN_HEIGHT = 280;
const MARGIN_Y = 42;
const ROW_HEIGHT = 56;

export type GraphColumnKey = 'external' | 'alert' | 'internal';

export interface PositionedNode extends GraphNode {
  x: number;
  y: number;
  r: number;
  column: GraphColumnKey;
}

export interface PositionedEdge extends GraphEdge {
  x1: number;
  y1: number;
  x2: number;
  y2: number;
}

export interface GraphColumn {
  key: GraphColumnKey;
  label: string;
  x: number;
  count: number;
}

export interface GraphLayout {
  width: number;
  height: number;
  nodes: PositionedNode[];
  edges: PositionedEdge[];
  columns: GraphColumn[];
}

const COLUMN_X: Record<GraphColumnKey, number> = { external: 118, alert: 380, internal: 642 };

const COLUMN_LABELS: Record<GraphColumnKey, string> = {
  external: 'External infrastructure',
  alert: 'Correlated alerts',
  internal: 'Internal assets',
};

const COLUMN_ORDER: GraphColumnKey[] = ['external', 'alert', 'internal'];

const ENTITY_TYPE_ORDER: Record<string, number> = { ip: 0, domain: 1, url: 2, host: 3, user: 4 };

/** Which layer an entity node belongs to. Alert nodes sit in the middle column. */
export function columnForNode(node: GraphNode): GraphColumnKey {
  if (node.type === 'alert') return 'alert';
  const isExternalIp = node.type === 'ip' && node.subtype === 'external';
  if (isExternalIp || node.type === 'domain' || node.type === 'url') return 'external';
  return 'internal';
}

function radiusFor(node: GraphNode): number {
  if (node.type === 'alert') return 18;
  if (node.type === 'host') return 15;
  if (node.type === 'ip') return 14;
  return 13;
}

function nodeSortKey(node: GraphNode): [number, number, string, string] {
  if (node.type === 'alert') {
    return [-(SEVERITY_RANK[node.severity ?? ''] ?? 0), 0, node.label ?? '', node.id];
  }
  return [10 + (ENTITY_TYPE_ORDER[node.type] ?? 9), node.subtype === 'internal' ? 1 : 0, (node.label ?? '').toLowerCase(), node.id];
}

/**
 * Trim a line segment so it starts and ends on the node boundaries instead of the centres.
 * Returns the original coordinates when the nodes overlap or the radii are degenerate.
 */
export function trimEdge(
  x1: number,
  y1: number,
  x2: number,
  y2: number,
  r1: number,
  r2: number,
): { x1: number; y1: number; x2: number; y2: number } {
  const dx = x2 - x1;
  const dy = y2 - y1;
  const distance = Math.hypot(dx, dy);
  if (distance <= r1 + r2 || distance === 0) {
    return { x1, y1, x2, y2 };
  }
  const ux = dx / distance;
  const uy = dy / distance;
  return {
    x1: x1 + ux * r1,
    y1: y1 + uy * r1,
    x2: x2 - ux * r2,
    y2: y2 - uy * r2,
  };
}

/**
 * Lay out an incident graph in three columns: external infrastructure (left),
 * alerts (centre) and internal assets (right). Positions are deterministic for a
 * given graph, which keeps snapshots and tests stable.
 */
export function layoutGraph(graph: GraphData): GraphLayout {
  const unique = new Map<string, GraphNode>();
  for (const node of graph.nodes ?? []) {
    if (node && node.id && !unique.has(node.id)) {
      unique.set(node.id, node);
    }
  }

  const buckets: Record<GraphColumnKey, GraphNode[]> = { external: [], alert: [], internal: [] };
  for (const node of unique.values()) {
    buckets[columnForNode(node)].push(node);
  }
  for (const key of COLUMN_ORDER) {
    buckets[key].sort((a, b) => {
      const left = nodeSortKey(a);
      const right = nodeSortKey(b);
      for (let index = 0; index < left.length; index += 1) {
        if (left[index] < right[index]) return -1;
        if (left[index] > right[index]) return 1;
      }
      return 0;
    });
  }

  const maxCount = Math.max(1, ...COLUMN_ORDER.map((key) => buckets[key].length));
  const height = Math.max(GRAPH_MIN_HEIGHT, MARGIN_Y * 2 + (maxCount - 1) * ROW_HEIGHT + 40);
  const positioned = new Map<string, PositionedNode>();

  for (const key of COLUMN_ORDER) {
    const items = buckets[key];
    const count = items.length;
    // Keep nodes comfortably spaced even when only a couple exist in a column.
    const spacing = count > 1 ? Math.min(ROW_HEIGHT + 8, (height - MARGIN_Y * 2) / (count - 1)) : 0;
    const firstY = height / 2 - ((count - 1) * spacing) / 2;
    items.forEach((node, index) => {
      positioned.set(node.id, {
        ...node,
        x: COLUMN_X[key],
        y: firstY + index * spacing,
        r: radiusFor(node),
        column: key,
      });
    });
  }

  const nodes = COLUMN_ORDER.flatMap((key) => buckets[key].map((node) => positioned.get(node.id)!));

  const edges: PositionedEdge[] = [];
  for (const edge of graph.edges ?? []) {
    const source = positioned.get(edge.source);
    const target = positioned.get(edge.target);
    if (!source || !target || source.id === target.id) continue;
    const trimmed = trimEdge(source.x, source.y, target.x, target.y, source.r, target.r);
    edges.push({ ...edge, ...trimmed });
  }

  return {
    width: GRAPH_WIDTH,
    height,
    nodes,
    edges,
    columns: COLUMN_ORDER.map((key) => ({
      key,
      label: COLUMN_LABELS[key],
      x: COLUMN_X[key],
      count: buckets[key].length,
    })),
  };
}

/** Node colour palette shared by the SVG graph and its legend. */
export const GRAPH_NODE_COLORS: Record<string, string> = {
  'alert:critical': '#f43f5e',
  'alert:high': '#fb923c',
  'alert:medium': '#fbbf24',
  'alert:low': '#38bdf8',
  'alert:default': '#22d3ee',
  'ip:external': '#f472b6',
  'ip:internal': '#38bdf8',
  'ip:default': '#38bdf8',
  domain: '#c084fc',
  url: '#c084fc',
  host: '#2dd4bf',
  user: '#fbbf24',
  default: '#94a3b8',
};

export function nodeColor(node: Pick<GraphNode, 'type' | 'subtype' | 'severity'>): string {
  if (node.type === 'alert') {
    return GRAPH_NODE_COLORS[`alert:${node.severity ?? ''}`] ?? GRAPH_NODE_COLORS['alert:default'];
  }
  if (node.type === 'ip') {
    return GRAPH_NODE_COLORS[`ip:${node.subtype ?? ''}`] ?? GRAPH_NODE_COLORS['ip:default'];
  }
  return GRAPH_NODE_COLORS[node.type] ?? GRAPH_NODE_COLORS.default;
}

/** Short glyph rendered inside a node circle. */
export function nodeGlyph(node: Pick<GraphNode, 'type' | 'subtype'>): string {
  if (node.type === 'alert') return '!';
  if (node.type === 'ip') return node.subtype === 'external' ? 'IP' : 'ip';
  if (node.type === 'host') return 'H';
  if (node.type === 'user') return 'U';
  if (node.type === 'domain') return 'D';
  if (node.type === 'url') return 'URL';
  return '?';
}
