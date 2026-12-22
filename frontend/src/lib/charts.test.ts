import { describe, expect, it } from 'vitest';
import { buildDonut, cellIntensity, columnGeometry, niceMax, polarToCartesian, scaleBar, sparklinePoints } from './charts';
import { GRAPH_MIN_HEIGHT, GRAPH_WIDTH, layoutGraph, nodeColor, nodeGlyph, trimEdge } from './graph';
import { buildQuery, clampPage, extractErrorDetail } from './query';
import type { GraphData } from '../api/types';

describe('chart geometry', () => {
  it('converts compass angles to coordinates', () => {
    const top = polarToCartesian(100, 100, 50, 0);
    expect(top.x).toBeCloseTo(100, 5);
    expect(top.y).toBeCloseTo(50, 5);
    const right = polarToCartesian(100, 100, 50, 90);
    expect(right.x).toBeCloseTo(150, 5);
    expect(right.y).toBeCloseTo(100, 5);
  });

  it('clamps bar scaling and computes nice maxima', () => {
    expect(scaleBar(5, 10)).toBe(0.5);
    expect(scaleBar(20, 10)).toBe(1);
    expect(scaleBar(1, 0)).toBe(0);
    expect(niceMax([3, 7, 12])).toBe(20);
    expect(niceMax([])).toBe(1);
    expect(cellIntensity(5, 10)).toBe(0.5);
  });

  it('builds donut slices with paths and ignores non-positive values', () => {
    const geometry = buildDonut(
      [
        { label: 'A', value: 3, color: '#f00' },
        { label: 'B', value: 1, color: '#0f0' },
        { label: 'Zero', value: 0, color: '#00f' },
      ],
      { outerRadius: 80, innerRadius: 50 },
    );
    expect(geometry.total).toBe(4);
    expect(geometry.slices).toHaveLength(2);
    expect(geometry.slices[0].fraction).toBe(0.75);
    expect(geometry.slices[0].path.startsWith('M ')).toBe(true);
    expect(geometry.slices[1].startAngle).toBe(270);
  });

  it('returns empty donut geometry for zero totals', () => {
    const geometry = buildDonut([{ label: 'A', value: 0, color: '#fff' }], { outerRadius: 80, innerRadius: 50 });
    expect(geometry.slices).toEqual([]);
    expect(geometry.total).toBe(0);
  });

  it('computes sparkline and column geometry', () => {
    expect(sparklinePoints([1, 2, 3], 100, 20)).toBe('4.00,16.00 50.00,10.00 96.00,4.00');
    const columns = columnGeometry([1, 3], 100, 50, 10);
    expect(columns).toHaveLength(2);
    expect(columns[1].height).toBeCloseTo(50, 5);
    expect(columns[0].x).toBe(0);
  });
});

describe('entity graph layout', () => {
  const graph: GraphData = {
    nodes: [
      { id: 'ip:203.0.113.50', type: 'ip', label: '203.0.113.50', subtype: 'external', severity: 'high' },
      { id: 'alert:a1', type: 'alert', label: 'Web Attack', severity: 'critical' },
      { id: 'host:web-01', type: 'host', label: 'web-01' },
      { id: 'user:deploy', type: 'user', label: 'deploy' },
      { id: 'domain:c2-sync.evil', type: 'domain', label: 'c2-sync.evil' },
    ],
    edges: [
      { source: 'alert:a1', target: 'ip:203.0.113.50', relation: 'source' },
      { source: 'user:deploy', target: 'alert:a1', relation: 'targets' },
      { source: 'alert:a1', target: 'missing', relation: 'dangling' },
    ],
  };

  it('places nodes in three deterministic columns', () => {
    const layout = layoutGraph(graph);
    expect(layout.width).toBe(GRAPH_WIDTH);
    expect(layout.height).toBe(GRAPH_MIN_HEIGHT);
    const byId = new Map(layout.nodes.map((node) => [node.id, node]));
    expect(byId.get('ip:203.0.113.50')?.column).toBe('external');
    expect(byId.get('domain:c2-sync.evil')?.column).toBe('external');
    expect(byId.get('alert:a1')?.column).toBe('alert');
    expect(byId.get('host:web-01')?.column).toBe('internal');
    expect(byId.get('user:deploy')?.column).toBe('internal');
    expect(layout.edges).toHaveLength(2);
    expect(layoutGraph(graph)).toEqual(layout);
  });

  it('trims edges to node boundaries and skips overlaps', () => {
    const trimmed = trimEdge(0, 0, 100, 0, 10, 10);
    expect(trimmed.x1).toBeCloseTo(10, 5);
    expect(trimmed.x2).toBeCloseTo(90, 5);
    expect(trimEdge(0, 0, 5, 0, 10, 10)).toEqual({ x1: 0, y1: 0, x2: 5, y2: 0 });
  });

  it('colours and labels node kinds', () => {
    expect(nodeColor({ type: 'alert', severity: 'critical' })).toBe('#f43f5e');
    expect(nodeColor({ type: 'ip', subtype: 'external' })).toBe('#f472b6');
    expect(nodeGlyph({ type: 'host' })).toBe('H');
    expect(nodeGlyph({ type: 'ip', subtype: 'external' })).toBe('IP');
  });
});

describe('query helpers', () => {
  it('skips empty values and serialises booleans', () => {
    expect(buildQuery({ a: 1, b: '', c: null, d: undefined, flag: false })).toBe('?a=1&flag=false');
    expect(buildQuery({})).toBe('');
  });

  it('extracts FastAPI error details', () => {
    expect(extractErrorDetail({ detail: 'Incident not found' })).toBe('Incident not found');
    expect(extractErrorDetail({ detail: [{ loc: ['body', 'query'], msg: 'too short' }] })).toBe('query: too short');
    expect(extractErrorDetail(' boom ')).toBe('boom');
    expect(extractErrorDetail({ detail: [{ loc: ['body', 'status'], msg: 'unexpected value' }] })).toBe('status: unexpected value');
    expect(extractErrorDetail({})).toBeNull();
  });

  it('clamps pagination pages', () => {
    expect(clampPage(5, 100, 25)).toBe(3);
    expect(clampPage(-2, 100, 25)).toBe(0);
    expect(clampPage(2, 0, 25)).toBe(0);
  });
});
