/** Pure geometry helpers for the hand-rolled SVG charts (no chart library). */

export interface Point {
  x: number;
  y: number;
}

/** Convert a compass angle (0° = 12 o'clock, clockwise) into cartesian coordinates. */
export function polarToCartesian(cx: number, cy: number, r: number, angleDeg: number): Point {
  const radians = (angleDeg * Math.PI) / 180;
  return { x: cx + r * Math.sin(radians), y: cy - r * Math.cos(radians) };
}

/** Clamp a value into a 0..1 fraction of a maximum (0 when the maximum is not positive). */
export function scaleBar(value: number, max: number): number {
  if (!Number.isFinite(value) || !Number.isFinite(max) || max <= 0) return 0;
  return Math.min(1, Math.max(0, value / max));
}

/** Round a maximum up to a friendly axis bound: 1, 2, 5 × 10^n. */
export function niceMax(values: number[], minimum = 1): number {
  let peak = minimum;
  for (const value of values) {
    if (Number.isFinite(value) && value > peak) peak = value;
  }
  const magnitude = 10 ** Math.floor(Math.log10(peak));
  const normalized = peak / magnitude;
  let step: number;
  if (normalized <= 1) step = 1;
  else if (normalized <= 2) step = 2;
  else if (normalized <= 5) step = 5;
  else step = 10;
  return step * magnitude;
}

/** Colour intensity (0..1) for confusion-matrix cells. */
export function cellIntensity(value: number, max: number): number {
  return scaleBar(value, max);
}

export interface DonutInput {
  label: string;
  value: number;
  color: string;
  key?: string;
}

export interface DonutSlice {
  key: string;
  label: string;
  value: number;
  color: string;
  /** Share of the total, 0..1. */
  fraction: number;
  startAngle: number;
  endAngle: number;
  /** SVG path for the ring sector. */
  path: string;
}

export interface DonutGeometry {
  cx: number;
  cy: number;
  outerRadius: number;
  innerRadius: number;
  slices: DonutSlice[];
  total: number;
}

export interface DonutOptions {
  cx?: number;
  cy?: number;
  outerRadius: number;
  innerRadius: number;
}

function ringSectorPath(cx: number, cy: number, outer: number, inner: number, start: number, end: number): string {
  // A full 360° sweep would make the SVG arc start and end at the same point, so clamp it slightly.
  const sweep = Math.min(Math.max(end - start, 0), 359.999);
  const angleEnd = start + sweep;
  const p1 = polarToCartesian(cx, cy, outer, start);
  const p2 = polarToCartesian(cx, cy, outer, angleEnd);
  const p3 = polarToCartesian(cx, cy, inner, angleEnd);
  const p4 = polarToCartesian(cx, cy, inner, start);
  const largeArc = sweep > 180 ? 1 : 0;
  const round = (value: number): string => value.toFixed(2);
  return [
    `M ${round(p1.x)} ${round(p1.y)}`,
    `A ${outer} ${outer} 0 ${largeArc} 1 ${round(p2.x)} ${round(p2.y)}`,
    `L ${round(p3.x)} ${round(p3.y)}`,
    `A ${inner} ${inner} 0 ${largeArc} 0 ${round(p4.x)} ${round(p4.y)}`,
    'Z',
  ].join(' ');
}

/**
 * Turn labelled values into donut ring sectors. Non-positive values are ignored;
 * zero totals produce an empty slice list.
 */
export function buildDonut(data: DonutInput[], options: DonutOptions): DonutGeometry {
  const { cx = 100, cy = 100, outerRadius, innerRadius } = options;
  const positive = data.filter((item) => Number.isFinite(item.value) && item.value > 0);
  const total = positive.reduce((sum, item) => sum + item.value, 0);
  const slices: DonutSlice[] = [];
  if (total <= 0) {
    return { cx, cy, outerRadius, innerRadius, slices, total: 0 };
  }
  let cursor = 0;
  positive.forEach((item, index) => {
    const fraction = item.value / total;
    const startAngle = cursor * 360;
    const endAngle = startAngle + fraction * 360;
    slices.push({
      key: item.key ?? `${item.label}-${index}`,
      label: item.label,
      value: item.value,
      color: item.color,
      fraction,
      startAngle,
      endAngle,
      path: ringSectorPath(cx, cy, outerRadius, innerRadius, startAngle, endAngle),
    });
    cursor += fraction;
  });
  return { cx, cy, outerRadius, innerRadius, slices, total };
}

/** Compute an SVG polyline/curve point list for a tiny sparkline. */
export function sparklinePoints(values: number[], width: number, height: number, padding = 4): string {
  if (values.length === 0) return '';
  const usableWidth = Math.max(0, width - padding * 2);
  const usableHeight = Math.max(0, height - padding * 2);
  const min = Math.min(...values);
  const max = Math.max(...values);
  const span = max - min || 1;
  return values
    .map((value, index) => {
      const x = values.length === 1 ? width / 2 : padding + (index / (values.length - 1)) * usableWidth;
      const y = padding + usableHeight - ((value - min) / span) * usableHeight;
      return `${x.toFixed(2)},${y.toFixed(2)}`;
    })
    .join(' ');
}

/** Position for an SVG column chart bar. */
export function columnGeometry(
  values: number[],
  width: number,
  height: number,
  gap = 4,
): { x: number; y: number; width: number; height: number; value: number }[] {
  if (values.length === 0) return [];
  const max = Math.max(...values, 1);
  const barWidth = Math.max(1, (width - gap * (values.length - 1)) / values.length);
  return values.map((value, index) => {
    const barHeight = scaleBar(value, max) * height;
    return {
      x: index * (barWidth + gap),
      y: height - barHeight,
      width: barWidth,
      height: barHeight,
      value,
    };
  });
}
