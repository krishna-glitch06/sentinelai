import type { CSSProperties } from 'react';
import { buildDonut, columnGeometry } from '../lib/charts';
import { formatPercent, formatScore } from '../lib/format';
import { riskBand } from '../lib/analytics';
import { BarChart3 } from 'lucide-react';

export interface ChartDatum {
  key?: string;
  label: string;
  value: number;
  color: string;
}

export function DonutChart({
  data,
  centerLabel,
  centerValue,
  size = 188,
  legend = true,
  emptyLabel = 'No data yet',
}: {
  data: ChartDatum[];
  centerLabel?: string;
  centerValue?: string;
  size?: number;
  legend?: boolean;
  emptyLabel?: string;
}) {
  const geometry = buildDonut(data, { outerRadius: 80, innerRadius: 56 });
  const total = geometry.total;
  return (
    <div className={`donut-chart ${legend ? 'with-legend' : ''}`}>
      <div className="donut-visual" style={{ width: size, height: size, minWidth: size }}>
        <svg viewBox="0 0 200 200" role="img" aria-label={centerLabel ?? 'Distribution chart'}>
          <circle cx="100" cy="100" r="68" fill="none" stroke="rgba(148,163,184,.12)" strokeWidth="24" />
          {geometry.slices.map((slice) => (
            <path key={slice.key} d={slice.path} fill={slice.color} className="donut-slice">
              <title>
                {slice.label}: {slice.value} ({formatPercent(slice.fraction, 1)})
              </title>
            </path>
          ))}
        </svg>
        <div className="donut-center">
          <strong>{centerValue ?? total}</strong>
          {centerLabel && <span>{centerLabel}</span>}
        </div>
      </div>
      {legend && (
        <ul className="chart-legend">
          {data.filter((item) => item.value > 0).length === 0 && <li className="legend-empty">{emptyLabel}</li>}
          {data
            .filter((item) => item.value > 0)
            .map((item) => (
              <li key={item.key ?? item.label}>
                <span className="legend-dot" style={{ background: item.color }} />
                <span className="legend-label">{item.label}</span>
                <span className="legend-value">{item.value}</span>
                <span className="legend-pct">{total > 0 ? formatPercent(item.value / total, 0) : '—'}</span>
              </li>
            ))}
        </ul>
      )}
    </div>
  );
}

export function BarList({
  data,
  showPercent = true,
  maxRows,
  valueSuffix = '',
}: {
  data: ChartDatum[];
  showPercent?: boolean;
  maxRows?: number;
  valueSuffix?: string;
}) {
  const rows = [...data].filter((item) => item.value > 0).sort((a, b) => b.value - a.value);
  const visible = maxRows ? rows.slice(0, maxRows) : rows;
  const max = Math.max(1, ...rows.map((item) => item.value));
  const total = rows.reduce((sum, item) => sum + item.value, 0);
  if (visible.length === 0) {
    return <div className="chart-empty">No data yet</div>;
  }
  return (
    <div className="bar-list">
      {visible.map((item) => (
        <div className="bar-row" key={item.key ?? item.label}>
          <div className="bar-meta">
            <span className="bar-label">
              <span className="legend-dot" style={{ background: item.color }} />
              {item.label}
            </span>
            <span className="bar-value">
              {item.value}
              {valueSuffix}
              {showPercent && total > 0 ? <em> · {formatPercent(item.value / total, 0)}</em> : null}
            </span>
          </div>
          <div className="bar-track">
            <span
              className="bar-fill"
              style={{ width: `${(item.value / max) * 100}%`, background: item.color }}
            />
          </div>
        </div>
      ))}
    </div>
  );
}

export function ColumnChart({
  data,
  color = '#22d3ee',
  height = 132,
  barWidth = 34,
}: {
  data: { label: string; value: number; color?: string }[];
  color?: string;
  height?: number;
  barWidth?: number;
}) {
  if (!data.length) {
    return <div className="chart-empty">No data yet</div>;
  }
  const gap = 12;
  const width = Math.max(280, data.length * (barWidth + gap) - gap);
  const max = Math.max(1, ...data.map((item) => item.value));
  const columns = columnGeometry(
    data.map((item) => item.value),
    width,
    height,
    gap,
  );
  return (
    <div className="column-chart-scroll">
      <svg
        viewBox={`0 0 ${width} ${height + 34}`}
        className="column-chart"
        style={{ minWidth: width, height: height + 34 }}
        role="img"
        aria-label="Column chart"
      >
        <line x1="0" y1={height} x2={width} y2={height} stroke="rgba(148,163,184,.18)" strokeWidth="1" />
        {columns.map((column, index) => {
          const item = data[index];
          return (
            <g key={item.label}>
              <rect
                x={column.x + barWidth / 2 - column.width / 2}
                y={column.y}
                width={column.width}
                height={Math.max(column.height, column.value > 0 ? 2 : 0)}
                rx="4"
                fill={item.color ?? color}
                opacity="0.85"
              >
                <title>
                  {item.label}: {item.value}
                </title>
              </rect>
              <text
                x={column.x + barWidth / 2}
                y={Math.max(12, column.y - 6)}
                textAnchor="middle"
                fill="#a8b6c9"
                fontSize="10"
              >
                {item.value}
              </text>
              <text
                x={column.x + barWidth / 2}
                y={height + 16}
                textAnchor="middle"
                fill="#7488a3"
                fontSize="9"
              >
                {item.label}
              </text>
            </g>
          );
        })}
      </svg>
      <span className="sr-only">Maximum value {max}</span>
    </div>
  );
}

export function RiskGauge({ score, size = 190 }: { score: number; size?: number }) {
  const safe = Math.min(100, Math.max(0, score));
  const band = riskBand(safe);
  const length = Math.PI * 84;
  const dash = (safe / 100) * length;
  return (
    <div className="risk-gauge" style={{ width: size }}>
      <svg viewBox="0 0 220 132" role="img" aria-label={`Risk score ${safe} out of 100`}>
        <path d="M 26 110 A 84 84 0 0 1 194 110" fill="none" stroke="rgba(148,163,184,.14)" strokeWidth="14" strokeLinecap="round" />
        <path
          d="M 26 110 A 84 84 0 0 1 194 110"
          fill="none"
          stroke={band.color}
          strokeWidth="14"
          strokeLinecap="round"
          strokeDasharray={`${dash} ${length}`}
          className="gauge-progress"
        />
        <line
          x1="110"
          y1="110"
          x2="110"
          y2="42"
          stroke="#e2e8f0"
          strokeWidth="2"
          strokeLinecap="round"
          transform={`rotate(${safe * 1.8 - 90} 110 110)`}
          opacity="0.85"
        />
        <circle cx="110" cy="110" r="5" fill="#e2e8f0" />
        <text x="110" y="100" textAnchor="middle" fill="#f1f5f9" fontSize="26" fontWeight="700">
          {safe}
        </text>
        <text x="110" y="122" textAnchor="middle" fill={band.color} fontSize="9" letterSpacing="1">
          {band.label.toUpperCase()}
        </text>
      </svg>
    </div>
  );
}

export function FeatureImpactChart({
  items,
  emptyLabel = 'No explanation features recorded.',
}: {
  items: { feature: string; label: string; value: number; impact: number; direction: string }[];
  emptyLabel?: string;
}) {
  if (!items.length) return <div className="chart-empty">{emptyLabel}</div>;
  const max = Math.max(0.0001, ...items.map((item) => Math.abs(item.impact)));
  return (
    <div className="impact-chart">
      {items.map((item) => {
        const positive = item.impact >= 0;
        const width = (Math.abs(item.impact) / max) * 100;
        return (
          <div className="impact-row" key={item.feature}>
            <div className="impact-meta">
              <span className="impact-label" title={item.feature}>
                {item.label}
              </span>
              <span className="impact-value" style={{ color: positive ? '#fb7185' : '#34d399' }}>
                {positive ? '+' : ''}
                {formatScore(item.impact, 3)}
              </span>
            </div>
            <div className="impact-track" title={`${item.direction} · value ${formatScore(item.value, 3)}`}>
              <span
                className={`impact-fill ${positive ? 'positive' : 'negative'}`}
                style={{ width: `${width}%` }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}

export function ChartEmpty({ label = 'No data yet' }: { label?: string }) {
  return (
    <div className="chart-empty">
      <BarChart3 size={18} />
      {label}
    </div>
  );
}

export const chartStyle = (color: string): CSSProperties => ({ '--chart-color': color } as CSSProperties);
