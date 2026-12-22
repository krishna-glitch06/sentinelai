/** Pure analytics and view-model helpers shared by pages and unit tests. */

import type {
  AlertOut,
  EventOut,
  FeatureContribution,
  Observables,
  OverviewResponse,
  Priority,
  Severity,
} from '../api/types';
import { SEVERITIES, SEVERITY_META, SEVERITY_RANK, categoryMeta, priorityMeta, severityMeta, sourceMeta } from './constants';
import { formatPercent, formatScore } from './format';

export interface OrderedDatum {
  key: string;
  label: string;
  value: number;
  color: string;
  fraction: number;
}

export interface BreakdownEntry {
  key: string;
  label: string;
  count: number;
  color: string;
}

/** Sort severities from critical down to low, keeping only positive counts. */
export function severityBreakdown(counts: Record<string, number> | null | undefined): BreakdownEntry[] {
  const source = counts ?? {};
  return [...SEVERITIES]
    .reverse()
    .map((key) => ({
      key,
      label: SEVERITY_META[key].label,
      count: Number(source[key] ?? 0),
      color: SEVERITY_META[key].color,
    }))
    .filter((entry) => entry.count > 0);
}

/** Build chart data for alert-source counts (`{rule: 11, ml_classifier: 5}`). */
export function sourceBreakdown(counts: Record<string, number> | null | undefined): OrderedDatum[] {
  const source = counts ?? {};
  const entries = Object.entries(source)
    .filter(([, count]) => Number(count) > 0)
    .sort((a, b) => Number(b[1]) - Number(a[1]) || a[0].localeCompare(b[0]));
  const total = entries.reduce((sum, [, count]) => sum + Number(count), 0);
  return entries.map(([key, count]) => ({
    key,
    label: sourceMeta(key).short,
    value: Number(count),
    color: sourceMeta(key).color,
    fraction: total > 0 ? Number(count) / total : 0,
  }));
}

/** Turn backend `alerts_by_category` / `{key,label,count}` lists into chart data. */
export function categorySeries(
  items: { key?: string; category?: string; label: string; count: number }[] | null | undefined,
): OrderedDatum[] {
  const rows = (items ?? []).filter((item) => item.count > 0);
  const total = rows.reduce((sum, item) => sum + item.count, 0);
  return rows.map((item) => {
    const key = item.key ?? item.category ?? item.label;
    return {
      key,
      label: item.label,
      value: item.count,
      color: categoryMeta(key).color,
      fraction: total > 0 ? item.count / total : 0,
    };
  });
}

/** Turn the ML insights predicted-label distribution into severity-agnostic chart data. */
export function labelSeries(items: { label: string; count: number }[] | null | undefined): OrderedDatum[] {
  const rows = (items ?? []).filter((item) => item.count > 0);
  const total = rows.reduce((sum, item) => sum + item.count, 0);
  return rows.map((item) => ({
    key: item.label,
    label: item.label === 'benign' ? 'Benign' : categoryMeta(item.label).short,
    value: item.count,
    color: item.label === 'benign' ? '#64748b' : categoryMeta(item.label).color,
    fraction: total > 0 ? item.count / total : 0,
  }));
}

/** Display name for a predicted label / attack class. */
export function labelDisplayName(label: string): string {
  return label === 'benign' || !label ? 'Benign' : categoryMeta(label).label;
}

const SECURITY_EVENT_WORDS = ['ransom', 'malware', 'trojan', 'backdoor', 'rootkit', 'keylog', 'botnet', 'exploit', 'compromised'];

/** Short human verdict band for a 0–100 risk score. */
export function riskBand(score: number): { label: string; color: string } {
  if (score >= 80) return { label: 'Critical risk', color: '#f43f5e' };
  if (score >= 60) return { label: 'High risk', color: '#fb923c' };
  if (score >= 35) return { label: 'Moderate risk', color: '#fbbf24' };
  if (score >= 15) return { label: 'Low risk', color: '#38bdf8' };
  return { label: 'Minimal risk', color: '#34d399' };
}

/** Map a 0..1 confidence to a colour tone for meters. */
export function confidenceColor(confidence: number): string {
  if (confidence >= 0.9) return '#f43f5e';
  if (confidence >= 0.75) return '#fb923c';
  if (confidence >= 0.5) return '#fbbf24';
  return '#38bdf8';
}

export function anomalyColor(score: number): string {
  if (score >= 0.8) return '#f43f5e';
  if (score >= 0.65) return '#fb923c';
  if (score >= 0.5) return '#fbbf24';
  return '#38bdf8';
}

/** Highest-priority human-readable indicator for an alert (used in dense tables). */
export function primaryEntity(alert: Pick<AlertOut, 'entities' | 'evidence'>): string {
  const entities = alert.entities ?? {};
  const ips = entities.ips ?? [];
  const hosts = entities.hosts ?? [];
  const users = entities.users ?? [];
  const domains = entities.domains ?? [];
  const first = ips[0] ?? alert.evidence?.source_ip ?? domains[0] ?? hosts[0] ?? users[0];
  return first ?? '—';
}

/** Compact list of entity chips for alert rows. */
export function alertEntityList(alert: Pick<AlertOut, 'entities'>): { kind: string; value: string }[] {
  const entities = alert.entities ?? {};
  const out: { kind: string; value: string }[] = [];
  for (const value of entities.ips ?? []) out.push({ kind: 'ip', value });
  for (const value of entities.domains ?? []) out.push({ kind: 'domain', value });
  for (const value of entities.hosts ?? []) out.push({ kind: 'host', value });
  for (const value of entities.users ?? []) out.push({ kind: 'user', value });
  return out;
}

/** Flatten extracted observables into an ordered list, skipping empty buckets. */
export function flattenObservables(observables: Observables | null | undefined): { type: string; value: string }[] {
  if (!observables) return [];
  const order: (keyof Observables)[] = ['ip', 'domain', 'url', 'cve', 'sha256', 'sha1', 'md5'];
  const seen = new Set<string>();
  const out: { type: string; value: string }[] = [];
  for (const type of order) {
    for (const value of observables[type] ?? []) {
      const key = `${type}:${value}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ type, value });
    }
  }
  return out;
}

/** Keep the most influential explanation contributions, dropping zero-impact rows. */
export function topContributions(
  features: FeatureContribution[] | null | undefined,
  limit = 5,
): FeatureContribution[] {
  return [...(features ?? [])]
    .filter((item) => item && Number.isFinite(item.impact) && Math.abs(item.impact) > 1e-9)
    .sort((a, b) => Math.abs(b.impact) - Math.abs(a.impact))
    .slice(0, limit);
}

/** Gather feature contributions from an alert's explanation, falling back to its ML context. */
export function alertFeatureContributions(alert: AlertOut): FeatureContribution[] {
  const direct = alert.explanation?.top_features;
  if (direct && direct.length) return topContributions(direct);
  return [];
}

/** Return the evidence feature value map as sorted `[name, value]` pairs where non-zero. */
export function activeFeatures(features: Record<string, number> | null | undefined): { feature: string; value: number }[] {
  return Object.entries(features ?? {})
    .filter(([, value]) => Number.isFinite(value) && Math.abs(value) > 1e-9)
    .map(([feature, value]) => ({ feature, value }));
}

/** Search/query normalisation for client-side filter helpers. */
export function matchesQuery(haystack: (string | null | undefined)[], query: string): boolean {
  const needle = query.trim().toLowerCase();
  if (!needle) return true;
  return haystack.some((part) => (part ?? '').toLowerCase().includes(needle));
}

/** Count alerts that still need triage. */
export function openAlertCount(overview: OverviewResponse | null | undefined): number {
  return overview?.alerts?.open ?? 0;
}

/** Order recommendations by priority (Immediate → Short-term → Long-term), stable within groups. */
export function sortRecommendations<T extends { priority: string }>(items: T[] | null | undefined): T[] {
  const order: Record<string, number> = { Immediate: 0, 'Short-term': 1, 'Long-term': 2 };
  return (items ??
    []).slice().sort((a, b) => (order[a.priority] ?? 9) - (order[b.priority] ?? 9));
}

export function recommendationCounts(items: { priority: string }[] | null | undefined): Record<Priority, number> {
  const counts: Record<Priority, number> = { Immediate: 0, 'Short-term': 0, 'Long-term': 0 };
  for (const item of items ?? []) {
    const key = priorityMeta(item.priority).label as Priority;
    if (key in counts) counts[key] += 1;
  }
  return counts;
}

/** Build a short summary line for an ML-highlighted event. */
export function eventSignalLine(event: Pick<EventOut, 'predicted_label' | 'classifier_confidence' | 'anomaly_score' | 'is_anomaly'>): string {
  const parts = [
    `${labelDisplayName(event.predicted_label)} ${formatPercent(event.classifier_confidence, 0)}`,
    `anomaly ${formatScore(event.anomaly_score)}${event.is_anomaly ? ' (flagged)' : ''}`,
  ];
  return parts.join(' · ');
}

/** Security-relevant words in free text (used to surface quick flags on research queries). */
export function securityKeywords(text: string): string[] {
  const lower = text.toLowerCase();
  return SECURITY_EVENT_WORDS.filter((word) => lower.includes(word));
}

/** Percentage of events flagged anomalous, tolerating missing or zero totals. */
export function anomalyRate(anomalies: number, total: number): number {
  if (!Number.isFinite(anomalies) || !Number.isFinite(total) || total <= 0) return 0;
  return Math.min(1, Math.max(0, anomalies / total));
}

/** Severity rank (higher = more severe); unknown severities sort lowest. */
export function severityRank(severity: string | null | undefined): number {
  return SEVERITY_RANK[severity ?? ''] ?? 0;
}

/** Human severity label. */
export function severityLabel(severity: string | null | undefined): string {
  return severityMeta(severity ?? '').label;
}

/** Shorten a long list for display as `a, b +2 more`. */
export function summariseList(values: string[] | null | undefined, max = 2): string {
  const list = (values ?? []).filter(Boolean);
  if (list.length === 0) return '—';
  if (list.length <= max) return list.join(', ');
  return `${list.slice(0, max).join(', ')} +${list.length - max} more`;
}

/** Build comma-separated CSV text from rows of primitives, quoting as needed. */
export function toCsv(rows: (string | number | boolean | null | undefined)[][]): string {
  return rows
    .map((row) =>
      row
        .map((cell) => {
          const text = cell === null || cell === undefined ? '' : String(cell);
          return /[",\n]/.test(text) ? `"${text.replaceAll('"', '""')}"` : text;
        })
        .join(','),
    )
    .join('\n');
}

/** Derive a severity tone name from an arbitrary value without throwing. */
export function asSeverity(value: string): Severity {
  return (SEVERITIES as readonly string[]).includes(value) ? (value as Severity) : 'low';
}

/** Format the `llm` context line used in the SOC Agent sidebar. */
export function modelBadge(mode: { llmEnabled: boolean; nvdEnabled: boolean }): string {
  const llm = mode.llmEnabled ? 'LLM synthesis on' : 'Deterministic analysis';
  const nvd = mode.nvdEnabled ? 'NVD lookup on' : 'offline CVE knowledge';
  return `${llm} · ${nvd}`;
}
