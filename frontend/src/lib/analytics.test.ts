import { describe, expect, it } from 'vitest';
import {
  activeFeatures,
  alertEntityList,
  alertFeatureContributions,
  anomalyRate,
  categorySeries,
  confidenceColor,
  eventSignalLine,
  flattenObservables,
  labelSeries,
  matchesQuery,
  primaryEntity,
  recommendationCounts,
  riskBand,
  securityKeywords,
  severityBreakdown,
  severityRank,
  sortRecommendations,
  sourceBreakdown,
  summariseList,
  toCsv,
  topContributions,
} from './analytics';
import type { AlertOut, FeatureContribution } from '../api/types';

const alert = {
  entities: { ips: ['203.0.113.50', '10.10.1.20'], hosts: ['web-01'], users: [] },
  evidence: { source_ip: '203.0.113.50' },
  explanation: {},
} as unknown as AlertOut;

const contribution = (feature: string, impact: number): FeatureContribution => ({
  feature,
  label: feature,
  value: 1,
  baseline: 0,
  impact,
  z_score: 1,
  direction: 'increases risk',
});

describe('breakdowns', () => {
  it('orders severities critical-first and drops zero counts', () => {
    const rows = severityBreakdown({ high: 10, critical: 6, medium: 2, low: 0 });
    expect(rows.map((row) => row.key)).toEqual(['critical', 'high', 'medium']);
    expect(rows[0]).toMatchObject({ label: 'Critical', count: 6 });
  });

  it('builds source chart data sorted by count', () => {
    const rows = sourceBreakdown({ rule: 11, ml_classifier: 5, threat_intel: 2 });
    expect(rows.map((row) => row.key)).toEqual(['rule', 'ml_classifier', 'threat_intel']);
    expect(rows[0].fraction).toBeCloseTo(11 / 18, 5);
    expect(rows[1].label).toBe('ML classifier');
  });

  it('normalises category and predicted label series', () => {
    const categories = categorySeries([
      { key: 'brute_force', label: 'Credential Attack', count: 3 },
      { key: 'web_attack', label: 'Web Exploitation', count: 1 },
    ]);
    expect(categories.map((row) => row.label)).toEqual(['Credential Attack', 'Web Exploitation']);
    expect(categories[0].fraction).toBe(0.75);
    const labels = labelSeries([
      { label: 'benign', count: 5 },
      { label: 'data_exfiltration', count: 1 },
    ]);
    expect(labels.map((row) => row.label)).toEqual(['Benign', 'Data Exfiltration']);
  });
});

describe('entities and observables', () => {
  it('selects the primary entity from an alert', () => {
    expect(primaryEntity(alert)).toBe('203.0.113.50');
    expect(primaryEntity({ entities: {}, evidence: {} })).toBe('—');
  });

  it('lists all entity chips in a stable order', () => {
    expect(alertEntityList(alert)).toEqual([
      { kind: 'ip', value: '203.0.113.50' },
      { kind: 'ip', value: '10.10.1.20' },
      { kind: 'host', value: 'web-01' },
    ]);
  });

  it('flattens observables in a stable order without duplicates', () => {
    const items = flattenObservables({
      ip: ['192.0.2.77', '192.0.2.77'],
      domain: ['c2-sync.evil'],
      url: [],
      sha256: [],
      sha1: [],
      md5: [],
      cve: ['CVE-2021-44228'],
    });
    expect(items).toEqual([
      { type: 'ip', value: '192.0.2.77' },
      { type: 'domain', value: 'c2-sync.evil' },
      { type: 'cve', value: 'CVE-2021-44228' },
    ]);
    expect(flattenObservables(null)).toEqual([]);
  });
});

describe('feature signals', () => {
  it('sorts contributions by absolute impact and filters zero rows', () => {
    const rows = topContributions([contribution('a', 0.2), contribution('b', -0.8), contribution('c', 0)], 2);
    expect(rows.map((row) => row.feature)).toEqual(['b', 'a']);
    expect(alertFeatureContributions(alert)).toEqual([]);
  });

  it('lists only active features', () => {
    expect(activeFeatures({ a: 0, b: 2.5, c: 0.0001 })).toEqual([
      { feature: 'b', value: 2.5 },
      { feature: 'c', value: 0.0001 },
    ]);
  });
});

describe('risk and recommendation helpers', () => {
  it('maps risk scores to verdict bands', () => {
    expect(riskBand(97).label).toBe('Critical risk');
    expect(riskBand(70).label).toBe('High risk');
    expect(riskBand(40).label).toBe('Moderate risk');
    expect(riskBand(20).label).toBe('Low risk');
    expect(riskBand(5).label).toBe('Minimal risk');
    expect(confidenceColor(0.93)).toBe('#f43f5e');
  });

  it('orders recommendations by priority and counts them', () => {
    const items = [
      { priority: 'Long-term', action: 'c' },
      { priority: 'Immediate', action: 'a' },
      { priority: 'Short-term', action: 'b' },
      { priority: 'Immediate', action: 'd' },
    ];
    expect(sortRecommendations(items).map((item) => item.action)).toEqual(['a', 'd', 'b', 'c']);
    expect(recommendationCounts(items)).toEqual({ Immediate: 2, 'Short-term': 1, 'Long-term': 1 });
  });

  it('summarises long lists', () => {
    expect(summariseList([])).toBe('—');
    expect(summariseList(['a', 'b'])).toBe('a, b');
    expect(summariseList(['a', 'b', 'c', 'd'], 2)).toBe('a, b +2 more');
  });
});

describe('misc helpers', () => {
  it('matches case-insensitive queries', () => {
    expect(matchesQuery(['SQL Injection', null], 'sql')).toBe(true);
    expect(matchesQuery(['SQL Injection'], '')).toBe(true);
    expect(matchesQuery(['SQL Injection'], 'ssh')).toBe(false);
  });

  it('computes anomaly rates safely', () => {
    expect(anomalyRate(33, 91)).toBeCloseTo(0.3626, 4);
    expect(anomalyRate(1, 0)).toBe(0);
  });

  it('formats event signal lines and security keywords', () => {
    expect(
      eventSignalLine({ predicted_label: 'data_exfiltration', classifier_confidence: 0.9, anomaly_score: 0.81, is_anomaly: true }),
    ).toBe('Data Exfiltration 90% · anomaly 0.81 (flagged)');
    expect(securityKeywords('Possible RANSOMWARE and rootkit')).toEqual(['ransom', 'rootkit']);
  });

  it('ranks severities and escapes CSV', () => {
    expect(severityRank('critical')).toBeGreaterThan(severityRank('low'));
    expect(severityRank('unknown')).toBe(0);
    expect(toCsv([['a', 'b,c'], ['d"e', null]])).toBe('a,"b,c"\n"d""e",');
  });
});
