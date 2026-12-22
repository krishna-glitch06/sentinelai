import { describe, expect, it } from 'vitest';
import {
  codeSpan,
  formatBytes,
  formatCompactDateTime,
  formatCompactNumber,
  formatDateTime,
  formatDateTimeShort,
  formatDuration,
  formatFullUtc,
  formatMegabytes,
  formatNumber,
  formatPercent,
  formatRelative,
  formatScore,
  joinMeta,
  parseUtc,
  truncate,
} from './format';

describe('parseUtc', () => {
  it('treats naive backend timestamps as UTC', () => {
    const date = parseUtc('2026-03-16T13:59:23');
    expect(date?.toISOString()).toBe('2026-03-16T13:59:23.000Z');
  });

  it('accepts Z-suffixed, offset, date-only and space-separated values', () => {
    expect(parseUtc('2026-03-16T13:59:23Z')?.toISOString()).toBe('2026-03-16T13:59:23.000Z');
    expect(parseUtc('2026-03-16T15:59:23+02:00')?.toISOString()).toBe('2026-03-16T13:59:23.000Z');
    expect(parseUtc('2026-03-16')?.toISOString()).toBe('2026-03-16T00:00:00.000Z');
    expect(parseUtc('2026-03-16 13:59:23')?.toISOString()).toBe('2026-03-16T13:59:23.000Z');
  });

  it('returns null for empty and invalid input', () => {
    expect(parseUtc(null)).toBeNull();
    expect(parseUtc('')).toBeNull();
    expect(parseUtc('not-a-date')).toBeNull();
  });
});

describe('timestamp formatting', () => {
  const value = '2026-03-16T13:59:23';
  it('formats full and short UTC values', () => {
    expect(formatDateTime(value)).toBe('2026-03-16 13:59:23 UTC');
    expect(formatDateTimeShort(value)).toBe('2026-03-16 13:59 UTC');
    expect(formatCompactDateTime(value)).toBe('Mar 16, 13:59:23');
    expect(formatFullUtc(value)).toBe('16 Mar 2026, 13:59:23 UTC');
  });

  it('renders an em dash for missing input', () => {
    expect(formatDateTime(undefined)).toBe('—');
    expect(formatRelative(null)).toBe('—');
  });

  it('computes relative ages against a fixed now', () => {
    const now = new Date('2026-03-16T14:00:00Z');
    expect(formatRelative('2026-03-16T13:59:55', now)).toBe('just now');
    expect(formatRelative('2026-03-16T13:59:48', now)).toBe('12s ago');
    expect(formatRelative('2026-03-16T13:55:00', now)).toBe('5m ago');
    expect(formatRelative('2026-03-16T11:00:00', now)).toBe('3h ago');
    expect(formatRelative('2026-03-14T14:00:00', now)).toBe('2d ago');
  });

  it('handles future timestamps', () => {
    const now = new Date('2026-03-16T14:00:00Z');
    expect(formatRelative('2026-03-16T14:00:05', now)).toBe('in a moment');
    expect(formatRelative('2026-03-16T14:05:00', now)).toBe('in 5m');
  });
});

describe('numeric formatters', () => {
  it('formats percentages and scores', () => {
    expect(formatPercent(0.3626)).toBe('36%');
    expect(formatPercent(0.3626, 1)).toBe('36.3%');
    expect(formatPercent(null)).toBe('—');
    expect(formatScore(0.8512)).toBe('0.85');
    expect(formatScore(0.8512, 3)).toBe('0.851');
    expect(formatScore(Number.NaN)).toBe('—');
  });

  it('formats numbers and compact counts', () => {
    expect(formatNumber(2560)).toBe('2,560');
    expect(formatCompactNumber(940)).toBe('940');
    expect(formatCompactNumber(2560)).toBe('2.6k');
    expect(formatCompactNumber(12000)).toBe('12k');
    expect(formatCompactNumber(1_200_000)).toBe('1.2M');
    expect(formatCompactNumber(undefined)).toBe('—');
  });

  it('formats byte and megabyte sizes', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(1024)).toBe('1.0 KB');
    expect(formatBytes(940_000_000)).toBe('896.5 MB');
    expect(formatBytes(null)).toBe('—');
    expect(formatMegabytes(0.048)).toBe('49 KB');
    expect(formatMegabytes(12.5)).toBe('12.5 MB');
    expect(formatMegabytes(1200)).toBe('1.20 GB');
  });

  it('formats durations', () => {
    expect(formatDuration(11)).toBe('11 ms');
    expect(formatDuration(1200)).toBe('1.2 s');
    expect(formatDuration(65_000)).toBe('1m 05s');
    expect(formatDuration(null)).toBe('—');
  });
});

describe('text helpers', () => {
  it('truncates with a single ellipsis', () => {
    expect(truncate('Short text', 20)).toBe('Short text');
    expect(truncate('A somewhat longer sentence', 10)).toBe('A somewha…');
    expect(truncate(null)).toBe('');
  });

  it('joins non-empty metadata fragments', () => {
    expect(joinMeta(['web-01', '', null, 'high'])).toBe('web-01 · high');
    expect(joinMeta([undefined, false, ''])).toBe('');
  });

  it('wraps values in markdown code spans', () => {
    expect(codeSpan('rule')).toBe('`rule`');
    expect(codeSpan('a`b')).toBe('`aˋb`');
  });
});
