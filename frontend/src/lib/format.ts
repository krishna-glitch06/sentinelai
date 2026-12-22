/**
 * Pure formatting helpers.
 *
 * Backend timestamps are naive UTC (no offset suffix), so we append `Z` before
 * parsing. All display dates are rendered in UTC to stay consistent with the
 * incident summaries and reports produced by the API.
 */

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'] as const;

const pad = (value: number): string => String(value).padStart(2, '0');

/** Parse an ISO timestamp from the API as UTC. Accepts `Z`, explicit offsets and naive values. */
export function parseUtc(value: string | null | undefined): Date | null {
  if (!value) return null;
  const trimmed = value.trim();
  if (!trimmed) return null;
  let normalized = trimmed;
  if (/^\d{4}-\d{2}-\d{2}$/.test(trimmed)) {
    normalized = `${trimmed}T00:00:00Z`;
  } else if (!/([zZ]|[+-]\d{2}:?\d{2})$/.test(trimmed)) {
    normalized = `${trimmed.replace(' ', 'T')}Z`;
  }
  const date = new Date(normalized);
  return Number.isNaN(date.getTime()) ? null : date;
}

/** `2026-03-16 13:59:23 UTC` — sortable, unambiguous, used in tables and detail panes. */
export function formatDateTime(value: string | null | undefined): string {
  const date = parseUtc(value);
  if (!date) return '—';
  return `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())} ${pad(
    date.getUTCHours(),
  )}:${pad(date.getUTCMinutes())}:${pad(date.getUTCSeconds())} UTC`;
}

/** `2026-03-16 13:59 UTC` — minute precision for timeline labels. */
export function formatDateTimeShort(value: string | null | undefined): string {
  const date = parseUtc(value);
  if (!date) return '—';
  return `${date.getUTCFullYear()}-${pad(date.getUTCMonth() + 1)}-${pad(date.getUTCDate())} ${pad(
    date.getUTCHours(),
  )}:${pad(date.getUTCMinutes())} UTC`;
}

/** `Mar 16, 13:59:23` — compact UTC timestamp for dense table cells (tooltip carries the full value). */
export function formatCompactDateTime(value: string | null | undefined): string {
  const date = parseUtc(value);
  if (!date) return '—';
  return `${MONTHS[date.getUTCMonth()]} ${date.getUTCDate()}, ${pad(date.getUTCHours())}:${pad(
    date.getUTCMinutes(),
  )}:${pad(date.getUTCSeconds())}`;
}

/** `16 Mar 2026, 13:59:23 UTC` — human-friendly full timestamp. */
export function formatFullUtc(value: string | null | undefined): string {
  const date = parseUtc(value);
  if (!date) return '—';
  return `${date.getUTCDate()} ${MONTHS[date.getUTCMonth()]} ${date.getUTCFullYear()}, ${pad(
    date.getUTCHours(),
  )}:${pad(date.getUTCMinutes())}:${pad(date.getUTCSeconds())} UTC`;
}

/** Relative age such as `just now`, `5m ago`, `3h ago`, `2d ago`; falls back to a date after 30 days. */
export function formatRelative(value: string | null | undefined, now: Date = new Date()): string {
  const date = parseUtc(value);
  if (!date) return '—';
  const diffSeconds = Math.floor((now.getTime() - date.getTime()) / 1000);
  if (diffSeconds < 0) {
    const ahead = Math.abs(diffSeconds);
    if (ahead < 60) return 'in a moment';
    if (ahead < 3600) return `in ${Math.round(ahead / 60)}m`;
    if (ahead < 86400) return `in ${Math.round(ahead / 3600)}h`;
    return `in ${Math.round(ahead / 86400)}d`;
  }
  if (diffSeconds < 10) return 'just now';
  if (diffSeconds < 60) return `${diffSeconds}s ago`;
  if (diffSeconds < 3600) return `${Math.floor(diffSeconds / 60)}m ago`;
  if (diffSeconds < 86400) return `${Math.floor(diffSeconds / 3600)}h ago`;
  if (diffSeconds < 30 * 86400) return `${Math.floor(diffSeconds / 86400)}d ago`;
  return formatCompactDateTime(value);
}

/** Convert a 0..1 ratio into a whole (or fractional) percentage string. */
export function formatPercent(value: number | null | undefined, digits = 0): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return '—';
  return `${(value * 100).toFixed(digits)}%`;
}

/** Format a 0..1 score with two decimals for compact display. */
export function formatScore(value: number | null | undefined, digits = 2): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return '—';
  return value.toFixed(digits);
}

export function formatNumber(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return '—';
  return new Intl.NumberFormat('en-US').format(value);
}

/** Compact counts for stat tiles: 12345 → `12.3k`, 1200000 → `1.2M`. */
export function formatCompactNumber(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return '—';
  const abs = Math.abs(value);
  if (abs < 1000) return String(value);
  if (abs < 1_000_000) return `${(value / 1000).toFixed(abs < 10_000 ? 1 : 0)}k`;
  if (abs < 1_000_000_000) return `${(value / 1_000_000).toFixed(1)}M`;
  return `${(value / 1_000_000_000).toFixed(1)}B`;
}

/** Human-readable byte sizes (base 1024): 940_000_000 → `896.4 MB`. */
export function formatBytes(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || !Number.isFinite(bytes)) return '—';
  if (bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const exponent = Math.min(units.length - 1, Math.floor(Math.log(Math.abs(bytes)) / Math.log(1024)));
  const scaled = bytes / 1024 ** exponent;
  return `${scaled.toFixed(exponent === 0 ? 0 : 1)} ${units[exponent]}`;
}

/** Megabyte display for telemetry fields that are already expressed in MB. */
export function formatMegabytes(mb: number | null | undefined): string {
  if (mb === null || mb === undefined || !Number.isFinite(mb)) return '—';
  if (mb >= 1000) return `${(mb / 1000).toFixed(2)} GB`;
  if (mb >= 1) return `${mb.toFixed(1)} MB`;
  return `${(mb * 1024).toFixed(0)} KB`;
}

/** Agent / request durations: `42 ms`, `1.2 s`, `1m 05s`. */
export function formatDuration(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return '—';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`;
  const totalSeconds = Math.round(ms / 1000);
  return `${Math.floor(totalSeconds / 60)}m ${pad(totalSeconds % 60)}s`;
}

/** Truncate long free text with a single ellipsis character. */
export function truncate(text: string | null | undefined, max = 80): string {
  if (!text) return '';
  const clean = text.replace(/\s+/g, ' ').trim();
  if (clean.length <= max) return clean;
  return `${clean.slice(0, Math.max(0, max - 1)).trimEnd()}…`;
}

/** Join non-empty fragments with ` · `. */
export function joinMeta(parts: (string | null | undefined | false)[]): string {
  return parts.filter((part): part is string => Boolean(part && String(part).trim())).join(' · ');
}

/** Make a value safe for use inside a markdown inline-code span. */
export function codeSpan(value: string): string {
  return `\`${value.replaceAll('`', 'ˋ')}\``;
}
