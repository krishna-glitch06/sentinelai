/** Helpers for building API query strings and turning API errors into readable text. */

import type { QueryValue } from '../api/types';

/**
 * Build a query string from a params object. Empty values are skipped; booleans are
 * serialized as `true`/`false`; the returned string includes a leading `?` only when
 * at least one parameter is present.
 */
export function buildQuery(params: Record<string, QueryValue>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === '') continue;
    if (typeof value === 'boolean') {
      search.set(key, value ? 'true' : 'false');
    } else {
      search.set(key, String(value));
    }
  }
  const query = search.toString();
  return query ? `?${query}` : '';
}

interface ValidationIssue {
  loc?: (string | number)[];
  msg?: string;
  type?: string;
}

/**
 * Extract a human-readable message from a FastAPI error payload.
 * Handles `{detail: "..."}`, `{detail: [{loc, msg}, ...]}` and plain strings.
 */
export function extractErrorDetail(payload: unknown): string | null {
  if (typeof payload === 'string') {
    const trimmed = payload.trim();
    return trimmed || null;
  }
  if (Array.isArray(payload)) {
    const messages = payload.map(issueMessage).filter(Boolean);
    return messages.length ? messages.join('; ') : null;
  }
  if (payload && typeof payload === 'object') {
    const detail = (payload as { detail?: unknown }).detail;
    if (typeof detail === 'string') return detail.trim() || null;
    if (Array.isArray(detail)) {
      const messages = detail.map(issueMessage).filter(Boolean);
      return messages.length ? messages.join('; ') : null;
    }
    if (detail && typeof detail === 'object') return JSON.stringify(detail);
    const message = (payload as { message?: unknown }).message;
    if (typeof message === 'string') return message.trim() || null;
  }
  return null;
}

function issueMessage(issue: unknown): string {
  if (typeof issue === 'string') return issue;
  if (!issue || typeof issue !== 'object') return '';
  const typed = issue as ValidationIssue;
  const parts = typed.loc ?? [];
  // FastAPI prefixes request locations with "body"; the remaining path is the useful part.
  const location = (parts[0] === 'body' ? parts.slice(1) : parts).join('.');
  const message = typed.msg ?? '';
  if (location && message) return `${location}: ${message}`;
  return message || location;
}

/** Normalised parameters for a paginated list request. */
export interface PageParams {
  limit: number;
  offset: number;
}

export const DEFAULT_PAGE_SIZE = 25;

/** Clamp a page index (0-based) into a safe range for a given total. */
export function clampPage(page: number, total: number, pageSize: number): number {
  if (pageSize <= 0 || total <= 0) return 0;
  const lastPage = Math.max(0, Math.ceil(total / pageSize) - 1);
  return Math.min(Math.max(0, page), lastPage);
}
