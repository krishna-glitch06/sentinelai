/** Typed fetch wrapper around the SentinelAI FastAPI backend. */

import { buildQuery, extractErrorDetail } from '../lib/query';
import type {
  AlertBulkResult,
  AlertListOut,
  AlertOut,
  AlertStatus,
  BatchListOut,
  EventListOut,
  EventOut,
  HealthOut,
  IncidentDetailOut,
  IncidentListOut,
  IncidentStatus,
  IncidentSummary,
  IndicatorListOut,
  IngestFormat,
  IngestRequest,
  IngestResponse,
  IntelResearchResponse,
  InvestigationOut,
  MetaOut,
  MlInsights,
  ModelInfo,
  OverviewResponse,
  QueryValue,
  ReportOut,
  ReportSummary,
  ResearchHistoryOut,
  SampleListOut,
  SyncResult,
} from './types';

export const API_BASE: string = (import.meta.env.VITE_API_BASE ?? '/api/v1').replace(/\/+$/, '');

export class ApiError extends Error {
  readonly status: number;
  readonly payload: unknown;

  constructor(status: number, message: string, payload?: unknown) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.payload = payload;
  }
}

interface RequestOptions {
  method?: string;
  body?: unknown;
  signal?: AbortSignal;
}

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { method = 'GET', body, signal } = options;
  const headers: Record<string, string> = { Accept: 'application/json' };
  let payload: BodyInit | undefined;
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
    payload = JSON.stringify(body);
  }
  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, { method, headers, body: payload, signal });
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') throw error;
    throw new ApiError(0, 'Unable to reach the SentinelAI API. Is the backend running on port 8000?');
  }
  const text = await response.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
  }
  if (!response.ok) {
    const detail = extractErrorDetail(data) ?? (typeof data === 'string' && data.trim() ? data.trim() : null);
    throw new ApiError(response.status, detail ?? `Request failed with HTTP ${response.status}`, data);
  }
  return data as T;
}

export function isAbortError(error: unknown): boolean {
  return error instanceof DOMException && error.name === 'AbortError';
}

export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) return error.message;
  if (error instanceof Error) return error.message;
  return 'Unexpected error';
}

type Params = Record<string, QueryValue>;

export const api = {
  health: (signal?: AbortSignal) => request<HealthOut>('/health', { signal }),
  meta: (signal?: AbortSignal) => request<MetaOut>('/system/meta', { signal }),
  overview: (signal?: AbortSignal) => request<OverviewResponse>('/system/overview', { signal }),

  samples: (signal?: AbortSignal) => request<SampleListOut>('/ingest/samples', { signal }),
  ingest: (payload: IngestRequest, signal?: AbortSignal) =>
    request<IngestResponse>('/ingest', {
      method: 'POST',
      body: { ...payload, format: payload.format ?? 'auto', source: payload.source?.trim() || 'manual-upload' },
      signal,
    }),
  events: (params: Params = {}, signal?: AbortSignal) =>
    request<EventListOut>(`/ingest/events${buildQuery(params)}`, { signal }),
  event: (id: string, signal?: AbortSignal) => request<EventOut>(`/ingest/events/${encodeURIComponent(id)}`, { signal }),
  batches: (limit = 30, signal?: AbortSignal) =>
    request<BatchListOut>(`/ingest/batches${buildQuery({ limit })}`, { signal }),

  alerts: (params: Params = {}, signal?: AbortSignal) =>
    request<AlertListOut>(`/alerts${buildQuery(params)}`, { signal }),
  alert: (id: string, signal?: AbortSignal) => request<AlertOut>(`/alerts/${encodeURIComponent(id)}`, { signal }),
  updateAlert: (id: string, status: AlertStatus) =>
    request<AlertOut>(`/alerts/${encodeURIComponent(id)}`, { method: 'PATCH', body: { status } }),
  bulkUpdateAlerts: (ids: string[], status: AlertStatus) =>
    request<AlertBulkResult>('/alerts/bulk', { method: 'POST', body: { ids, status } }),

  incidents: (params: Params = {}, signal?: AbortSignal) =>
    request<IncidentListOut>(`/incidents${buildQuery(params)}`, { signal }),
  incident: (id: string, signal?: AbortSignal) =>
    request<IncidentDetailOut>(`/incidents/${encodeURIComponent(id)}`, { signal }),
  updateIncident: (id: string, status: IncidentStatus) =>
    request<IncidentSummary>(`/incidents/${encodeURIComponent(id)}`, { method: 'PATCH', body: { status } }),
  investigateIncident: (id: string, payload: { query?: string | null; use_llm?: boolean } = {}, signal?: AbortSignal) =>
    request<InvestigationOut>(`/incidents/${encodeURIComponent(id)}/investigate`, {
      method: 'POST',
      body: { query: payload.query?.trim() ? payload.query.trim() : null, use_llm: payload.use_llm ?? true },
      signal,
    }),
  incidentInvestigations: (id: string, signal?: AbortSignal) =>
    request<InvestigationOut[]>(`/incidents/${encodeURIComponent(id)}/investigations`, { signal }),
  generateReport: (id: string, payload: { use_llm?: boolean } = {}, signal?: AbortSignal) =>
    request<ReportOut>(`/incidents/${encodeURIComponent(id)}/report`, {
      method: 'POST',
      body: { use_llm: payload.use_llm ?? true },
      signal,
    }),
  incidentReports: (id: string, signal?: AbortSignal) =>
    request<ReportSummary[]>(`/incidents/${encodeURIComponent(id)}/reports`, { signal }),
  report: (id: string, signal?: AbortSignal) =>
    request<ReportOut>(`/reports/${encodeURIComponent(id)}`, { signal }),
  reportDownloadUrl: (id: string) => `${API_BASE}/reports/${encodeURIComponent(id)}/download`,

  indicators: (params: Params = {}, signal?: AbortSignal) =>
    request<IndicatorListOut>(`/intel/indicators${buildQuery(params)}`, { signal }),
  syncIndicators: () => request<SyncResult>('/intel/indicators/sync', { method: 'POST' }),
  research: (query: string, useLlm = true, signal?: AbortSignal) =>
    request<IntelResearchResponse>('/intel/research', {
      method: 'POST',
      body: { query: query.trim(), use_llm: useLlm },
      signal,
    }),
  researchHistory: (limit = 20, signal?: AbortSignal) =>
    request<ResearchHistoryOut>(`/intel/research/history${buildQuery({ limit })}`, { signal }),

  model: (signal?: AbortSignal) => request<ModelInfo>('/ml/model', { signal }),
  insights: (top = 5, signal?: AbortSignal) =>
    request<MlInsights>(`/ml/insights${buildQuery({ top })}`, { signal }),
};

export type IngestFormatOption = IngestFormat;
