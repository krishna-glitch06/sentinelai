import {
  ArrowRight,
  CheckCircle2,
  ChevronRight,
  Clock,
  Database,
  FileSearch,
  FileText,
  Layers,
  ListFilter,
  Play,
  RotateCcw,
  Search,
  Sparkles,
  Upload,
  X,
} from 'lucide-react';
import { useEffect, useRef, useState, type ChangeEvent } from 'react';
import { Link } from 'react-router-dom';
import { api, errorMessage } from '../api/client';
import type {
  AlertOut,
  BatchSummary,
  EventOut,
  IngestFormat,
  IngestResponse,
  SampleScenario,
} from '../api/types';
import { AlertDrawer } from '../components/AlertDrawer';
import { EventDrawer } from '../components/EventDrawer';
import {
  Badge,
  Card,
  CategoryBadge,
  Confidence,
  CopyButton,
  EmptyState,
  ErrorState,
  IncidentStatusBadge,
  Loading,
  Pagination,
  SeverityBadge,
  SourceBadge,
} from '../components/ui';
import { useToast } from '../components/Toast';
import { useAsync } from '../hooks/useAsync';
import { categoryMeta } from '../lib/constants';
import {
  formatCompactDateTime,
  formatCompactNumber,
  formatDateTime,
  formatNumber,
  formatPercent,
  formatRelative,
  formatScore,
  truncate,
} from '../lib/format';
import { useApp } from '../state/AppContext';

const FORMAT_OPTIONS: { value: IngestFormat; label: string }[] = [
  { value: 'auto', label: 'Auto-detect format' },
  { value: 'syslog', label: 'Syslog' },
  { value: 'json', label: 'JSON Lines' },
  { value: 'csv', label: 'CSV' },
  { value: 'zeek', label: 'Zeek conn.log' },
];

const SOURCE_TYPES = ['web', 'auth', 'network', 'firewall', 'syslog', 'zeek', 'generic', 'json'];
const PREDICTED_LABELS = [
  'port_scan',
  'web_attack',
  'brute_force',
  'privilege_escalation',
  'lateral_movement',
  'malware_beacon',
  'data_exfiltration',
];
const PAGE_SIZE = 15;

function shortBatch(id: string): string {
  return id.length > 14 ? `${id.slice(0, 11)}…` : id;
}

export function LogAnalyzer() {
  const toast = useToast();
  const { refreshOverview, refreshMeta } = useApp();

  const samples = useAsync<SampleScenario[]>((signal) => api.samples(signal).then((res) => res.items), []);
  const batches = useAsync<BatchSummary[]>((signal) => api.batches(20, signal).then((res) => res.items), []);

  const [selectedSampleId, setSelectedSampleId] = useState<string | null>(null);
  const [content, setContent] = useState('');
  const [format, setFormat] = useState<IngestFormat>('auto');
  const [source, setSource] = useState('manual-upload');
  const [result, setResult] = useState<IngestResponse | null>(null);
  const [ingesting, setIngesting] = useState(false);
  const [ingestError, setIngestError] = useState<string | null>(null);
  const [selectedAlert, setSelectedAlert] = useState<AlertOut | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<EventOut | null>(null);
  const fileInput = useRef<HTMLInputElement | null>(null);
  const explorerRef = useRef<HTMLDivElement | null>(null);
  const initialised = useRef(false);

  const [batchFilter, setBatchFilter] = useState('');
  const [sourceType, setSourceType] = useState('');
  const [predictedLabel, setPredictedLabel] = useState('');
  const [anomalyFilter, setAnomalyFilter] = useState<'all' | 'anomaly' | 'normal'>('all');
  const [searchInput, setSearchInput] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [page, setPage] = useState(0);

  const events = useAsync(
    (signal) =>
      api.events(
        {
          batch_id: batchFilter || undefined,
          source_type: sourceType || undefined,
          predicted_label: predictedLabel || undefined,
          is_anomaly: anomalyFilter === 'all' ? undefined : anomalyFilter === 'anomaly',
          q: debouncedSearch || undefined,
          limit: PAGE_SIZE,
          offset: page * PAGE_SIZE,
        },
        signal,
      ),
    [batchFilter, sourceType, predictedLabel, anomalyFilter, debouncedSearch, page],
  );

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedSearch(searchInput.trim());
      setPage(0);
    }, 320);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  const loadSample = (sample: SampleScenario) => {
    setSelectedSampleId(sample.id);
    setContent(sample.content);
    const nextFormat = (['syslog', 'json', 'csv', 'zeek'].includes(sample.format) ? sample.format : 'auto') as IngestFormat;
    setFormat(nextFormat);
    setSource(sample.source);
    setResult(null);
    setIngestError(null);
  };

  useEffect(() => {
    if (!initialised.current && samples.data && samples.data.length > 0) {
      initialised.current = true;
      loadSample(samples.data[0]);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [samples.data]);

  const selectedSample = samples.data?.find((sample) => sample.id === selectedSampleId) ?? null;
  const lineCount = content ? content.split(/\r?\n/).filter((line) => line.trim().length > 0).length : 0;
  const activeFilters = Boolean(batchFilter || sourceType || predictedLabel || anomalyFilter !== 'all' || debouncedSearch);

  const resetFilters = () => {
    setBatchFilter('');
    setSourceType('');
    setPredictedLabel('');
    setAnomalyFilter('all');
    setSearchInput('');
    setDebouncedSearch('');
    setPage(0);
  };

  const scrollToExplorer = () => {
    window.setTimeout(() => explorerRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 60);
  };

  const onFile = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;
    if (file.size > 2_000_000) {
      toast.error('File is larger than the 2 MB ingestion limit. Split it into batches.');
      return;
    }
    try {
      const text = await file.text();
      setContent(text);
      setSource(file.name.slice(0, 80) || 'file-upload');
      setFormat('auto');
      setSelectedSampleId(null);
      setResult(null);
      setIngestError(null);
      toast.success(`Loaded ${file.name} (${formatCompactNumber(text.length)} chars).`);
    } catch (cause) {
      toast.error(`Could not read file: ${errorMessage(cause)}`);
    }
  };

  const runIngest = async () => {
    if (!content.trim()) {
      toast.error('Add some log lines or choose a built-in scenario first.');
      return;
    }
    setIngesting(true);
    setIngestError(null);
    try {
      const response = await api.ingest({
        content,
        source: source.trim() || 'manual-upload',
        format,
      });
      setResult(response);
      setPage(0);
      batches.refresh();
      events.refresh();
      refreshOverview();
      refreshMeta();
      toast.success(
        `${response.stats.events_parsed} event(s) analysed · ${response.stats.alerts_created} alert(s) · ${response.stats.incidents_created + response.stats.incidents_updated} incident(s) touched.`,
      );
    } catch (cause) {
      const message = errorMessage(cause);
      setIngestError(message);
      toast.error(message);
    } finally {
      setIngesting(false);
    }
  };

  const clearAll = () => {
    setContent('');
    setSource('manual-upload');
    setFormat('auto');
    setSelectedSampleId(null);
    setResult(null);
    setIngestError(null);
  };

  const eventItems = events.data?.items ?? [];
  const totalEvents = events.data?.total ?? 0;
  const batchItems = batches.data ?? [];

  return (
    <div className="page-stack">
      <Card
        title="Scenario library"
        subtitle="Safe, synthetic telemetry using documentation IP ranges — pick one to load, edit and analyse"
        icon={Sparkles}
        actions={
          samples.loading ? (
            <span className="muted small">Loading scenarios…</span>
          ) : (
            <Badge color="#22d3ee" bg="rgba(34,211,238,.12)">
              {samples.data?.length ?? 0} built-in scenarios
            </Badge>
          )
        }
      >
        {samples.error && <ErrorState message={samples.error} onRetry={samples.refresh} />}
        <div className="sample-grid">
          {(samples.data ?? []).map((sample, index) => (
            <button
              key={sample.id}
              type="button"
              className={`sample-card ${selectedSampleId === sample.id ? 'selected' : ''}`}
              onClick={() => loadSample(sample)}
            >
              <div className="sample-card-top">
                <span className="sample-index">{String(index + 1).padStart(2, '0')}</span>
                <Badge>{sample.format.toUpperCase()}</Badge>
              </div>
              <h4>{sample.title}</h4>
              <p className="sample-subtitle">{sample.subtitle}</p>
              <span className="sample-hint">{sample.event_count_hint}</span>
            </button>
          ))}
        </div>
        {selectedSample && (
          <div className="sample-detail">
            <div className="sample-detail-copy">
              <p>{selectedSample.description}</p>
              <span className="muted small">Source label: {selectedSample.source}</span>
            </div>
            <ul className="sample-highlights">
              {selectedSample.highlights.map((highlight) => (
                <li key={highlight}>
                  <CheckCircle2 size={13} /> {highlight}
                </li>
              ))}
            </ul>
          </div>
        )}
      </Card>

      <div className="analyzer-grid">
        <Card
          title="Telemetry input"
          subtitle="Paste logs or flows below, import a file, or edit the loaded scenario"
          icon={FileText}
          actions={
            <div className="button-row">
              <input
                ref={fileInput}
                type="file"
                accept=".log,.txt,.json,.jsonl,.ndjson,.csv"
                className="visually-hidden"
                onChange={onFile}
                aria-label="Import log file"
              />
              <button type="button" className="btn btn-ghost btn-sm" onClick={() => fileInput.current?.click()}>
                <Upload size={14} /> Import file
              </button>
              <button type="button" className="btn btn-ghost btn-sm" onClick={clearAll} disabled={ingesting}>
                <RotateCcw size={14} /> Clear
              </button>
            </div>
          }
        >
          <div className="form-grid">
            <label className="field">
              <span>Format</span>
              <select value={format} onChange={(event) => setFormat(event.target.value as IngestFormat)} disabled={ingesting}>
                {FORMAT_OPTIONS.map((option) => (
                  <option key={option.value} value={option.value}>
                    {option.label}
                  </option>
                ))}
              </select>
            </label>
            <label className="field field-grow">
              <span>Source label</span>
              <input
                type="text"
                value={source}
                maxLength={80}
                onChange={(event) => setSource(event.target.value)}
                placeholder="e.g. edge-firewall, auth-cluster"
                disabled={ingesting}
              />
            </label>
          </div>
          <div className="editor-wrap">
            <textarea
              className="log-editor"
              value={content}
              onChange={(event) => {
                setContent(event.target.value);
                setSelectedSampleId(null);
              }}
              spellCheck={false}
              placeholder="Paste raw syslog, firewall logs, web access logs, JSON Lines, CSV flows or Zeek conn.log here…"
              aria-label="Telemetry content"
              rows={16}
            />
            <div className="editor-meta">
              <span>{formatNumber(content.length)} characters</span>
              <span>{formatNumber(lineCount)} non-empty lines</span>
              <span>Max 2,000,000 characters per batch</span>
            </div>
          </div>
          {ingestError && (
            <div className="inline-error" role="alert">
              {ingestError}
            </div>
          )}
          <div className="analyzer-actions">
            <button type="button" className="btn btn-primary" onClick={runIngest} disabled={ingesting || !content.trim()}>
              {ingesting ? (
                <>
                  <span className="btn-spinner" /> Analysing…
                </>
              ) : (
                <>
                  <Play size={15} /> Run detection pipeline
                </>
              )}
            </button>
            <span className="muted small">
              Parse → 17-feature enrichment → rule + ML + anomaly detection → threat intel → correlation
            </span>
          </div>
        </Card>

        <Card
          title="Detection summary"
          subtitle={result ? `Batch ${result.batch_id} · ${result.format.toUpperCase()}` : 'Results appear here after a run'}
          icon={Layers}
          className="result-card"
        >
          {!result && (
            <div className="result-placeholder">
              <span className="empty-icon">
                <FileSearch size={24} />
              </span>
              <h4>Ready when you are</h4>
              <p>
                Choose a scenario above and run the pipeline. You will see parsed events, ML classifications, anomaly
                flags, raised alerts and any incidents that were created or updated.
              </p>
              <div className="accepted-formats">
                {['Syslog', 'JSON Lines', 'CSV', 'Zeek conn.log'].map((item) => (
                  <Badge key={item}>{item}</Badge>
                ))}
              </div>
            </div>
          )}

          {result && (
            <div className="result-content">
              <div className="result-message">
                <p>{result.message}</p>
                <div className="chip-row">
                  <Badge color="#22d3ee" bg="rgba(34,211,238,.12)">
                    {result.format.toUpperCase()}
                  </Badge>
                  <span className="muted small">source: {result.source}</span>
                  <CopyButton value={result.batch_id} label="Batch ID" />
                </div>
              </div>

              <div className="mini-stats">
                <div className="mini-stat">
                  <span>Events parsed</span>
                  <strong>{formatNumber(result.stats.events_parsed)}</strong>
                  <small>{formatNumber(result.stats.lines_skipped)} line(s) skipped</small>
                </div>
                <div className="mini-stat">
                  <span>Alerts created</span>
                  <strong>{formatNumber(result.stats.alerts_created)}</strong>
                  <small>rule + ML + intel</small>
                </div>
                <div className="mini-stat">
                  <span>Anomalies</span>
                  <strong>{formatNumber(result.stats.anomalies_detected)}</strong>
                  <small>IsolationForest flags</small>
                </div>
                <div className="mini-stat">
                  <span>Incidents</span>
                  <strong>
                    {result.stats.incidents_created}
                    <em> new · </em>
                    {result.stats.incidents_updated}
                    <em> updated</em>
                  </strong>
                  <small>entity-correlated</small>
                </div>
              </div>

              {Object.keys(result.stats.by_category).length > 0 && (
                <div className="result-section">
                  <h4>Alerts by category</h4>
                  <div className="chip-row">
                    {Object.entries(result.stats.by_category).map(([category, count]) => (
                      <span className="count-chip" key={category}>
                        <CategoryBadge category={category} /> <strong>{count}</strong>
                      </span>
                    ))}
                  </div>
                </div>
              )}

              {result.alerts.length > 0 && (
                <div className="result-section">
                  <h4>Raised alerts</h4>
                  <ul className="result-alert-list">
                    {result.alerts.slice(0, 8).map((alert) => (
                      <li key={alert.id}>
                        <button type="button" className="result-alert" onClick={() => setSelectedAlert(alert)}>
                          <span className={`alert-sev-dot sev-${alert.severity}`} />
                          <span className="result-alert-main">
                            <span className="result-alert-title">{alert.title}</span>
                            <span className="result-alert-meta">
                              <SourceBadge source={alert.source} />
                              <CategoryBadge category={alert.category} />
                            </span>
                          </span>
                          <span className="result-alert-conf">{formatPercent(alert.confidence, 0)}</span>
                          <ChevronRight size={14} />
                        </button>
                      </li>
                    ))}
                  </ul>
                  {result.alerts.length > 8 && (
                    <p className="muted small">+{result.alerts.length - 8} more alert(s) — see the Alerts page.</p>
                  )}
                </div>
              )}

              {result.incidents.length > 0 && (
                <div className="result-section">
                  <h4>Correlated incidents</h4>
                  <ul className="result-incident-list">
                    {result.incidents.map((incident) => (
                      <li key={incident.id}>
                        <div className="result-incident-head">
                          <SeverityBadge severity={incident.severity} />
                          <IncidentStatusBadge status={incident.status} />
                          <span className="muted small">{incident.alert_count} alerts</span>
                        </div>
                        <Link to={`/incidents/${incident.id}`} className="result-incident-title">
                          {incident.title}
                        </Link>
                        <div className="result-incident-actions">
                          <Link to={`/incidents/${incident.id}`} className="text-link">
                            Open incident <ArrowRight size={12} />
                          </Link>
                          <Link to={`/agent?incident=${incident.id}`} className="text-link">
                            Investigate with agent <ArrowRight size={12} />
                          </Link>
                        </div>
                      </li>
                    ))}
                  </ul>
                </div>
              )}

              {result.alerts.length === 0 && result.incidents.length === 0 && (
                <div className="clean-result">
                  <CheckCircle2 size={18} />
                  <div>
                    <strong>No threats detected in this batch</strong>
                    <p>
                      {result.stats.events_parsed} event(s) were parsed and scored without raising an alert. Benign
                      activity is still retained in the event explorer below.
                    </p>
                  </div>
                </div>
              )}

              <button
                type="button"
                className="btn btn-ghost btn-sm result-explore"
                onClick={() => {
                  setBatchFilter(result.batch_id);
                  setPage(0);
                  scrollToExplorer();
                }}
              >
                <Database size={14} /> Explore {result.stats.events_parsed} event(s) from this batch
              </button>
            </div>
          )}
        </Card>
      </div>

      <div ref={explorerRef}>
        <Card
          title="Event explorer"
          subtitle="Every parsed event with engineered features, classifier prediction and anomaly score"
          icon={Database}
          actions={
            <div className="button-row">
              {events.loading && events.data && <span className="muted small">Updating…</span>}
              <button type="button" className="btn btn-ghost btn-sm" onClick={() => events.refresh()}>
                Refresh
              </button>
            </div>
          }
        >
          {batchItems.length > 0 && (
            <div className="batch-strip" aria-label="Ingested batches">
              <button
                type="button"
                className={`batch-chip ${batchFilter === '' ? 'active' : ''}`}
                onClick={() => {
                  setBatchFilter('');
                  setPage(0);
                }}
              >
                <span className="batch-chip-title">
                  <Layers size={13} /> All batches
                </span>
                <span className="batch-chip-meta">
                  {batchItems.reduce((sum, batch) => sum + batch.event_count, 0)} events · {batchItems.length} batches
                </span>
              </button>
              {batchItems.slice(0, 8).map((batch) => (
                <button
                  key={batch.batch_id}
                  type="button"
                  className={`batch-chip ${batchFilter === batch.batch_id ? 'active' : ''}`}
                  onClick={() => {
                    setBatchFilter(batch.batch_id);
                    setPage(0);
                  }}
                  title={batch.batch_id}
                >
                  <span className="batch-chip-title">
                    {shortBatch(batch.batch_id)} <Clock size={12} />
                  </span>
                  <span className="batch-chip-meta">
                    {batch.event_count} events · {batch.alerts} alerts · {batch.anomalies} anomalies
                  </span>
                  <span className="batch-chip-meta">
                    {formatRelative(batch.last_seen)}
                    {batch.incident_ids.length > 0 ? ` · ${batch.incident_ids.length} incident(s)` : ''}
                  </span>
                </button>
              ))}
            </div>
          )}

          <div className="filter-bar">
            <label className="search-box">
              <Search size={15} />
              <input
                type="search"
                value={searchInput}
                onChange={(event) => setSearchInput(event.target.value)}
                placeholder="Search message, host, user, IP, process…"
                aria-label="Search events"
              />
              {searchInput && (
                <button type="button" className="clear-input" onClick={() => setSearchInput('')} aria-label="Clear search">
                  <X size={13} />
                </button>
              )}
            </label>
            <label className="compact-field">
              <span>Source</span>
              <select
                value={sourceType}
                onChange={(event) => {
                  setSourceType(event.target.value);
                  setPage(0);
                }}
              >
                <option value="">All sources</option>
                {SOURCE_TYPES.map((type) => (
                  <option key={type} value={type}>
                    {type}
                  </option>
                ))}
              </select>
            </label>
            <label className="compact-field">
              <span>Predicted</span>
              <select
                value={predictedLabel}
                onChange={(event) => {
                  setPredictedLabel(event.target.value);
                  setPage(0);
                }}
              >
                <option value="">All classes</option>
                <option value="benign">Benign</option>
                {PREDICTED_LABELS.map((label) => (
                  <option key={label} value={label}>
                    {categoryMeta(label).label}
                  </option>
                ))}
              </select>
            </label>
            <label className="compact-field">
              <span>Anomaly</span>
              <select
                value={anomalyFilter}
                onChange={(event) => {
                  setAnomalyFilter(event.target.value as 'all' | 'anomaly' | 'normal');
                  setPage(0);
                }}
              >
                <option value="all">All events</option>
                <option value="anomaly">Flagged anomalies</option>
                <option value="normal">Within baseline</option>
              </select>
            </label>
            {activeFilters && (
              <button type="button" className="btn btn-ghost btn-sm" onClick={resetFilters}>
                <ListFilter size={14} /> Clear filters
              </button>
            )}
          </div>

          {events.error && <ErrorState message={events.error} onRetry={events.refresh} />}

          {!events.data && events.loading && <Loading label="Loading events…" />}

          {events.data && eventItems.length === 0 && (
            <EmptyState
              icon={FileSearch}
              title="No events match these filters"
              description={
                batchItems.length === 0
                  ? 'Run the detection pipeline above to ingest and score telemetry.'
                  : 'Try clearing or widening the explorer filters.'
              }
              action={
                activeFilters ? (
                  <button type="button" className="btn btn-ghost btn-sm" onClick={resetFilters}>
                    Clear filters
                  </button>
                ) : undefined
              }
            />
          )}

          {events.data && eventItems.length > 0 && (
            <>
              <div className={`table-wrap ${events.loading ? 'table-refreshing' : ''}`}>
                <table className="data-table event-table">
                  <thead>
                    <tr>
                      <th>Time (UTC)</th>
                      <th>Event</th>
                      <th>Network</th>
                      <th>Message</th>
                      <th>Classification</th>
                      <th>Anomaly</th>
                    </tr>
                  </thead>
                  <tbody>
                    {eventItems.map((event) => (
                      <tr
                        key={event.id}
                        className="clickable-row"
                        tabIndex={0}
                        onClick={() => setSelectedEvent(event)}
                        onKeyDown={(keyEvent) => {
                          if (keyEvent.key === 'Enter' || keyEvent.key === ' ') {
                            keyEvent.preventDefault();
                            setSelectedEvent(event);
                          }
                        }}
                      >
                        <td className="nowrap" title={formatDateTime(event.timestamp)}>
                          <span className="mono-small">{formatCompactDateTime(event.timestamp)}</span>
                          <span className="cell-sub">{event.source_type}</span>
                        </td>
                        <td>
                          <strong>{event.host ?? '—'}</strong>
                          <span className="cell-sub">
                            {event.user ?? event.process ?? event.action ?? '—'}
                          </span>
                        </td>
                        <td>
                          <span className="mono-small">
                            {event.source_ip ?? '—'}
                            {event.dest_ip ? ` → ${event.dest_ip}${event.dest_port ? `:${event.dest_port}` : ''}` : ''}
                          </span>
                          <span className="cell-sub">{event.protocol ?? ''}</span>
                        </td>
                        <td className="message-cell">
                          <span title={event.message}>{truncate(event.message, 84)}</span>
                        </td>
                        <td>
                          {event.predicted_label === 'benign' ? (
                            <span className="muted">Benign</span>
                          ) : (
                            <Badge color={categoryMeta(event.predicted_label).color} bg={`${categoryMeta(event.predicted_label).color}1f`}>
                              {categoryMeta(event.predicted_label).short}
                            </Badge>
                          )}
                          <div className="cell-confidence">
                            <Confidence value={event.classifier_confidence} />
                          </div>
                        </td>
                        <td>
                          {event.is_anomaly ? (
                            <Badge color="#fb7185" bg="rgba(251,113,133,.14)">
                              {formatScore(event.anomaly_score)}
                            </Badge>
                          ) : (
                            <span className="muted mono-small">{formatScore(event.anomaly_score)}</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <Pagination page={page} pageSize={PAGE_SIZE} total={totalEvents} onPage={setPage} />
            </>
          )}
        </Card>
      </div>

      <AlertDrawer
        alert={selectedAlert}
        onClose={() => setSelectedAlert(null)}
        onUpdated={(updated) => {
          setSelectedAlert(updated);
          setResult((current) =>
            current ? { ...current, alerts: current.alerts.map((item) => (item.id === updated.id ? updated : item)) } : current,
          );
          events.refresh();
          batches.refresh();
          refreshOverview();
        }}
      />
      <EventDrawer event={selectedEvent} onClose={() => setSelectedEvent(null)} />
    </div>
  );
}
