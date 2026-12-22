import {
  BellRing,
  CheckCircle2,
  Crosshair,
  Download,
  ListFilter,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldX,
  X,
} from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { api, errorMessage } from '../api/client';
import type { AlertOut, AlertStatus } from '../api/types';
import { AlertDrawer } from '../components/AlertDrawer';
import { useToast } from '../components/Toast';
import {
  AlertStatusBadge,
  Badge,
  Card,
  CategoryBadge,
  Confidence,
  EmptyState,
  ErrorState,
  Loading,
  Pagination,
  SeverityBadge,
  SourceBadge,
} from '../components/ui';
import { useAsync } from '../hooks/useAsync';
import { alertEntityList, primaryEntity, toCsv } from '../lib/analytics';
import { ALERT_STATUSES, ALERT_STATUS_META, CATEGORY_META, SOURCES_ORDER } from '../lib/constants';
import { formatCompactDateTime, formatDateTime, formatRelative } from '../lib/format';
import { useApp } from '../state/AppContext';

const PAGE_SIZE = 15;

const BULK_ACTIONS: { status: AlertStatus; label: string; icon: typeof CheckCircle2 }[] = [
  { status: 'acknowledged', label: 'Acknowledge', icon: Crosshair },
  { status: 'resolved', label: 'Resolve', icon: CheckCircle2 },
  { status: 'false_positive', label: 'False positive', icon: ShieldX },
];

export function Alerts() {
  const toast = useToast();
  const navigate = useNavigate();
  const { refreshOverview } = useApp();
  const [searchParams] = useSearchParams();

  const [severity, setSeverity] = useState(searchParams.get('severity') ?? '');
  const [status, setStatus] = useState(searchParams.get('status') ?? '');
  const [category, setCategory] = useState(searchParams.get('category') ?? '');
  const [source, setSource] = useState(searchParams.get('source') ?? '');
  const [incidentId, setIncidentId] = useState(searchParams.get('incident_id') ?? '');
  const [searchInput, setSearchInput] = useState(searchParams.get('q') ?? '');
  const [q, setQ] = useState(searchParams.get('q') ?? '');
  const [page, setPage] = useState(0);

  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [bulkBusy, setBulkBusy] = useState<AlertStatus | null>(null);
  const [selectedAlert, setSelectedAlert] = useState<AlertOut | null>(null);

  const alerts = useAsync(
    (signal) =>
      api.alerts(
        {
          severity: severity || undefined,
          status: status || undefined,
          category: category || undefined,
          source: source || undefined,
          incident_id: incidentId || undefined,
          q: q || undefined,
          limit: PAGE_SIZE,
          offset: page * PAGE_SIZE,
        },
        signal,
      ),
    [severity, status, category, source, incidentId, q, page],
  );

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setQ(searchInput.trim());
      setPage(0);
    }, 320);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  useEffect(() => {
    setSelectedIds(new Set());
  }, [alerts.data]);

  const items = alerts.data?.items ?? [];
  const total = alerts.data?.total ?? 0;
  const activeFilters = Boolean(severity || status || category || source || incidentId || q);
  const pageIds = items.map((item) => item.id);
  const allSelected = pageIds.length > 0 && pageIds.every((id) => selectedIds.has(id));
  const someSelected = selectedIds.size > 0 && !allSelected;

  const categoryOptions = useMemo(
    () => Object.entries(CATEGORY_META).filter(([key]) => key !== 'benign'),
    [],
  );

  const resetFilters = () => {
    setSeverity('');
    setStatus('');
    setCategory('');
    setSource('');
    setIncidentId('');
    setSearchInput('');
    setQ('');
    setPage(0);
  };

  const toggleSelect = (id: string) => {
    setSelectedIds((current) => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleAll = () => {
    setSelectedIds((current) => {
      if (pageIds.every((id) => current.has(id))) {
        const next = new Set(current);
        pageIds.forEach((id) => next.delete(id));
        return next;
      }
      return new Set([...current, ...pageIds]);
    });
  };

  const runBulk = async (nextStatus: AlertStatus) => {
    if (selectedIds.size === 0) return;
    setBulkBusy(nextStatus);
    try {
      const result = await api.bulkUpdateAlerts([...selectedIds], nextStatus);
      toast.success(
        `${result.updated} alert(s) marked ${ALERT_STATUS_META[nextStatus].label.toLowerCase()}.`,
      );
      setSelectedIds(new Set());
      alerts.refresh();
      refreshOverview();
    } catch (cause) {
      toast.error(errorMessage(cause));
    } finally {
      setBulkBusy(null);
    }
  };

  const exportCsv = () => {
    if (items.length === 0) {
      toast.push('Nothing to export on this page.', 'info');
      return;
    }
    const rows: (string | number | null)[][] = [
      ['id', 'severity', 'status', 'category', 'source', 'confidence', 'title', 'entities', 'incident_id', 'created_at'],
      ...items.map((alert) => [
        alert.id,
        alert.severity,
        alert.status,
        alert.category,
        alert.source,
        alert.confidence,
        alert.title,
        alertEntityList(alert)
          .map((entity) => entity.value)
          .join('; '),
        alert.incident_id ?? '',
        alert.created_at,
      ]),
    ];
    const blob = new Blob([toCsv(rows)], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `sentinelai-alerts-page-${page + 1}.csv`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
    toast.success(`Exported ${items.length} alert(s) to CSV.`);
  };

  return (
    <div className="page-stack">
      <Card
        title="Alert triage queue"
        subtitle={
          activeFilters
            ? `${total} alert(s) match the current filters`
            : 'Every detection from rules, ML classifiers, anomaly detection and threat intelligence'
        }
        icon={BellRing}
        actions={
          <div className="button-row">
            <button type="button" className="btn btn-ghost btn-sm" onClick={exportCsv} disabled={items.length === 0}>
              <Download size={14} /> Export CSV
            </button>
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => alerts.refresh()}>
              <RefreshCw size={14} className={alerts.loading ? 'spin' : ''} /> Refresh
            </button>
          </div>
        }
      >
        {incidentId && (
          <div className="context-banner">
            <ShieldAlert size={15} />
            <span>
              Filtered to alerts correlated into incident <code>{incidentId}</code>
            </span>
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => {
                setIncidentId('');
                setPage(0);
              }}
            >
              <X size={13} /> Clear incident filter
            </button>
          </div>
        )}

        <div className="filter-bar">
          <label className="search-box">
            <Search size={15} />
            <input
              type="search"
              value={searchInput}
              onChange={(event) => setSearchInput(event.target.value)}
              placeholder="Search title, description, evidence…"
              aria-label="Search alerts"
            />
            {searchInput && (
              <button type="button" className="clear-input" onClick={() => setSearchInput('')} aria-label="Clear search">
                <X size={13} />
              </button>
            )}
          </label>
          <label className="compact-field">
            <span>Severity</span>
            <select
              value={severity}
              onChange={(event) => {
                setSeverity(event.target.value);
                setPage(0);
              }}
            >
              <option value="">All severities</option>
              {['critical', 'high', 'medium', 'low'].map((value) => (
                <option key={value} value={value}>
                  {value[0].toUpperCase() + value.slice(1)}
                </option>
              ))}
            </select>
          </label>
          <label className="compact-field">
            <span>Status</span>
            <select
              value={status}
              onChange={(event) => {
                setStatus(event.target.value);
                setPage(0);
              }}
            >
              <option value="">All statuses</option>
              {ALERT_STATUSES.map((value) => (
                <option key={value} value={value}>
                  {ALERT_STATUS_META[value].label}
                </option>
              ))}
            </select>
          </label>
          <label className="compact-field">
            <span>Category</span>
            <select
              value={category}
              onChange={(event) => {
                setCategory(event.target.value);
                setPage(0);
              }}
            >
              <option value="">All categories</option>
              {categoryOptions.map(([key, meta]) => (
                <option key={key} value={key}>
                  {meta.label}
                </option>
              ))}
            </select>
          </label>
          <label className="compact-field">
            <span>Source</span>
            <select
              value={source}
              onChange={(event) => {
                setSource(event.target.value);
                setPage(0);
              }}
            >
              <option value="">All sources</option>
              {SOURCES_ORDER.map((value) => (
                <option key={value} value={value}>
                  {value.replaceAll('_', ' ')}
                </option>
              ))}
            </select>
          </label>
          {activeFilters && (
            <button type="button" className="btn btn-ghost btn-sm" onClick={resetFilters}>
              <ListFilter size={14} /> Clear filters
            </button>
          )}
        </div>

        {selectedIds.size > 0 && (
          <div className="bulk-bar">
            <span>
              <strong>{selectedIds.size}</strong> alert(s) selected
            </span>
            <div className="button-row">
              {BULK_ACTIONS.map((action) => {
                const Icon = action.icon;
                return (
                  <button
                    key={action.status}
                    type="button"
                    className="btn btn-ghost btn-sm"
                    disabled={bulkBusy !== null}
                    onClick={() => runBulk(action.status)}
                  >
                    <Icon size={14} /> {bulkBusy === action.status ? 'Updating…' : action.label}
                  </button>
                );
              })}
              <button type="button" className="btn btn-ghost btn-sm" onClick={() => setSelectedIds(new Set())} disabled={bulkBusy !== null}>
                <X size={14} /> Clear selection
              </button>
            </div>
          </div>
        )}

        {alerts.error && <ErrorState message={alerts.error} onRetry={alerts.refresh} />}
        {!alerts.data && alerts.loading && <Loading label="Loading alerts…" />}

        {alerts.data && items.length === 0 && (
          <EmptyState
            icon={BellRing}
            title="No alerts match these filters"
            description={
              activeFilters
                ? 'Clear one or more filters to widen the triage queue.'
                : 'Alerts will appear here after telemetry is ingested and the detection pipeline runs.'
            }
            action={
              activeFilters ? (
                <button type="button" className="btn btn-ghost btn-sm" onClick={resetFilters}>
                  Clear filters
                </button>
              ) : (
                <Link to="/analyze" className="btn btn-primary btn-sm">
                  Analyze telemetry
                </Link>
              )
            }
          />
        )}

        {alerts.data && items.length > 0 && (
          <>
            <div className={`table-wrap ${alerts.loading ? 'table-refreshing' : ''}`}>
              <table className="data-table alert-table">
                <thead>
                  <tr>
                    <th className="checkbox-cell">
                      <input
                        type="checkbox"
                        checked={allSelected}
                        ref={(input) => {
                          if (input) input.indeterminate = someSelected;
                        }}
                        onChange={toggleAll}
                        aria-label="Select all alerts on this page"
                      />
                    </th>
                    <th>Severity</th>
                    <th>Alert</th>
                    <th>Category</th>
                    <th>Source</th>
                    <th>Entities</th>
                    <th>Confidence</th>
                    <th>Status</th>
                    <th>Detected</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((alert) => (
                    <tr
                      key={alert.id}
                      className={`clickable-row ${selectedIds.has(alert.id) ? 'selected-row' : ''}`}
                      onClick={() => setSelectedAlert(alert)}
                      tabIndex={0}
                      onKeyDown={(event) => {
                        if (event.key === 'Enter') setSelectedAlert(alert);
                      }}
                    >
                      <td className="checkbox-cell" onClick={(event) => event.stopPropagation()}>
                        <input
                          type="checkbox"
                          checked={selectedIds.has(alert.id)}
                          onChange={() => toggleSelect(alert.id)}
                          aria-label={`Select ${alert.title}`}
                        />
                      </td>
                      <td>
                        <SeverityBadge severity={alert.severity} />
                      </td>
                      <td className="alert-title-cell">
                        <strong>{alert.title}</strong>
                        <span className="cell-sub clamp-2">{alert.description}</span>
                        {alert.incident_id && (
                          <Link
                            to={`/incidents/${alert.incident_id}`}
                            className="incident-ref"
                            onClick={(event) => event.stopPropagation()}
                          >
                            <ShieldAlert size={12} /> correlated incident
                          </Link>
                        )}
                      </td>
                      <td>
                        <CategoryBadge category={alert.category} />
                      </td>
                      <td>
                        <SourceBadge source={alert.source} />
                      </td>
                      <td>
                        <span className="mono-small">{primaryEntity(alert)}</span>
                        {alert.entities?.hosts?.[0] && <span className="cell-sub">host: {alert.entities.hosts[0]}</span>}
                      </td>
                      <td>
                        <Confidence value={alert.confidence} />
                      </td>
                      <td>
                        <AlertStatusBadge status={alert.status} />
                      </td>
                      <td className="nowrap" title={formatDateTime(alert.created_at)}>
                        <span className="mono-small">{formatCompactDateTime(alert.created_at)}</span>
                        <span className="cell-sub">{formatRelative(alert.created_at)}</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="table-foot">
              <Pagination page={page} pageSize={PAGE_SIZE} total={total} onPage={setPage} />
              {someSelected && (
                <Badge color="#22d3ee" bg="rgba(34,211,238,.12)">
                  {someSelected ? `${selectedIds.size} selected` : ''}
                </Badge>
              )}
            </div>
          </>
        )}

        <p className="table-hint">
          Tip: open any alert for its full explanation, evidence and triage actions. Marking a false positive detaches
          it and recalculates the incident.
        </p>
      </Card>

      <AlertDrawer
        alert={selectedAlert}
        onClose={() => setSelectedAlert(null)}
        onUpdated={(updated) => {
          setSelectedAlert(updated);
          alerts.refresh();
          refreshOverview();
        }}
        onOpenIncident={(id) => {
          setSelectedAlert(null);
          navigate(`/incidents/${id}`);
        }}
      />
    </div>
  );
}
