import {
  ArrowRight,
  BellRing,
  Bot,
  Clock,
  FileText,
  ListFilter,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Target,
  X,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../api/client';
import {
  Badge,
  Card,
  Confidence,
  EmptyState,
  ErrorState,
  IncidentStatusBadge,
  Loading,
  Meter,
  Pagination,
  SeverityBadge,
} from '../components/ui';
import { useAsync } from '../hooks/useAsync';
import { summariseList } from '../lib/analytics';
import { categoryMeta } from '../lib/constants';
import { formatDateTime, formatPercent, formatRelative } from '../lib/format';
import { useApp } from '../state/AppContext';

const PAGE_SIZE = 12;

export function Incidents() {
  const { overview, refreshOverview } = useApp();
  const [severity, setSeverity] = useState('');
  const [status, setStatus] = useState('');
  const [searchInput, setSearchInput] = useState('');
  const [q, setQ] = useState('');
  const [page, setPage] = useState(0);

  const incidents = useAsync(
    (signal) =>
      api.incidents(
        {
          severity: severity || undefined,
          status: status || undefined,
          q: q || undefined,
          limit: PAGE_SIZE,
          offset: page * PAGE_SIZE,
        },
        signal,
      ),
    [severity, status, q, page],
  );

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setQ(searchInput.trim());
      setPage(0);
    }, 320);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  const items = incidents.data?.items ?? [];
  const total = incidents.data?.total ?? 0;
  const activeFilters = Boolean(severity || status || q);

  const clearFilters = () => {
    setSeverity('');
    setStatus('');
    setSearchInput('');
    setQ('');
    setPage(0);
  };

  return (
    <div className="page-stack">
      <div className="stat-strip">
        <div className="strip-item">
          <span className="strip-label">Total incidents</span>
          <strong>{overview?.incidents.total ?? '—'}</strong>
        </div>
        <div className="strip-item">
          <span className="strip-label">Active</span>
          <strong>{overview?.incidents.active ?? '—'}</strong>
        </div>
        <div className="strip-item">
          <span className="strip-label">Critical</span>
          <strong>{(overview?.incidents.by_severity.critical ?? 0) || 0}</strong>
        </div>
        <div className="strip-item">
          <span className="strip-label">Investigating</span>
          <strong>{overview?.incidents.by_status.investigating ?? 0}</strong>
        </div>
        <div className="strip-item">
          <span className="strip-label">Resolved / contained</span>
          <strong>{(overview?.incidents.by_status.resolved ?? 0) + (overview?.incidents.by_status.contained ?? 0)}</strong>
        </div>
      </div>

      <Card
        title="Correlated incidents"
        subtitle="Alerts sharing entities are linked into incidents; multi-stage or critical activity becomes an attack chain"
        icon={ShieldAlert}
        actions={
          <div className="button-row">
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => {
                incidents.refresh();
                refreshOverview();
              }}
            >
              <RefreshCw size={14} className={incidents.loading ? 'spin' : ''} /> Refresh
            </button>
            <Link to="/agent" className="btn btn-primary btn-sm">
              <Bot size={14} /> SOC agent
            </Link>
          </div>
        }
      >
        <div className="filter-bar">
          <label className="search-box">
            <Search size={15} />
            <input
              type="search"
              value={searchInput}
              onChange={(event) => setSearchInput(event.target.value)}
              placeholder="Search incident title or summary…"
              aria-label="Search incidents"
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
              {['open', 'investigating', 'contained', 'resolved'].map((value) => (
                <option key={value} value={value}>
                  {value[0].toUpperCase() + value.slice(1)}
                </option>
              ))}
            </select>
          </label>
          {activeFilters && (
            <button type="button" className="btn btn-ghost btn-sm" onClick={clearFilters}>
              <ListFilter size={14} /> Clear filters
            </button>
          )}
        </div>

        {incidents.error && <ErrorState message={incidents.error} onRetry={incidents.refresh} />}
        {!incidents.data && incidents.loading && <Loading label="Loading incidents…" />}

        {incidents.data && items.length === 0 && (
          <EmptyState
            icon={ShieldCheck}
            title={activeFilters ? 'No incidents match these filters' : 'No incidents yet'}
            description={
              activeFilters
                ? 'Try clearing filters or searching for a different term.'
                : 'Ingest telemetry in the Log Analyzer. Correlated alerts with shared entities or critical detections will form incidents here.'
            }
            action={
              activeFilters ? (
                <button type="button" className="btn btn-ghost btn-sm" onClick={clearFilters}>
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

        {items.length > 0 && (
          <div className={`incident-cards ${incidents.loading ? 'table-refreshing' : ''}`}>
            {items.map((incident) => (
              <article key={incident.id} className={`incident-card sev-border-${incident.severity}`}>
                <div className="incident-card-head">
                  <div className="chip-row">
                    <SeverityBadge severity={incident.severity} />
                    <IncidentStatusBadge status={incident.status} />
                    <Badge>{incident.categories.length} stages</Badge>
                    <Badge>
                      {incident.alert_count} alert{incident.alert_count === 1 ? '' : 's'}
                    </Badge>
                  </div>
                  <span className="muted small" title={formatDateTime(incident.last_seen)}>
                    <Clock size={12} /> {formatRelative(incident.last_seen)}
                  </span>
                </div>

                <Link to={`/incidents/${incident.id}`} className="incident-card-title">
                  {incident.title}
                </Link>
                <p className="incident-card-summary">{incident.summary}</p>

                <div className="chain-strip" aria-label="Attack stages">
                  {incident.categories.map((category, index) => {
                    const meta = categoryMeta(category);
                    return (
                      <span className="chain-step" key={`${incident.id}-${category}`}>
                        <span className="chain-dot" style={{ background: meta.color }} />
                        <span>{meta.short}</span>
                        {index < incident.categories.length - 1 && <ArrowRight size={12} className="chain-arrow" />}
                      </span>
                    );
                  })}
                </div>

                <div className="incident-card-grid">
                  <div className="incident-fact">
                    <span className="fact-label">Confidence</span>
                    <Confidence value={incident.confidence} />
                  </div>
                  <div className="incident-fact">
                    <span className="fact-label">Affected hosts</span>
                    <span>{summariseList(incident.affected_assets.hosts, 2)}</span>
                  </div>
                  <div className="incident-fact">
                    <span className="fact-label">Accounts</span>
                    <span>{summariseList(incident.affected_assets.users, 2)}</span>
                  </div>
                  <div className="incident-fact">
                    <span className="fact-label">MITRE techniques</span>
                    <span className="chip-row tight">
                      {incident.mitre_techniques.slice(0, 4).map((technique) => (
                        <span className="technique-chip" key={technique.technique_id} title={technique.technique_name}>
                          {technique.technique_id}
                        </span>
                      ))}
                      {incident.mitre_techniques.length === 0 && <span className="muted">—</span>}
                      {incident.mitre_techniques.length > 4 && (
                        <span className="muted small">+{incident.mitre_techniques.length - 4}</span>
                      )}
                    </span>
                  </div>
                </div>

                {incident.iocs.length > 0 && (
                  <div className="ioc-row">
                    <span className="fact-label">Indicators</span>
                    {incident.iocs.slice(0, 4).map((ioc) => (
                      <span
                        key={`${ioc.type}-${ioc.value}`}
                        className={`mono-chip ${ioc.malicious ? 'malicious' : ''}`}
                        title={`${ioc.type} · ${ioc.source}${ioc.malicious ? ' · known malicious' : ''}`}
                      >
                        {ioc.value}
                      </span>
                    ))}
                    {incident.iocs.length > 4 && <span className="muted small">+{incident.iocs.length - 4}</span>}
                  </div>
                )}

                <div className="incident-card-foot">
                  <div className="incident-foot-meta">
                    <Target size={13} /> {formatPercent(incident.confidence, 0)} confidence · first seen{' '}
                    {formatDateTime(incident.first_seen)}
                  </div>
                  <div className="button-row">
                    <Link to={`/alerts?incident_id=${incident.id}`} className="btn btn-ghost btn-sm">
                      <BellRing size={14} /> Alerts
                    </Link>
                    <Link to={`/incidents/${incident.id}?tab=reports`} className="btn btn-ghost btn-sm">
                      <FileText size={14} /> Reports
                    </Link>
                    <Link to={`/agent?incident=${incident.id}`} className="btn btn-ghost btn-sm">
                      <Bot size={14} /> Investigate
                    </Link>
                    <Link to={`/incidents/${incident.id}`} className="btn btn-primary btn-sm">
                      Open case <ArrowRight size={14} />
                    </Link>
                  </div>
                </div>
              </article>
            ))}
          </div>
        )}

        {incidents.data && total > PAGE_SIZE && (
          <Pagination page={page} pageSize={PAGE_SIZE} total={total} onPage={setPage} />
        )}

        {items.length > 0 && (
          <div className="incident-scale">
            <span className="muted small">Incident severity scale</span>
            <div className="scale-row">
              {['critical', 'high', 'medium', 'low'].map((value) => (
                <span key={value} className="scale-item">
                  <Meter value={{ critical: 1, high: 0.75, medium: 0.5, low: 0.25 }[value] ?? 0.25} height={4} />
                  {value}
                </span>
              ))}
            </div>
          </div>
        )}
      </Card>
    </div>
  );
}
