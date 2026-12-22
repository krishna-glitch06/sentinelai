import {
  ArrowLeft,
  ArrowRight,
  BellRing,
  Bot,
  Clock,
  Download,
  Eye,
  FileText,
  GitBranch,
  Globe2,
  Layers,
  Network,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  Target,
} from 'lucide-react';
import { useCallback, useState, type CSSProperties } from 'react';
import { Link, useParams, useSearchParams } from 'react-router-dom';
import { api, errorMessage } from '../api/client';
import type {
  AlertOut,
  IncidentDetailOut,
  IncidentStatus,
  InvestigationSummary,
  ReportOut,
  ReportSummary,
} from '../api/types';
import { AlertDrawer } from '../components/AlertDrawer';
import { KnowledgeGraph } from '../components/KnowledgeGraph';
import { useToast } from '../components/Toast';
import {
  AlertStatusBadge,
  Badge,
  Card,
  CategoryBadge,
  Confidence,
  CopyButton,
  EmptyState,
  ErrorState,
  IncidentStatusBadge,
  JsonBlock,
  KeyValue,
  Loading,
  Markdown,
  Meter,
  Modal,
  SeverityBadge,
  SourceBadge,
  Tabs,
  Toggle,
} from '../components/ui';
import { useAsync } from '../hooks/useAsync';
import { confidenceColor } from '../lib/analytics';
import { categoryMeta } from '../lib/constants';
import {
  formatCompactDateTime,
  formatDateTime,
  formatDateTimeShort,
  formatDuration,
  formatPercent,
  formatRelative,
  truncate,
} from '../lib/format';
import { useApp } from '../state/AppContext';

type TabId = 'overview' | 'chain' | 'alerts' | 'graph' | 'reports';

const TABS: TabId[] = ['overview', 'chain', 'alerts', 'graph', 'reports'];

interface ReportViewState {
  summary: ReportSummary;
  report: ReportOut | null;
  loading: boolean;
  error: string | null;
}

function asTab(value: string | null): TabId {
  return value && (TABS as string[]).includes(value) ? (value as TabId) : 'overview';
}

export function IncidentDetail() {
  const { incidentId = '' } = useParams();
  const [searchParams, setSearchParams] = useSearchParams();
  const toast = useToast();
  const { refreshOverview } = useApp();
  const [selectedAlert, setSelectedAlert] = useState<AlertOut | null>(null);
  const [updatingStatus, setUpdatingStatus] = useState(false);
  const [generating, setGenerating] = useState(false);
  const [useLlmReport, setUseLlmReport] = useState(true);
  const [reportView, setReportView] = useState<ReportViewState | null>(null);

  const incident = useAsync<IncidentDetailOut>(
    (signal) => api.incident(incidentId, signal),
    [incidentId],
    { enabled: Boolean(incidentId) },
  );

  const tab = asTab(searchParams.get('tab'));

  const setTab = (next: TabId) => {
    const params = new URLSearchParams(searchParams);
    if (next === 'overview') params.delete('tab');
    else params.set('tab', next);
    setSearchParams(params, { replace: true });
  };

  const closeReport = useCallback(() => setReportView(null), []);
  const closeAlert = useCallback(() => setSelectedAlert(null), []);

  if (incident.error && !incident.data) {
    return (
      <div className="page-stack">
        <Link to="/incidents" className="back-link">
          <ArrowLeft size={15} /> Back to incidents
        </Link>
        <ErrorState message={incident.error} onRetry={incident.refresh} />
      </div>
    );
  }

  if (!incident.data) {
    return <Loading label="Loading incident dossier…" />;
  }

  const data = incident.data;
  const latestInvestigation: InvestigationSummary | undefined = data.investigations[0];
  const latestReport: ReportSummary | undefined = data.reports[0];
  const alertCount = data.alerts.length;
  const stageCount = data.attack_chain.length;
  const iocMatches = data.iocs.filter((ioc) => ioc.malicious).length;

  const updateStatus = async (status: IncidentStatus) => {
    setUpdatingStatus(true);
    try {
      const updated = await api.updateIncident(data.id, status);
      incident.setData((current) => (current ? { ...current, ...updated } : current));
      toast.success(`Incident marked ${status}.`);
      refreshOverview();
    } catch (cause) {
      toast.error(errorMessage(cause));
    } finally {
      setUpdatingStatus(false);
    }
  };

  const generateReport = async (llm: boolean) => {
    setGenerating(true);
    try {
      const report = await api.generateReport(data.id, { use_llm: llm });
      toast.success(`Report generated (${report.generated_by === 'template+llm' ? 'template + LLM brief' : 'deterministic template'}).`);
      setReportView({ summary: report, report, loading: false, error: null });
      incident.refresh();
      refreshOverview();
    } catch (cause) {
      toast.error(errorMessage(cause));
    } finally {
      setGenerating(false);
    }
  };

  const viewReport = async (summary: ReportSummary) => {
    setReportView({ summary, report: null, loading: true, error: null });
    try {
      const report = await api.report(summary.id);
      setReportView({ summary, report, loading: false, error: null });
    } catch (cause) {
      setReportView({ summary, report: null, loading: false, error: errorMessage(cause) });
    }
  };

  const tabs = [
    { id: 'overview' as TabId, label: 'Overview' },
    { id: 'chain' as TabId, label: 'Attack chain', count: stageCount },
    { id: 'alerts' as TabId, label: 'Linked alerts', count: alertCount },
    { id: 'graph' as TabId, label: 'Entity graph', count: data.graph.nodes.length },
    { id: 'reports' as TabId, label: 'Investigations & reports', count: data.investigations.length + data.reports.length },
  ];

  return (
    <div className="page-stack">
      <div className="case-topline">
        <Link to="/incidents" className="back-link">
          <ArrowLeft size={15} /> Back to incidents
        </Link>
        <div className="button-row">
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => incident.refresh()}>
            <RefreshCw size={14} className={incident.loading ? 'spin' : ''} /> Refresh case
          </button>
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => generateReport(useLlmReport)} disabled={generating}>
            <FileText size={14} /> {generating ? 'Generating…' : 'Generate report'}
          </button>
          <Link to={`/agent?incident=${data.id}`} className="btn btn-primary btn-sm">
            <Bot size={14} /> Investigate with agent
          </Link>
        </div>
      </div>

      <section className={`case-header sev-${data.severity}`}>
        <div className="case-header-main">
          <div className="chip-row">
            <SeverityBadge severity={data.severity} />
            <IncidentStatusBadge status={data.status} />
            <span className="muted small">Incident</span>
            <code className="mono-id">{data.id}</code>
            <CopyButton value={data.id} label="ID" />
          </div>
          <h2>{data.title}</h2>
          <p className="case-summary">{data.summary}</p>
          <div className="chain-strip">
            {data.categories.map((category) => {
              const meta = categoryMeta(category);
              return (
                <span className="chain-step" key={category}>
                  <span className="chain-dot" style={{ background: meta.color }} />
                  <span>{meta.short}</span>
                </span>
              );
            })}
          </div>
        </div>
        <div className="case-header-side">
          <label className="field">
            <span>Case status</span>
            <select
              value={data.status}
              disabled={updatingStatus}
              onChange={(event) => updateStatus(event.target.value as IncidentStatus)}
            >
              <option value="open">Open</option>
              <option value="investigating">Investigating</option>
              <option value="contained">Contained</option>
              <option value="resolved">Resolved</option>
            </select>
          </label>
          <div className="case-side-facts">
            <span>
              <Clock size={13} /> First seen {formatDateTime(data.first_seen)}
            </span>
            <span>
              <Clock size={13} /> Last seen {formatDateTime(data.last_seen)}
            </span>
            <span>
              <Target size={13} /> Auto-updated {formatRelative(data.updated_at)}
            </span>
          </div>
        </div>
      </section>

      <div className="case-stats">
        <div className="case-stat">
          <span>Confidence</span>
          <strong>{formatPercent(data.confidence, 0)}</strong>
          <Meter value={data.confidence} color={confidenceColor(data.confidence)} height={5} />
        </div>
        <div className="case-stat">
          <span>Correlated alerts</span>
          <strong>{alertCount}</strong>
          <small>{data.alert_count} recorded at correlation time</small>
        </div>
        <div className="case-stat">
          <span>Attack stages</span>
          <strong>{stageCount}</strong>
          <small>{data.categories.length} behaviour categor{data.categories.length === 1 ? 'y' : 'ies'}</small>
        </div>
        <div className="case-stat">
          <span>Affected assets</span>
          <strong>{(data.affected_assets.hosts?.length ?? 0) + (data.affected_assets.users?.length ?? 0)}</strong>
          <small>
            {data.affected_assets.hosts?.length ?? 0} host(s) · {data.affected_assets.users?.length ?? 0} account(s)
          </small>
        </div>
        <div className="case-stat">
          <span>MITRE techniques</span>
          <strong>{data.mitre_techniques.length}</strong>
          <small>{data.mitre_techniques.slice(0, 3).map((item) => item.technique_id).join(' · ') || '—'}</small>
        </div>
        <div className="case-stat">
          <span>IOCs / intel hits</span>
          <strong>{data.iocs.length}</strong>
          <small>{iocMatches} known-malicious match(es)</small>
        </div>
      </div>

      <div className="case-tabs-row">
        <Tabs tabs={tabs} active={tab} onChange={setTab} />
      </div>

      {tab === 'overview' && (
        <div className="case-overview">
          <div className="case-main-col">
            <Card title="Case summary" subtitle="Narrative reconstructed from correlated telemetry" icon={ShieldAlert}>
              <p className="lead-text">{data.summary}</p>
              <dl className="kv-grid">
                <KeyValue label="Severity">{data.severity.toUpperCase()}</KeyValue>
                <KeyValue label="Status">{data.status}</KeyValue>
                <KeyValue label="Confidence">{formatPercent(data.confidence, 0)}</KeyValue>
                <KeyValue label="Time window">
                  {formatDateTimeShort(data.first_seen)} → {formatDateTimeShort(data.last_seen)}
                </KeyValue>
                <KeyValue label="Incident created">{formatDateTime(data.created_at)}</KeyValue>
                <KeyValue label="Last updated">{formatDateTime(data.updated_at)}</KeyValue>
              </dl>
            </Card>

            <Card
              title="Attack chain at a glance"
              subtitle="Ordered stages reconstructed from alert sequence and kill-chain semantics"
              icon={GitBranch}
              actions={
                <button type="button" className="text-link" onClick={() => setTab('chain')}>
                  Full timeline <ArrowRight size={13} />
                </button>
              }
            >
              {data.attack_chain.length === 0 ? (
                <EmptyState icon={GitBranch} title="No ordered stages" description="This incident does not yet contain a multi-stage chain." />
              ) : (
                <div className="stage-cards">
                  {data.attack_chain.map((stage) => {
                    const color = categoryMeta(stage.category).color;
                    return (
                      <div className="stage-card" key={`${stage.order}-${stage.category}`} style={{ borderTopColor: color }}>
                        <div className="stage-card-head">
                          <span className="stage-order" style={{ background: `${color}22`, color }}>
                            {stage.order}
                          </span>
                          <SeverityBadge severity={stage.severity} />
                        </div>
                        <h4>{stage.label}</h4>
                        <p className="muted small">{stage.tactic}</p>
                        <div className="stage-card-meta">
                          <span>
                            <code>{stage.technique_id ?? '—'}</code> {stage.technique_name}
                          </span>
                          <span>
                            {stage.alert_count} alert(s) · {formatPercent(stage.confidence, 0)} confidence
                          </span>
                          <span>
                            {formatDateTimeShort(stage.first_seen)} → {formatDateTimeShort(stage.last_seen)}
                          </span>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </Card>

            <Card
              title="Latest autonomous investigation"
              subtitle={
                latestInvestigation
                  ? `Completed ${formatRelative(latestInvestigation.created_at)} · ${formatDuration(latestInvestigation.duration_ms)}`
                  : 'No investigation has been run for this incident yet'
              }
              icon={Bot}
              actions={
                latestInvestigation ? (
                  <Link to={`/agent?incident=${data.id}&investigation=${latestInvestigation.id}`} className="text-link">
                    Open full trace <ArrowRight size={13} />
                  </Link>
                ) : (
                  <Link to={`/agent?incident=${data.id}`} className="text-link">
                    Run SOC agent <ArrowRight size={13} />
                  </Link>
                )
              }
            >
              {latestInvestigation ? (
                <>
                  <div className="chip-row">
                    <Badge color="#34d399" bg="rgba(52,211,153,.14)">
                      {latestInvestigation.status}
                    </Badge>
                    <Badge color={latestInvestigation.llm_used ? '#a78bfa' : '#94a3b8'} bg="rgba(148,163,184,.12)">
                      {latestInvestigation.llm_used ? 'LLM synthesis' : 'deterministic analysis'}
                    </Badge>
                    {latestInvestigation.query && <Badge>Analyst question: {truncate(latestInvestigation.query, 48)}</Badge>}
                  </div>
                  <Markdown>{latestInvestigation.conclusion}</Markdown>
                </>
              ) : (
                <EmptyState
                  icon={Sparkles}
                  title="The agent can investigate this case for you"
                  description="It will collect evidence, enrich observables, analyse the entity graph, map MITRE ATT&CK techniques, research threats and recommend containment steps."
                  action={
                    <Link to={`/agent?incident=${data.id}`} className="btn btn-primary btn-sm">
                      <Bot size={14} /> Run autonomous investigation
                    </Link>
                  }
                />
              )}
            </Card>
          </div>

          <div className="case-side-col">
            <Card title="Affected assets" subtitle="Entities observed across correlated alerts" icon={Target}>
              <div className="asset-groups">
                <div>
                  <span className="fact-label">Hosts</span>
                  <div className="chip-row">
                    {(data.affected_assets.hosts ?? []).length === 0 && <span className="muted small">None identified</span>}
                    {(data.affected_assets.hosts ?? []).map((host) => (
                      <span className="mono-chip" key={host}>
                        {host}
                      </span>
                    ))}
                  </div>
                </div>
                <div>
                  <span className="fact-label">Accounts</span>
                  <div className="chip-row">
                    {(data.affected_assets.users ?? []).length === 0 && <span className="muted small">None identified</span>}
                    {(data.affected_assets.users ?? []).map((user) => (
                      <span className="mono-chip" key={user}>
                        {user}
                      </span>
                    ))}
                  </div>
                </div>
                <div>
                  <span className="fact-label">Internal IPs</span>
                  <div className="chip-row">
                    {(data.affected_assets.internal_ips ?? []).length === 0 && <span className="muted small">None identified</span>}
                    {(data.affected_assets.internal_ips ?? []).map((ip) => (
                      <span className="mono-chip" key={ip}>
                        {ip}
                      </span>
                    ))}
                  </div>
                </div>
              </div>
            </Card>

            <Card title="MITRE ATT&CK" subtitle="Techniques mapped from observed behaviours" icon={Layers}>
              {data.mitre_techniques.length === 0 ? (
                <p className="muted">No techniques mapped.</p>
              ) : (
                <ul className="technique-list">
                  {data.mitre_techniques.map((technique) => (
                    <li key={technique.technique_id}>
                      <span className="technique-id">{technique.technique_id}</span>
                      <div>
                        <strong>{technique.technique_name}</strong>
                        <span className="muted small">
                          {technique.tactic} · {categoryMeta(technique.category).short}
                        </span>
                      </div>
                    </li>
                  ))}
                </ul>
              )}
            </Card>

            <Card title="Indicators of compromise" subtitle="Extracted from telemetry and enriched with the threat feed" icon={Globe2}>
              {data.iocs.length === 0 ? (
                <p className="muted">No observables extracted.</p>
              ) : (
                <ul className="ioc-list">
                  {data.iocs.map((ioc) => (
                    <li key={`${ioc.type}-${ioc.value}`}>
                      <div className="ioc-value-row">
                        <code>{ioc.value}</code>
                        {ioc.malicious ? (
                          <Badge color="#f43f5e" bg="rgba(244,63,94,.15)">
                            {ioc.threat_type ?? 'malicious'}
                          </Badge>
                        ) : (
                          <Badge>observed</Badge>
                        )}
                      </div>
                      <span className="muted small">
                        {ioc.type} · {ioc.source}
                        {typeof ioc.confidence === 'number' ? ` · ${ioc.confidence}% confidence` : ''}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </Card>

            {latestReport && (
              <Card title="Latest report" subtitle={`Generated ${formatRelative(latestReport.created_at)}`} icon={FileText}>
                <p className="report-title">{latestReport.title}</p>
                <div className="chip-row">
                  <Badge color={latestReport.generated_by === 'template+llm' ? '#a78bfa' : '#94a3b8'} bg="rgba(148,163,184,.12)">
                    {latestReport.generated_by === 'template+llm' ? 'template + LLM brief' : 'deterministic template'}
                  </Badge>
                </div>
                <div className="button-row">
                  <button type="button" className="btn btn-primary btn-sm" onClick={() => viewReport(latestReport)}>
                    <Eye size={14} /> Read report
                  </button>
                  <a href={api.reportDownloadUrl(latestReport.id)} className="btn btn-ghost btn-sm" download>
                    <Download size={14} /> Markdown
                  </a>
                </div>
              </Card>
            )}
          </div>
        </div>
      )}

      {tab === 'chain' && (
        <Card
          title="Attack-chain timeline"
          subtitle="Chronological stages with MITRE ATT&CK mapping and linked detections"
          icon={GitBranch}
        >
          {data.attack_chain.length === 0 ? (
            <EmptyState icon={GitBranch} title="No attack chain stages" description="Stages appear when alerts are grouped by behaviour category." />
          ) : (
            <ol className="attack-timeline">
              {data.attack_chain.map((stage) => {
                const color = categoryMeta(stage.category).color;
                return (
                  <li key={`${stage.order}-${stage.category}`} className="timeline-stage" style={{ '--tone': color } as CSSProperties}>
                    <div className="timeline-marker">
                      <span>{stage.order}</span>
                    </div>
                    <div className="timeline-card">
                      <div className="timeline-head">
                        <div>
                          <span className="eyebrow">
                            {stage.tactic} · order {stage.order}
                          </span>
                          <h4>{stage.label}</h4>
                        </div>
                        <div className="chip-row">
                          <SeverityBadge severity={stage.severity} />
                          <Badge color={color} bg={`${color}1f`}>
                            {stage.alert_count} alert{stage.alert_count === 1 ? '' : 's'}
                          </Badge>
                          <Badge>{formatPercent(stage.confidence, 0)} confidence</Badge>
                        </div>
                      </div>
                      <div className="timeline-meta">
                        <span>
                          <Clock size={13} /> {formatDateTime(stage.first_seen)} → {formatDateTime(stage.last_seen)}
                        </span>
                        <span>
                          <Target size={13} /> <code>{stage.technique_id ?? '—'}</code> {stage.technique_name}
                        </span>
                      </div>
                      <p className="timeline-sample">
                        <strong>Representative detection:</strong> {stage.sample_title}
                      </p>
                      <div className="chip-row">
                        {stage.alert_ids.map((alertId) => (
                          <span className="mono-chip" key={alertId}>
                            {alertId}
                          </span>
                        ))}
                      </div>
                    </div>
                  </li>
                );
              })}
            </ol>
          )}
        </Card>
      )}

      {tab === 'alerts' && (
        <Card
          title="Linked alerts"
          subtitle={`${alertCount} detection(s) currently correlated into this incident`}
          icon={BellRing}
          actions={
            <Link to={`/alerts?incident_id=${data.id}`} className="btn btn-ghost btn-sm">
              Open in triage queue <ArrowRight size={14} />
            </Link>
          }
        >
          {data.alerts.length === 0 ? (
            <EmptyState icon={BellRing} title="No linked alerts" description="Alerts may have been marked false positives or resolved out of the incident." />
          ) : (
            <div className="table-wrap">
              <table className="data-table alert-table">
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Alert</th>
                    <th>Category</th>
                    <th>Source</th>
                    <th>Confidence</th>
                    <th>Status</th>
                    <th>Time (UTC)</th>
                  </tr>
                </thead>
                <tbody>
                  {data.alerts.map((alert) => (
                    <tr key={alert.id} className="clickable-row" onClick={() => setSelectedAlert(alert)} tabIndex={0} onKeyDown={(event) => event.key === 'Enter' && setSelectedAlert(alert)}>
                      <td>
                        <SeverityBadge severity={alert.severity} />
                      </td>
                      <td className="alert-title-cell">
                        <strong>{alert.title}</strong>
                        <span className="cell-sub clamp-2">{alert.description}</span>
                      </td>
                      <td>
                        <CategoryBadge category={alert.category} />
                      </td>
                      <td>
                        <SourceBadge source={alert.source} />
                      </td>
                      <td>
                        <Confidence value={alert.confidence} />
                      </td>
                      <td>
                        <AlertStatusBadge status={alert.status} />
                      </td>
                      <td className="nowrap" title={formatDateTime(alert.created_at)}>
                        <span className="mono-small">{formatCompactDateTime(alert.created_at)}</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}

      {tab === 'graph' && (
        <Card
          title="Entity relationship graph"
          subtitle={`${data.graph.nodes.length} nodes and ${data.graph.edges.length} edges connecting alerts, infrastructure, hosts and accounts`}
          icon={Network}
        >
          <KnowledgeGraph graph={data.graph} />
        </Card>
      )}

      {tab === 'reports' && (
        <div className="reports-grid">
          <Card
            title="Autonomous investigations"
            subtitle="Every SOC agent run for this incident, newest first"
            icon={Bot}
            actions={
              <Link to={`/agent?incident=${data.id}`} className="btn btn-primary btn-sm">
                <Sparkles size={14} /> New investigation
              </Link>
            }
          >
            {data.investigations.length === 0 ? (
              <EmptyState
                icon={Bot}
                title="No investigations yet"
                description="Run the autonomous SOC agent to collect evidence, enrich IOCs, map techniques and produce recommendations."
                action={
                  <Link to={`/agent?incident=${data.id}`} className="btn btn-primary btn-sm">
                    Run SOC agent
                  </Link>
                }
              />
            ) : (
              <ul className="investigation-list">
                {data.investigations.map((investigation) => (
                  <li key={investigation.id} className="investigation-item">
                    <div className="investigation-head">
                      <div className="chip-row">
                        <Badge color="#34d399" bg="rgba(52,211,153,.14)">
                          {investigation.status}
                        </Badge>
                        <Badge color={investigation.llm_used ? '#a78bfa' : '#94a3b8'} bg="rgba(148,163,184,.12)">
                          {investigation.llm_used ? 'LLM synthesis' : 'deterministic'}
                        </Badge>
                        <span className="muted small">
                          {formatDateTime(investigation.created_at)} · {formatDuration(investigation.duration_ms)}
                        </span>
                      </div>
                      <Link
                        to={`/agent?incident=${data.id}&investigation=${investigation.id}`}
                        className="btn btn-ghost btn-sm"
                      >
                        Open trace <ArrowRight size={13} />
                      </Link>
                    </div>
                    {investigation.query && (
                      <p className="investigation-query">
                        <strong>Analyst question:</strong> {investigation.query}
                      </p>
                    )}
                    <p className="investigation-conclusion">{truncate(investigation.conclusion.replace(/[*#`_>]/g, ''), 360)}</p>
                    <span className="muted small mono-id">
                      {investigation.id} · incident {investigation.incident_id}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </Card>

          <Card
            title="Incident reports"
            subtitle="Markdown dossier with timeline, IOCs, MITRE mapping, recommendations and evidence"
            icon={FileText}
            actions={
              <button type="button" className="btn btn-primary btn-sm" onClick={() => generateReport(useLlmReport)} disabled={generating}>
                <FileText size={14} /> {generating ? 'Generating…' : 'Generate report'}
              </button>
            }
          >
            <Toggle
              checked={useLlmReport}
              onChange={setUseLlmReport}
              label="Use LLM executive brief when configured"
              description="Without an LLM key the report is generated deterministically from the template — nothing fails."
            />
            {data.reports.length === 0 ? (
              <EmptyState
                icon={FileText}
                title="No reports generated yet"
                description="Generate a polished Markdown incident report from the latest investigation and correlated evidence."
                action={
                  <button type="button" className="btn btn-primary btn-sm" onClick={() => generateReport(useLlmReport)} disabled={generating}>
                    <FileText size={14} /> {generating ? 'Generating…' : 'Generate first report'}
                  </button>
                }
              />
            ) : (
              <ul className="report-list">
                {data.reports.map((report) => (
                  <li key={report.id} className="report-item">
                    <div className="report-item-main">
                      <strong>{report.title}</strong>
                      <div className="chip-row">
                        <Badge color={report.generated_by === 'template+llm' ? '#a78bfa' : '#94a3b8'} bg="rgba(148,163,184,.12)">
                          {report.generated_by === 'template+llm' ? 'template + LLM brief' : 'deterministic template'}
                        </Badge>
                        <span className="muted small">
                          {formatDateTime(report.created_at)} · {report.format.toUpperCase()}
                        </span>
                      </div>
                    </div>
                    <div className="button-row">
                      <button type="button" className="btn btn-ghost btn-sm" onClick={() => viewReport(report)}>
                        <Eye size={14} /> Read
                      </button>
                      <a href={api.reportDownloadUrl(report.id)} className="btn btn-ghost btn-sm" download>
                        <Download size={14} /> Download
                      </a>
                    </div>
                  </li>
                ))}
              </ul>
            )}
            {latestInvestigation && (
              <p className="muted small report-hint">
                Reports use the most recent investigation ({latestInvestigation.id}) for the autonomous verdict and
                recommendations.
              </p>
            )}
            {!latestInvestigation && (
              <p className="muted small report-hint">
                No investigation exists yet — the template report will still contain the correlated timeline and
                indicators, but an agent run adds the verdict and recommendations.
              </p>
            )}
          </Card>
        </div>
      )}

      <div className="case-json">
        <JsonBlock value={{ incident: data.id, categories: data.categories, affected_assets: data.affected_assets }} label="Case metadata JSON" />
      </div>

      <AlertDrawer
        alert={selectedAlert}
        onClose={closeAlert}
        onUpdated={(updated) => {
          setSelectedAlert(updated);
          incident.refresh();
          refreshOverview();
        }}
      />

      {reportView && (
        <Modal
          wide
          title={reportView.summary.title}
          subtitle={
            <span className="drawer-sub-row">
              <Badge color={reportView.summary.generated_by === 'template+llm' ? '#a78bfa' : '#94a3b8'} bg="rgba(148,163,184,.12)">
                {reportView.summary.generated_by === 'template+llm' ? 'template + LLM brief' : 'deterministic template'}
              </Badge>
              <span className="muted">
                {formatDateTime(reportView.summary.created_at)} · incident {reportView.summary.incident_id}
              </span>
            </span>
          }
          onClose={closeReport}
          footer={
            reportView.report ? (
              <div className="drawer-action-row">
                <a href={api.reportDownloadUrl(reportView.report.id)} className="btn btn-primary btn-sm" download>
                  <Download size={14} /> Download Markdown
                </a>
                <CopyButton value={reportView.report.content} label="Copy Markdown" />
                <button type="button" className="btn btn-ghost btn-sm" onClick={closeReport}>
                  Close
                </button>
              </div>
            ) : (
              <button type="button" className="btn btn-ghost btn-sm" onClick={closeReport}>
                Close
              </button>
            )
          }
        >
          {reportView.loading && <Loading label="Loading report…" />}
          {reportView.error && <ErrorState message={reportView.error} />}
          {reportView.report && <Markdown>{reportView.report.content}</Markdown>}
        </Modal>
      )}
    </div>
  );
}
