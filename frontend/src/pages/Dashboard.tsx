import {
  Activity,
  ArrowRight,
  BellRing,
  Bot,
  BrainCircuit,
  FileSearch,
  FileText,
  GitBranch,
  Globe2,
  Layers,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { useState, type CSSProperties } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import type { AlertOut } from '../api/types';
import { AlertDrawer } from '../components/AlertDrawer';
import { BarList, DonutChart } from '../components/charts';
import {
  AlertStatusBadge,
  Badge,
  Card,
  CategoryBadge,
  EmptyState,
  ErrorState,
  IncidentStatusBadge,
  Loading,
  SeverityBadge,
  SourceBadge,
  StatCard,
} from '../components/ui';
import {
  categorySeries,
  severityBreakdown,
  sourceBreakdown,
  summariseList,
} from '../lib/analytics';
import {  formatCompactNumber,
  formatNumber,
  formatPercent,
  formatRelative,
  formatScore,
} from '../lib/format';
import { useApp } from '../state/AppContext';

export function Dashboard() {
  const { overview, loading, error, refreshAll, refreshOverview } = useApp();
  const navigate = useNavigate();
  const [selectedAlert, setSelectedAlert] = useState<AlertOut | null>(null);

  if (!overview) {
    if (loading) return <Loading label="Loading security posture…" />;
    return <ErrorState message={error ?? 'Unable to load the security overview.'} onRetry={refreshAll} />;
  }

  const severityData = severityBreakdown(overview.alerts.by_severity).map((entry) => ({
    key: entry.key,
    label: entry.label,
    value: entry.count,
    color: entry.color,
  }));
  const categoryData = categorySeries(overview.alerts.by_category);
  const sourceData = sourceBreakdown(
    Object.fromEntries(overview.alerts.by_source.map((entry) => [entry.key, entry.count])),
  ).map((entry) => ({ key: entry.key, label: entry.label, value: entry.value, color: entry.color }));
  const highSeverity = (overview.alerts.by_severity.high ?? 0) + (overview.alerts.by_severity.critical ?? 0);
  const criticalIncidents = overview.incidents.by_severity.critical ?? 0;
  const recentAlerts = overview.recent_alerts.slice(0, 6);
  const hasTelemetry = overview.events.total > 0;

  const pipeline = [
    {
      icon: FileSearch,
      title: 'Ingest & parse',
      text: 'Syslog, JSON Lines, CSV and Zeek flows normalised into a shared event model.',
      meta: `${formatNumber(overview.events.total)} events analysed`,
      tone: '#22d3ee',
    },
    {
      icon: BrainCircuit,
      title: 'Detect & explain',
      text: 'RandomForest attack classification, IsolationForest anomalies and deterministic rules.',
      meta: `${formatNumber(overview.alerts.total)} alerts raised`,
      tone: '#a78bfa',
    },
    {
      icon: GitBranch,
      title: 'Correlate & reconstruct',
      text: 'Shared entities link detections into incidents and ordered MITRE-mapped attack chains.',
      meta: `${formatNumber(overview.incidents.total)} incidents built`,
      tone: '#fb923c',
    },
    {
      icon: Bot,
      title: 'Investigate & report',
      text: 'The SOC agent gathers evidence, researches threats and drafts response recommendations.',
      meta: `${formatNumber(overview.artifacts.investigations)} investigations · ${formatNumber(overview.artifacts.reports)} reports`,
      tone: '#34d399',
    },
  ];

  return (
    <div className="page-stack">
      <section className="hero">
        <div className="hero-copy">
          <div className="hero-eyebrow">
            <span className="live-dot" /> Live security operations
          </div>
          <h2>Autonomous detection, correlation and investigation — in one console.</h2>
          <p>
            SentinelAI analyses logs and network flows, explains every model decision, reconstructs multi-stage
            attacks and lets an autonomous analyst investigate incidents end to end.
          </p>
          <div className="hero-actions">
            <button type="button" className="btn btn-primary" onClick={() => navigate('/analyze')}>
              <FileSearch size={16} /> Analyze telemetry
            </button>
            <button type="button" className="btn btn-ghost" onClick={() => navigate('/agent')}>
              <Bot size={16} /> Open SOC agent
            </button>
          </div>
        </div>
        <div className="hero-panel">
          <div className="hero-panel-head">
            <ShieldCheck size={16} />
            <span>Detection stack</span>
          </div>
          <div className="stack-row">
            <span>Supervised classifier</span>
            <Badge color="#a78bfa" bg="rgba(167,139,250,.14)">
              8 classes
            </Badge>
          </div>
          <div className="stack-row">
            <span>Unsupervised anomalies</span>
            <Badge color="#f472b6" bg="rgba(244,114,182,.14)">
              IsolationForest
            </Badge>
          </div>
          <div className="stack-row">
            <span>Behavioural rules</span>
            <Badge color="#22d3ee" bg="rgba(34,211,238,.14)">
              deterministic
            </Badge>
          </div>
          <div className="stack-row">
            <span>Threat intelligence</span>
            <Badge color="#fb923c" bg="rgba(251,146,60,.14)">
              IOC feed
            </Badge>
          </div>
          <div className="hero-panel-foot">
            <Sparkles size={13} />
            Every detection carries an explanation and MITRE mapping.
          </div>
        </div>
      </section>

      {!hasTelemetry && (
        <EmptyState
          icon={FileSearch}
          title="No telemetry in the workspace yet"
          description="Load one of the built-in synthetic scenarios to populate events, detections and incidents, or paste your own logs."
          action={
            <button type="button" className="btn btn-primary btn-sm" onClick={() => navigate('/analyze')}>
              Load a scenario <ArrowRight size={14} />
            </button>
          }
        />
      )}

      <div className="stats-grid">
        <StatCard
          label="Events analysed"
          value={formatNumber(overview.events.total)}
          hint={`${formatNumber(overview.events.anomalies)} anomalies · ${formatPercent(overview.events.anomaly_rate, 1)}`}
          icon={Activity}
          tone="#22d3ee"
          detail={`Mean anomaly score ${formatScore(overview.events.mean_anomaly_score, 3)}`}
        />
        <StatCard
          label="Open alerts"
          value={formatNumber(overview.alerts.open)}
          hint={`${formatNumber(overview.alerts.total)} total · ${formatNumber(highSeverity)} high or critical`}
          icon={BellRing}
          tone="#fb923c"
          detail={
            <Link to="/alerts" className="stat-link">
              Triage queue <ArrowRight size={12} />
            </Link>
          }
        />
        <StatCard
          label="Active incidents"
          value={formatNumber(overview.incidents.active)}
          hint={`${formatNumber(overview.incidents.total)} total · ${formatNumber(criticalIncidents)} critical`}
          icon={ShieldAlert}
          tone="#f43f5e"
          detail={
            <Link to="/incidents" className="stat-link">
              Attack chains <ArrowRight size={12} />
            </Link>
          }
        />
        <StatCard
          label="Threat indicators"
          value={formatNumber(overview.artifacts.threat_indicators)}
          hint={`${formatNumber(overview.artifacts.investigations)} investigations · ${formatNumber(overview.artifacts.reports)} reports`}
          icon={Globe2}
          tone="#a78bfa"
          detail={
            <Link to="/intel" className="stat-link">
              Research workspace <ArrowRight size={12} />
            </Link>
          }
        />
      </div>

      <div className="dashboard-charts">
        <Card
          title="Alert severity"
          subtitle="Current triage queue by impact"
          icon={Layers}
          actions={<Link to="/alerts" className="text-link">View alerts</Link>}
        >
          <DonutChart data={severityData} centerLabel="alerts" centerValue={formatCompactNumber(overview.alerts.total)} />
        </Card>
        <Card
          title="Detections by category"
          subtitle="Correlated behaviour families"
          icon={Radar}
          actions={<Link to="/alerts" className="text-link">Explore</Link>}
        >
          <BarList data={categoryData} maxRows={7} />
        </Card>
        <Card title="Detection sources" subtitle="Rule, model and intel contributions" icon={BrainCircuit}>
          <DonutChart
            data={sourceData}
            centerLabel="detections"
            centerValue={formatCompactNumber(overview.alerts.total)}
          />
        </Card>
      </div>

      <div className="dashboard-split">
        <Card
          title="Priority incidents"
          subtitle="Correlated, multi-stage activity ranked by severity"
          icon={ShieldAlert}
          actions={<Link to="/incidents" className="text-link">All incidents</Link>}
          bodyClassName="flush"
        >
          {overview.incidents.recent.length === 0 ? (
            <div className="card-inner">
              <EmptyState
                icon={ShieldCheck}
                title="No incidents yet"
                description="Correlation builds an incident when alerts share entities or a critical detection is raised."
              />
            </div>
          ) : (
            <ul className="incident-list">
              {overview.incidents.recent.map((incident) => (
                <li key={incident.id}>
                  <Link to={`/incidents/${incident.id}`} className={`incident-row sev-${incident.severity}`}>
                    <div className="incident-row-main">
                      <div className="incident-row-top">
                        <SeverityBadge severity={incident.severity} />
                        <IncidentStatusBadge status={incident.status} />
                        <span className="muted small">{formatRelative(incident.last_seen)}</span>
                      </div>
                      <h3>{incident.title}</h3>
                      <p>{incident.summary}</p>
                      <div className="chip-row">
                        {incident.categories.slice(0, 4).map((category) => (
                          <CategoryBadge key={category} category={category} />
                        ))}
                        {incident.categories.length > 4 && <span className="muted small">+{incident.categories.length - 4}</span>}
                      </div>
                    </div>
                    <div className="incident-row-side">
                      <div className="incident-metric">
                        <strong>{incident.alert_count}</strong>
                        <span>alerts</span>
                      </div>
                      <div className="incident-metric">
                        <strong>{formatPercent(incident.confidence, 0)}</strong>
                        <span>confidence</span>
                      </div>
                      <div className="incident-assets">
                        {summariseList(incident.affected_assets.hosts, 2)}
                      </div>
                      <ArrowRight size={16} className="row-arrow" />
                    </div>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </Card>

        <Card
          title="Latest detections"
          subtitle="Newest alerts across all sources"
          icon={BellRing}
          actions={<Link to="/alerts" className="text-link">All alerts</Link>}
          bodyClassName="flush"
        >
          {recentAlerts.length === 0 ? (
            <div className="card-inner">
              <EmptyState icon={BellRing} title="No alerts yet" description="Ingest telemetry to run detection." />
            </div>
          ) : (
            <ul className="alert-mini-list">
              {recentAlerts.map((alert) => (
                <li key={alert.id}>
                  <button type="button" className="alert-mini" onClick={() => setSelectedAlert(alert)}>
                    <span className={`alert-sev-dot sev-${alert.severity}`} />
                    <span className="alert-mini-main">
                      <span className="alert-mini-title">{alert.title}</span>
                      <span className="alert-mini-meta">
                        <SourceBadge source={alert.source} />
                        <CategoryBadge category={alert.category} />
                        <span>{alert.entities?.ips?.[0] ?? alert.evidence?.host ?? '—'}</span>
                      </span>
                    </span>
                    <span className="alert-mini-side">
                      <AlertStatusBadge status={alert.status} />
                      <span className="muted small">{formatRelative(alert.created_at)}</span>
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <Card
        title="Autonomous response pipeline"
        subtitle="From raw telemetry to an explained incident report"
        icon={GitBranch}
      >
        <div className="pipeline-grid">
          {pipeline.map((step, index) => {
            const Icon = step.icon;
            return (
              <div className="pipeline-step" key={step.title} style={{ '--tone': step.tone } as CSSProperties}>
                <div className="pipeline-num">{String(index + 1).padStart(2, '0')}</div>
                <span className="pipeline-icon">
                  <Icon size={18} />
                </span>
                <h4>{step.title}</h4>
                <p>{step.text}</p>
                <span className="pipeline-meta">{step.meta}</span>
              </div>
            );
          })}
        </div>
        <div className="pipeline-footer">
          <span>
            <FileText size={14} /> Reports include an executive summary, timeline, IOCs, MITRE mapping and prioritised
            containment guidance.
          </span>
          <Link to="/ml" className="text-link">
            Inspect the models <ArrowRight size={13} />
          </Link>
        </div>
      </Card>

      <AlertDrawer
        alert={selectedAlert}
        onClose={() => setSelectedAlert(null)}
        onUpdated={(updated) => {
          setSelectedAlert(updated);
          refreshOverview();
        }}
        onOpenIncident={(id) => navigate(`/incidents/${id}`)}
      />
    </div>
  );
}
