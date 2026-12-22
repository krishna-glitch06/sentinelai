import {
  ArrowRight,
  Bot,
  BrainCircuit,
  Clock,
  FileText,
  History,
  MessageSquare,
  Play,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  Target,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { api, errorMessage } from '../api/client';
import type { IncidentSummary, InvestigationOut } from '../api/types';
import {
  RecommendationList,
  StepCard,
  TOOL_ICONS,
} from '../components/InvestigationTrace';
import { useToast } from '../components/Toast';
import {
  Badge,
  Card,
  CategoryBadge,
  EmptyState,
  ErrorState,
  IncidentStatusBadge,
  InfoNote,
  Loading,
  Markdown,
  SeverityBadge,
  Toggle,
} from '../components/ui';
import { useAsync } from '../hooks/useAsync';
import { summariseList } from '../lib/analytics';
import {
  AGENT_PLAYBOOK,
  EXAMPLE_ANALYST_QUESTIONS,
  priorityMeta,
} from '../lib/constants';
import {
  formatCompactDateTime,
  formatDateTime,
  formatDuration,
  formatPercent,
  formatRelative,
  truncate,
} from '../lib/format';
import { useApp } from '../state/AppContext';

export function SocAgent() {
  const toast = useToast();
  const { meta, refreshOverview } = useApp();
  const [searchParams, setSearchParams] = useSearchParams();
  const paramIncident = searchParams.get('incident') ?? '';
  const paramInvestigation = searchParams.get('investigation');

  const incidents = useAsync((signal) => api.incidents({ limit: 100 }, signal).then((res) => res.items), []);
  const [incidentId, setIncidentId] = useState(paramIncident);
  const [activeId, setActiveId] = useState<string | null>(paramInvestigation);
  const [query, setQuery] = useState('');
  const [useLlm, setUseLlm] = useState(true);
  const [running, setRunning] = useState(false);
  const [runError, setRunError] = useState<string | null>(null);

  const incidentList = incidents.data ?? [];

  useEffect(() => {
    if (incidentList.length === 0) return;
    const exists = incidentList.some((item) => item.id === incidentId);
    if (!incidentId || !exists) {
      const preferred = incidentList.find((item) => item.id === paramIncident);
      setIncidentId(preferred?.id ?? incidentList[0].id);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [incidentList, incidentId]);

  useEffect(() => {
    if (paramIncident && paramIncident !== incidentId) {
      setIncidentId(paramIncident);
      setActiveId(null);
      setRunError(null);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [paramIncident]);

  const incidentDetail = useAsync(
    (signal) => api.incident(incidentId, signal),
    [incidentId],
    { enabled: Boolean(incidentId) },
  );
  const investigations = useAsync(
    (signal) => api.incidentInvestigations(incidentId, signal),
    [incidentId],
    { enabled: Boolean(incidentId) },
  );

  const historyList = investigations.data ?? [];
  const activeInvestigation: InvestigationOut | null =
    historyList.find((item) => item.id === activeId) ?? historyList[0] ?? null;
  const target: IncidentSummary | undefined = incidentList.find((item) => item.id === incidentId);
  const detail = incidentDetail.data;
  const llmEnabled = Boolean(meta?.llm_enabled);
  const effectiveLlm = llmEnabled && useLlm;

  const chooseIncident = (nextId: string) => {
    setIncidentId(nextId);
    setActiveId(null);
    setQuery('');
    setRunError(null);
    const params = new URLSearchParams(searchParams);
    params.set('incident', nextId);
    params.delete('investigation');
    setSearchParams(params, { replace: true });
  };

  const chooseInvestigation = (id: string) => {
    setActiveId(id);
    const params = new URLSearchParams(searchParams);
    if (incidentId) params.set('incident', incidentId);
    params.set('investigation', id);
    setSearchParams(params, { replace: true });
  };

  const runInvestigation = async () => {
    if (!incidentId) return;
    setRunning(true);
    setRunError(null);
    try {
      const investigation = await api.investigateIncident(incidentId, {
        query: query.trim() || null,
        use_llm: effectiveLlm,
      });
      investigations.setData((current) => [
        investigation,
        ...(current ?? []).filter((item) => item.id !== investigation.id),
      ]);
      setActiveId(investigation.id);
      const params = new URLSearchParams(searchParams);
      params.set('incident', incidentId);
      params.set('investigation', investigation.id);
      setSearchParams(params, { replace: true });
      toast.success(`Investigation completed in ${formatDuration(investigation.duration_ms)}.`);
      investigations.refresh();
      incidentDetail.refresh();
      incidents.refresh();
      refreshOverview();
    } catch (cause) {
      const message = errorMessage(cause);
      setRunError(message);
      toast.error(message);
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="agent-layout">
      <div className="agent-side">
        <Card
          title="Target incident"
          subtitle="Choose which correlated case the agent should investigate"
          icon={Target}
          actions={<Badge>{incidentList.length} case(s)</Badge>}
        >
          {incidents.error && <ErrorState message={incidents.error} onRetry={incidents.refresh} />}
          {!incidents.data && incidents.loading && <Loading label="Loading incidents…" />}
          {incidents.data && incidentList.length === 0 && (
            <EmptyState
              icon={ShieldCheck}
              title="No incidents to investigate"
              description="Ingest telemetry in the Log Analyzer so alerts can be correlated into incidents."
              action={
                <Link to="/analyze" className="btn btn-primary btn-sm">
                  Analyze telemetry
                </Link>
              }
            />
          )}
          {incidentList.length > 0 && (
            <>
              <label className="field">
                <span>Incident</span>
                <select value={incidentId} onChange={(event) => chooseIncident(event.target.value)}>
                  {incidentList.map((incident) => (
                    <option key={incident.id} value={incident.id}>
                      [{incident.severity.toUpperCase()}] {truncate(incident.title, 70)} · {incident.status}
                    </option>
                  ))}
                </select>
              </label>

              {target && (
                <div className={`agent-target sev-${target.severity}`}>
                  <div className="chip-row">
                    <SeverityBadge severity={target.severity} />
                    <IncidentStatusBadge status={target.status} />
                    <Badge>{target.alert_count} alerts</Badge>
                    <Badge>{formatPercent(target.confidence, 0)} confidence</Badge>
                  </div>
                  <Link to={`/incidents/${target.id}`} className="agent-target-title">
                    {target.title}
                  </Link>
                  <p>{truncate(target.summary, 230)}</p>
                  <div className="chip-row">
                    {target.categories.slice(0, 5).map((category) => (
                      <CategoryBadge key={category} category={category} />
                    ))}
                  </div>
                  <div className="agent-target-meta">
                    <span>
                      <Target size={12} /> {summariseList(target.affected_assets.hosts, 2)}
                    </span>
                    <span>
                      <Clock size={12} /> last seen {formatRelative(target.last_seen)}
                    </span>
                  </div>
                </div>
              )}
              {!target && incidentDetail.loading && <Loading label="Loading case details…" />}
              {detail && detail.alerts.length === 0 && (
                <InfoNote tone="#fbbf24">This incident currently has no linked alerts, so an investigation may be rejected.</InfoNote>
              )}
            </>
          )}
        </Card>

        <Card title="Analyst brief" subtitle="Optional question or focus for the investigation" icon={MessageSquare}>
          <label className="field">
            <span>Question or focus (optional)</span>
            <textarea
              className="brief-input"
              rows={3}
              maxLength={1000}
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="e.g. Did any sensitive data leave the environment?"
              disabled={running || incidentList.length === 0}
            />
          </label>
          <div className="example-queries">
            {EXAMPLE_ANALYST_QUESTIONS.map((example) => (
              <button
                key={example}
                type="button"
                className="example-chip"
                onClick={() => setQuery(example)}
                disabled={running}
              >
                {example}
              </button>
            ))}
          </div>
          <Toggle
            checked={llmEnabled && useLlm}
            onChange={setUseLlm}
            disabled={!llmEnabled || running}
            label="Use LLM synthesis"
            description={
              llmEnabled
                ? 'Appends an AI analyst narrative on top of deterministic findings.'
                : 'No LLM provider configured — deterministic analysis is always used.'
            }
          />
          {runError && (
            <div className="inline-error" role="alert">
              {runError}
            </div>
          )}
          <button
            type="button"
            className="btn btn-primary btn-block"
            onClick={runInvestigation}
            disabled={running || !incidentId}
          >
            {running ? (
              <>
                <span className="btn-spinner" /> Agent investigating…
              </>
            ) : (
              <>
                <Play size={15} /> Run autonomous investigation
              </>
            )}
          </button>
          <p className="muted small agent-run-hint">
            <BrainCircuit size={12} /> {AGENT_PLAYBOOK.length} deterministic tools
            {llmEnabled ? ' + optional LLM narrative' : ' · runs fully offline'}
          </p>
        </Card>

        <Card
          title="Investigation history"
          subtitle={incidentId ? 'Saved runs for the selected incident' : 'Select an incident first'}
          icon={History}
          actions={
            <button
              type="button"
              className="icon-btn"
              title="Refresh history"
              onClick={() => investigations.refresh()}
              disabled={!incidentId}
            >
              <RefreshCw size={14} className={investigations.loading ? 'spin' : ''} />
            </button>
          }
        >
          {investigations.error && <ErrorState message={investigations.error} onRetry={investigations.refresh} />}
          {!investigations.data && investigations.loading && <Loading label="Loading history…" />}
          {investigations.data && historyList.length === 0 && (
            <p className="muted small">No investigations yet for this incident. Run the agent to create the first one.</p>
          )}
          {historyList.length > 0 && (
            <ul className="history-list">
              {historyList.map((item) => (
                <li key={item.id}>
                  <button
                    type="button"
                    className={`history-item ${activeInvestigation?.id === item.id ? 'active' : ''}`}
                    onClick={() => chooseInvestigation(item.id)}
                  >
                    <span className="history-top">
                      <span className="history-time">{formatCompactDateTime(item.created_at)}</span>
                      <Badge color={item.llm_used ? '#a78bfa' : '#94a3b8'} bg="rgba(148,163,184,.12)">
                        {item.llm_used ? 'LLM' : 'deterministic'}
                      </Badge>
                    </span>
                    <span className="history-query">{item.query ? `“${truncate(item.query, 64)}”` : 'Standard autonomous investigation'}</span>
                    <span className="history-meta">
                      {item.steps.length} steps · {formatDuration(item.duration_ms)} · {item.status}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <div className="agent-main">
        {running && (
          <div className="agent-running-banner" role="status">
            <span className="btn-spinner" />
            <div>
              <strong>The SOC agent is investigating…</strong>
              <p>
                Collecting evidence → enriching observables → graph analysis → MITRE mapping → threat research →
                hypothesis → recommendations{effectiveLlm ? ' → LLM synthesis' : ''}.
              </p>
            </div>
          </div>
        )}

        {incidentList.length === 0 && !incidents.loading ? (
          <Card>
            <EmptyState
              icon={Bot}
              title="The SOC agent needs an incident"
              description="Once telemetry has been ingested and correlated, the agent can investigate any incident using its seven-tool playbook."
              action={
                <Link to="/analyze" className="btn btn-primary btn-sm">
                  Go to Log Analyzer <ArrowRight size={14} />
                </Link>
              }
            />
          </Card>
        ) : activeInvestigation ? (
          <>
            <section className="agent-conclusion-card">
              <div className="agent-conclusion-head">
                <div>
                  <span className="eyebrow">Autonomous conclusion</span>
                  <h3>{target?.title ?? 'Investigation result'}</h3>
                  <div className="chip-row">
                    <Badge color="#34d399" bg="rgba(52,211,153,.14)">
                      <ShieldCheck size={12} /> {activeInvestigation.status}
                    </Badge>
                    <Badge color={activeInvestigation.llm_used ? '#a78bfa' : '#94a3b8'} bg="rgba(148,163,184,.12)">
                      <Sparkles size={12} /> {activeInvestigation.llm_used ? 'template + LLM narrative' : 'deterministic analysis'}
                    </Badge>
                    <Badge>
                      <Clock size={12} /> {formatDuration(activeInvestigation.duration_ms)}
                    </Badge>
                    <span className="muted small">{formatDateTime(activeInvestigation.created_at)}</span>
                  </div>
                </div>
                <div className="button-row">
                  <Link to={`/incidents/${incidentId}?tab=reports`} className="btn btn-ghost btn-sm">
                    <FileText size={14} /> Reports
                  </Link>
                </div>
              </div>
              {activeInvestigation.query && (
                <div className="agent-question">
                  <MessageSquare size={14} />
                  <span>
                    <strong>Analyst asked:</strong> {activeInvestigation.query}
                  </span>
                </div>
              )}
              <Markdown>{activeInvestigation.conclusion}</Markdown>
              <div className="agent-conclusion-foot">
                <span className="mono-id">{activeInvestigation.id}</span>
                <span className="muted small">
                  {activeInvestigation.steps.length} tool steps · {activeInvestigation.recommendations.length} recommendations
                </span>
              </div>
            </section>

            <Card
              title="Investigation trace"
              subtitle="Step-by-step tool execution with inputs, findings and structured evidence"
              icon={BrainCircuit}
              actions={<Badge>{activeInvestigation.steps.length} steps</Badge>}
              bodyClassName="trace-body"
            >
              <div className="trace-steps">
                {activeInvestigation.steps.map((step) => (
                  <StepCard key={`${activeInvestigation.id}-${step.order}-${step.tool}`} step={step} />
                ))}
              </div>
            </Card>

            <Card
              title="Recommended defensive actions"
              subtitle="Prioritised containment, hardening and detection guidance derived from the evidence"
              icon={ShieldCheck}
              actions={
                <div className="chip-row">
                  {(['Immediate', 'Short-term', 'Long-term'] as const).map((priority) => {
                    const count = activeInvestigation.recommendations.filter((rec) => rec.priority === priority).length;
                    if (!count) return null;
                    return (
                      <Badge key={priority} color={priorityMeta(priority).color} bg={priorityMeta(priority).bg}>
                        {priority}: {count}
                      </Badge>
                    );
                  })}
                </div>
              }
            >
              <RecommendationList items={activeInvestigation.recommendations} />
            </Card>
          </>
        ) : (
          <Card
            title="Investigation console"
            subtitle="The agent has not yet examined this incident"
            icon={Bot}
          >
            {incidentDetail.loading && <Loading label="Loading case context…" />}
            {detail && (
              <div className="agent-ready">
                <div className="agent-ready-head">
                  <span className="empty-icon">
                    <Bot size={26} />
                  </span>
                  <div>
                    <h3>Ready to investigate {detail.id}</h3>
                    <p>
                      <strong>{detail.title}</strong> — {detail.alerts.length} correlated alert(s),{' '}
                      {detail.attack_chain.length} stage(s), {detail.iocs.length} indicator(s). Add an optional question
                      on the left, then run the playbook.
                    </p>
                  </div>
                  <button
                    type="button"
                    className="btn btn-primary"
                    onClick={runInvestigation}
                    disabled={running || detail.alerts.length === 0}
                  >
                    <Play size={15} /> {running ? 'Investigating…' : 'Run investigation'}
                  </button>
                </div>

                {detail.alerts.length === 0 && (
                  <InfoNote tone="#fbbf24">
                    This incident has no linked alerts right now, so the agent cannot collect evidence. Re-open or add an
                    alert first.
                  </InfoNote>
                )}

                <div className="playbook-preview">
                  {AGENT_PLAYBOOK.map((item, index) => {
                    const Icon = TOOL_ICONS[item.tool] ?? Sparkles;
                    return (
                      <div className="playbook-card" key={item.tool}>
                        <span className="playbook-num">{String(index + 1).padStart(2, '0')}</span>
                        <span className="playbook-icon">
                          <Icon size={17} />
                        </span>
                        <div>
                          <h4>{item.title}</h4>
                          <p>{item.objective}</p>
                        </div>
                      </div>
                    );
                  })}
                </div>

                <div className="agent-ready-note">
                  <Sparkles size={15} />
                  <span>
                    Every step is recorded with its inputs, structured findings and duration. The final conclusion and
                    recommendations are saved to the case for reporting and audit.
                  </span>
                </div>
              </div>
            )}
            {!detail && incidentDetail.error && <ErrorState message={incidentDetail.error} onRetry={incidentDetail.refresh} />}
            {!detail && !incidentDetail.loading && !incidentDetail.error && !incidentId && <Loading label="Selecting an incident…" />}
          </Card>
        )}
      </div>
    </div>
  );
}
