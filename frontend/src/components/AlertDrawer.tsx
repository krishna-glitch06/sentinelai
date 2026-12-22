import { useNavigate } from 'react-router-dom';
import {
  ArrowUpRight,
  CheckCircle2,
  Clock,
  Crosshair,
  Fingerprint,
  RotateCcw,
  ShieldAlert,
  ShieldX,
  Sparkles,
} from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { api, errorMessage } from '../api/client';
import type { AlertOut, AlertStatus, FeatureContribution } from '../api/types';
import { activeFeatures, alertEntityList, alertFeatureContributions, labelDisplayName } from '../lib/analytics';
import { categoryMeta, featureLabel } from '../lib/constants';
import { formatDateTime, formatPercent, formatRelative, formatScore } from '../lib/format';
import type { ToastContextValue } from './Toast';
import { useToast } from './Toast';
import { FeatureImpactChart } from './charts';
import {
  AlertStatusBadge,
  Badge,
  CategoryBadge,
  Confidence,
  CopyButton,
  Drawer,
  JsonBlock,
  KeyValue,
  Markdown,
  SeverityBadge,
  SourceBadge,
} from './ui';

interface StatusAction {
  status: AlertStatus;
  label: string;
  icon: typeof CheckCircle2;
  tone: string;
  busy: boolean;
}

const ACTIONS: Omit<StatusAction, 'busy'>[] = [
  { status: 'acknowledged', label: 'Acknowledge', icon: Crosshair, tone: '#a78bfa' },
  { status: 'resolved', label: 'Resolve', icon: CheckCircle2, tone: '#34d399' },
  { status: 'false_positive', label: 'False positive', icon: ShieldX, tone: '#94a3b8' },
];

function notifyUpdated(toast: ToastContextValue, updated: AlertOut, status: AlertStatus): void {
  if (status === 'false_positive') {
    toast.success('Marked as false positive. Incident membership was recalculated.');
  } else if (status === 'acknowledged') {
    toast.success('Alert acknowledged.');
  } else if (status === 'resolved') {
    toast.success('Alert resolved.');
  } else {
    toast.success(updated.incident_id ? 'Alert reopened and re-correlated.' : 'Alert reopened.');
  }
}

export function AlertDrawer({
  alert,
  onClose,
  onUpdated,
  onOpenIncident,
}: {
  alert: AlertOut | null;
  onClose: () => void;
  onUpdated: (updated: AlertOut) => void;
  onOpenIncident?: (incidentId: string) => void;
}) {
  const toast = useToast();
  const navigate = useNavigate();
  const [busy, setBusy] = useState<AlertStatus | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setError(null);
    setBusy(null);
  }, [alert?.id]);

  const contributions = useMemo<FeatureContribution[]>(() => (alert ? alertFeatureContributions(alert) : []), [alert]);
  const signals = useMemo(() => {
    if (!alert) return [];
    if (contributions.length) return [];
    return activeFeatures(alert.evidence?.features as Record<string, number> | undefined)
      .sort((a, b) => Math.abs(b.value) - Math.abs(a.value))
      .slice(0, 9);
  }, [alert, contributions.length]);

  if (!alert) return null;

  const category = categoryMeta(alert.category);
  const ml = alert.explanation?.ml_context ?? alert.evidence?.ml;
  const matched = alert.explanation?.matched_indicator;
  const entities = alertEntityList(alert);
  const evidence = alert.evidence ?? {};
  const hasIncident = Boolean(alert.incident_id);

  const changeStatus = async (status: AlertStatus) => {
    setBusy(status);
    setError(null);
    try {
      const updated = await api.updateAlert(alert.id, status);
      notifyUpdated(toast, updated, status);
      onUpdated(updated);
    } catch (cause) {
      const message = errorMessage(cause);
      setError(message);
      toast.error(message);
    } finally {
      setBusy(null);
    }
  };

  const openIncident = () => {
    if (!alert.incident_id) return;
    onClose();
    if (onOpenIncident) onOpenIncident(alert.incident_id);
    else navigate(`/incidents/${alert.incident_id}`);
  };

  const footer = (
    <>
      <div className="drawer-action-row">
        {alert.status === 'false_positive' ? (
          <button
            type="button"
            className="btn btn-primary btn-sm"
            disabled={busy !== null}
            onClick={() => changeStatus('open')}
          >
            <RotateCcw size={14} /> Restore &amp; re-correlate
          </button>
        ) : (
          ACTIONS.map((action) => {
            const Icon = action.icon;
            const active = alert.status === action.status;
            return (
              <button
                key={action.status}
                type="button"
                className="btn btn-ghost btn-sm"
                style={{ color: action.tone }}
                disabled={busy !== null || active}
                onClick={() => changeStatus(action.status)}
              >
                <Icon size={14} /> {busy === action.status ? 'Updating…' : action.label}
              </button>
            );
          })
        )}
      </div>
      {alert.status === 'false_positive' && (
        <p className="drawer-footnote">This alert is detached from its incident. Restoring it triggers correlation again.</p>
      )}
      {alert.status !== 'false_positive' && alert.status !== 'open' && (
        <button
          type="button"
          className="link-btn"
          disabled={busy !== null}
          onClick={() => changeStatus('open')}
        >
          <RotateCcw size={12} /> Reopen alert
        </button>
      )}
    </>
  );

  return (
    <Drawer
      title={
        <span className="drawer-title-row">
          <SeverityBadge severity={alert.severity} />
          <span>{alert.title}</span>
        </span>
      }
      subtitle={
        <span className="drawer-sub-row">
          <SourceBadge source={alert.source} />
          <AlertStatusBadge status={alert.status} />
          <CategoryBadge category={alert.category} short={false} />
          <span className="muted">{formatRelative(alert.created_at)}</span>
        </span>
      }
      onClose={onClose}
      footer={footer}
      width={620}
    >
      {error && <div className="inline-error">{error}</div>}

      <section className="drawer-section">
        <p className="lead-text">{alert.description}</p>
      </section>

      <section className="drawer-section">
        <h3>Detection overview</h3>
        <dl className="kv-grid">
          <KeyValue label="Confidence">
            <Confidence value={alert.confidence} />
          </KeyValue>
          <KeyValue label="Tactic / technique">
            <span>{alert.tactic || category.tactic || '—'}</span>
            {alert.technique_id && (
              <div className="sub-line">
                <code>{alert.technique_id}</code> {alert.technique_name ?? category.techniqueName}
              </div>
            )}
          </KeyValue>
          <KeyValue label="Kill-chain stage">
            {category.short} {alert.stage_order ? `· stage ${alert.stage_order}` : ''}
          </KeyValue>
          <KeyValue label="Detected at">{formatDateTime(alert.created_at)}</KeyValue>
          <KeyValue label="Alert ID">
            <span className="mono-id">{alert.id}</span>
          </KeyValue>
          <KeyValue label="Source event">
            <span className="mono-id">{alert.event_id ?? '—'}</span>
          </KeyValue>
        </dl>
        {hasIncident && onOpenIncident && (
          <button type="button" className="incident-link" onClick={openIncident}>
            <ShieldAlert size={15} />
            <span>
              Correlated into incident <code>{alert.incident_id}</code>
            </span>
            <ArrowUpRight size={15} />
          </button>
        )}
        {!hasIncident && alert.status !== 'false_positive' && (
          <p className="muted small">Not linked to an incident yet — it does not currently meet the correlation threshold.</p>
        )}
      </section>

      {entities.length > 0 && (
        <section className="drawer-section">
          <h3>Entities</h3>
          <div className="entity-groups">
            {(['ips', 'domains', 'hosts', 'users'] as const).map((group) => {
              const values = alert.entities?.[group] ?? [];
              if (!values.length) return null;
              return (
                <div className="entity-group" key={group}>
                  <span className="entity-kind">{group === 'ips' ? 'IPs' : group}</span>
                  <div className="chip-row">
                    {values.map((value) => (
                      <span className="mono-chip" key={`${group}-${value}`}>
                        {value}
                      </span>
                    ))}
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      )}

      <section className="drawer-section">
        <h3>
          <Sparkles size={15} /> Why this fired
        </h3>
        {alert.explanation?.reason && (
          <div className="reason-box">
            <Fingerprint size={15} />
            <code>{alert.explanation.reason}</code>
          </div>
        )}
        {matched && (
          <div className="intel-match">
            <div className="intel-match-head">
              <Badge color="#fb923c" bg="rgba(251,146,60,.15)">
                Threat-intel match
              </Badge>
              <span className="muted">
                {String(matched.indicator_type ?? 'indicator')} · {String(matched.threat_type ?? 'unknown')} ·{' '}
                {String(matched.confidence ?? '—')}% confidence
              </span>
            </div>
            <code className="mono-value">{String(matched.value ?? '')}</code>
            {matched.description ? <p>{String(matched.description)}</p> : null}
            <p className="muted small">
              Source: {String(matched.source ?? '—')}
              {Array.isArray(matched.tags) && matched.tags.length > 0 ? ` · tags: ${matched.tags.join(', ')}` : ''}
            </p>
          </div>
        )}
        {alert.explanation?.summary && <Markdown>{alert.explanation.summary}</Markdown>}
        {ml && (
          <div className="ml-context">
            <div>
              <span className="ml-context-label">Classifier</span>
              <strong>{labelDisplayName(ml.predicted_label ?? 'benign')}</strong>
              <span className="muted">{formatPercent(ml.classifier_confidence, 0)} confidence</span>
            </div>
            <div>
              <span className="ml-context-label">Anomaly score</span>
              <strong style={{ color: ml.is_anomaly ? '#fb7185' : '#e2e8f0' }}>{formatScore(ml.anomaly_score, 3)}</strong>
              <span className="muted">{ml.is_anomaly ? 'flagged anomalous' : 'within baseline'}</span>
            </div>
          </div>
        )}
        {contributions.length > 0 && (
          <div className="explain-block">
            <h4>Feature contributions</h4>
            <p className="muted small">
              {alert.explanation?.method === 'occlusion'
                ? 'Occlusion impact on the predicted class probability — higher positive values push toward the attack label.'
                : 'Deviation of each feature from the benign baseline.'}
            </p>
            <FeatureImpactChart items={contributions.slice(0, 6)} />
          </div>
        )}
        {signals.length > 0 && (
          <div className="explain-block">
            <h4>Key signal values</h4>
            <div className="signal-grid">
              {signals.map((signal) => (
                <div className="signal-cell" key={signal.feature}>
                  <span>{featureLabel(signal.feature)}</span>
                  <strong>{Number.isInteger(signal.value) ? signal.value : formatScore(signal.value, 3)}</strong>
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      <section className="drawer-section">
        <h3>
          <Clock size={15} /> Evidence
        </h3>
        <dl className="kv-grid">
          <KeyValue label="Event time">{formatDateTime(evidence.timestamp)}</KeyValue>
          <KeyValue label="Host / user">
            {evidence.host ?? '—'} {evidence.user ? `/ ${evidence.user}` : ''}
          </KeyValue>
          <KeyValue label="Source IP">{evidence.source_ip ?? '—'}</KeyValue>
          <KeyValue label="Destination">
            {evidence.dest_ip ?? '—'}
            {evidence.dest_port ? `:${evidence.dest_port}` : ''} {evidence.protocol ? `(${evidence.protocol})` : ''}
          </KeyValue>
          <KeyValue label="Process">{evidence.process ?? '—'}</KeyValue>
          <KeyValue label="Action">{evidence.action ?? '—'}</KeyValue>
        </dl>
        {evidence.message && (
          <div className="evidence-block">
            <div className="evidence-head">
              <span>Observed telemetry</span>
              <CopyButton value={String(evidence.message)} label="Message" />
            </div>
            <pre className="log-snippet">{String(evidence.message)}</pre>
          </div>
        )}
        {evidence.raw && <JsonBlock value={String(evidence.raw)} label="Raw event payload" />}
        {alert.evidence && Object.keys(alert.evidence).length > 0 && (
          <details className="json-block">
            <summary>Alert evidence JSON</summary>
            <pre>{JSON.stringify(alert.evidence, null, 2)}</pre>
          </details>
        )}
      </section>
    </Drawer>
  );
}
