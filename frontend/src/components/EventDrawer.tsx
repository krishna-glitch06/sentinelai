import { Activity, BrainCircuit, Clock, Fingerprint } from 'lucide-react';
import { useMemo } from 'react';
import type { EventOut } from '../api/types';
import {
  activeFeatures,
  anomalyColor,
  labelDisplayName,
  topContributions,
} from '../lib/analytics';
import { featureLabel } from '../lib/constants';
import {
  formatBytes,
  formatDateTime,
  formatDuration,
  formatPercent,
  formatScore,
} from '../lib/format';
import { FeatureImpactChart } from './charts';
import {
  Badge,
  CategoryBadge,
  Confidence,
  CopyButton,
  Drawer,
  JsonBlock,
  KeyValue,
  Markdown,
  Meter,
} from './ui';

export function EventDrawer({ event, onClose }: { event: EventOut | null; onClose: () => void }) {
  const contributions = useMemo(
    () => (event ? topContributions(event.explanation?.top_features, 6) : []),
    [event],
  );
  const signals = useMemo(() => {
    if (!event || contributions.length) return [];
    return activeFeatures(event.features)
      .sort((a, b) => Math.abs(b.value) - Math.abs(a.value))
      .slice(0, 10);
  }, [event, contributions.length]);

  if (!event) return null;
  const isBenign = event.predicted_label === 'benign';
  const explanation = event.explanation ?? {};
  const raw = event.raw || event.message;

  return (
    <Drawer
      title={
        <span className="drawer-title-row">
          {isBenign ? (
            <Badge color="#94a3b8" bg="rgba(148,163,184,.14)">Benign</Badge>
          ) : (
            <CategoryBadge category={event.predicted_label} short />
          )}
          <span>{event.host ?? event.source_type} event</span>
        </span>
      }
      subtitle={
        <span className="drawer-sub-row">
          <span className="muted">{event.source_type}</span>
          <span className="muted">·</span>
          <span>{formatDateTime(event.timestamp)}</span>
          {event.is_anomaly && (
            <Badge color="#fb7185" bg="rgba(251,113,133,.14)">
              Anomaly {formatScore(event.anomaly_score)}
            </Badge>
          )}
        </span>
      }
      onClose={onClose}
      width={620}
      footer={
        <div className="drawer-action-row">
          <CopyButton value={raw} label="Raw event" />
          <button type="button" className="btn btn-ghost btn-sm" onClick={onClose}>
            Close
          </button>
        </div>
      }
    >
      <section className="drawer-section">
        <h3>
          <Activity size={15} /> Event overview
        </h3>
        <dl className="kv-grid">
          <KeyValue label="Event ID">
            <span className="mono-id">{event.id}</span>
          </KeyValue>
          <KeyValue label="Batch">
            <span className="mono-id">{event.batch_id}</span>
          </KeyValue>
          <KeyValue label="Timestamp">{formatDateTime(event.timestamp)}</KeyValue>
          <KeyValue label="Source type">{event.source_type}</KeyValue>
          <KeyValue label="Host / user">
            {event.host ?? '—'} {event.user ? `/ ${event.user}` : ''}
          </KeyValue>
          <KeyValue label="Source IP">{event.source_ip ?? '—'}</KeyValue>
          <KeyValue label="Destination">
            {event.dest_ip ?? '—'}
            {event.dest_port ? `:${event.dest_port}` : ''} {event.protocol ? `(${event.protocol})` : ''}
          </KeyValue>
          <KeyValue label="Process / action">
            {event.process ?? '—'} {event.action ? `· ${event.action}` : ''}
          </KeyValue>
          <KeyValue label="Traffic">
            {formatBytes(event.bytes_in)} in · {formatBytes(event.bytes_out)} out
          </KeyValue>
          <KeyValue label="Duration">{formatDuration(event.duration_sec * 1000)}</KeyValue>
          <KeyValue label="Severity hint">{event.severity_hint ?? '—'}</KeyValue>
        </dl>
      </section>

      <section className="drawer-section">
        <h3>
          <BrainCircuit size={15} /> Model assessment
        </h3>
        <div className="model-assessment">
          <div className="assessment-card">
            <span className="assessment-label">Predicted class</span>
            <strong>{labelDisplayName(event.predicted_label)}</strong>
            <Confidence value={event.classifier_confidence} />
            <span className="muted small">Classifier confidence {formatPercent(event.classifier_confidence, 1)}</span>
          </div>
          <div className="assessment-card">
            <span className="assessment-label">Anomaly detector</span>
            <strong style={{ color: anomalyColor(event.anomaly_score) }}>
              {event.is_anomaly ? 'Anomalous' : 'Within baseline'}
            </strong>
            <Meter value={event.anomaly_score} color={anomalyColor(event.anomaly_score)} showValue />
            <span className="muted small">IsolationForest score {formatScore(event.anomaly_score, 3)}</span>
          </div>
        </div>
        {explanation.summary && <Markdown>{explanation.summary}</Markdown>}
        {explanation.method && (
          <p className="muted small">
            Explanation method: <code>{explanation.method}</code>
            {explanation.baseline ? ` · baseline: ${explanation.baseline}` : ''}
          </p>
        )}
        {contributions.length > 0 && (
          <div className="explain-block">
            <h4>
              <Fingerprint size={14} /> Feature contributions
            </h4>
            <FeatureImpactChart items={contributions} />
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
          <Clock size={15} /> Telemetry
        </h3>
        {event.message && (
          <div className="evidence-block">
            <div className="evidence-head">
              <span>Normalised message</span>
              <CopyButton value={event.message} label="Message" />
            </div>
            <pre className="log-snippet">{event.message}</pre>
          </div>
        )}
        {event.raw && event.raw !== event.message && (
          <div className="evidence-block">
            <div className="evidence-head">
              <span>Raw log line</span>
              <CopyButton value={event.raw} label="Raw" />
            </div>
            <pre className="log-snippet">{event.raw}</pre>
          </div>
        )}
        {Object.keys(event.features ?? {}).length > 0 && (
          <JsonBlock value={event.features} label="17-feature vector" />
        )}
        <JsonBlock value={explanation} label="Explanation JSON" />
      </section>
    </Drawer>
  );
}
