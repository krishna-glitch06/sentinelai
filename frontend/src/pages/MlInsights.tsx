import {
  Activity,
  BrainCircuit,
  CheckCircle2,
  Crosshair,
  Database,
  FlaskConical,
  Gauge,
  Grid3X3,
  Layers,
  Radar,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  Target,
} from 'lucide-react';
import { useMemo, useState, type CSSProperties } from 'react';
import { api } from '../api/client';
import type { EventOut, FeatureContribution, MlInsights as MlInsightsData, ModelInfo } from '../api/types';
import { BarList, ColumnChart, DonutChart, FeatureImpactChart } from '../components/charts';
import { EventDrawer } from '../components/EventDrawer';
import {
  Badge,
  Card,
  CategoryBadge,
  Confidence,
  EmptyState,
  ErrorState,
  Loading,
  Meter,
  SeverityBadge,
  SourceBadge,
  StatCard,
} from '../components/ui';
import { useAsync } from '../hooks/useAsync';
import {
  anomalyColor,
  categorySeries,
  labelSeries,
  severityBreakdown,
  sourceBreakdown,
  topContributions,
} from '../lib/analytics';
import { categoryMeta, sourceMeta } from '../lib/constants';
import {
  formatDateTime,
  formatNumber,
  formatPercent,
  formatScore,
  truncate,
} from '../lib/format';

function ModelSection({ model }: { model: ModelInfo }) {
  const { metrics, confusion_matrix: confusion } = model;
  const matrix = confusion.matrix ?? [];
  const labels = confusion.labels ?? model.classes ?? [];
  const maxCell = useMemo(() => Math.max(1, ...matrix.flat().map((value) => Number(value) || 0)), [matrix]);

  const featureData = model.feature_importances.map((item) => ({
    key: item.feature,
    label: item.label,
    value: Number(item.importance.toFixed(4)),
    color: '#a78bfa',
  }));

  const anomaly = model.anomaly;

  return (
    <div className="page-stack">
      <div className="stats-grid ml-metrics-grid">
        <StatCard
          label="Test accuracy"
          value={formatPercent(metrics.accuracy, 1)}
          hint={`${formatNumber(model.test_samples)} hold-out rows · ${formatNumber(model.training_samples)} training rows`}
          icon={Target}
          tone="#34d399"
        />
        <StatCard
          label="Macro F1"
          value={formatScore(metrics.f1_macro, 3)}
          hint="Unweighted mean across all 8 classes"
          icon={Gauge}
          tone="#a78bfa"
        />
        <StatCard
          label="Macro precision"
          value={formatScore(metrics.precision_macro, 3)}
          hint={`Macro recall ${formatScore(metrics.recall_macro, 3)}`}
          icon={Crosshair}
          tone="#22d3ee"
        />
        <StatCard
          label="Training rows"
          value={formatNumber(model.training_samples)}
          hint={`${model.classes.length} classes · ${formatNumber(model.test_samples)} test rows`}
          icon={Database}
          tone="#fb923c"
        />
      </div>

      <Card
        title="Model card"
        subtitle="Models are trained reproducibly in-process so results do not depend on committed binary artefacts"
        icon={FlaskConical}
        actions={<Badge color="#34d399" bg="rgba(52,211,153,.14)"><CheckCircle2 size={12} /> Trained</Badge>}
      >
        <div className="model-card-grid">
          <div className="model-fact">
            <span className="fact-label">Attack classifier</span>
            <strong>{model.classifier}</strong>
            <span className="muted small">Supervised multi-class model over the 17-feature contract</span>
          </div>
          <div className="model-fact">
            <span className="fact-label">Anomaly detector</span>
            <strong>{model.anomaly_detector}</strong>
            <span className="muted small">{anomaly.trained_on}</span>
          </div>
          <div className="model-fact">
            <span className="fact-label">Trained at</span>
            <strong>{formatDateTime(model.trained_at)}</strong>
            <span className="muted small">{model.training_policy}</span>
          </div>
          <div className="model-fact">
            <span className="fact-label">Library versions</span>
            <strong className="model-libs">
              {Object.entries(model.library_versions).map(([name, version]) => (
                <span key={name}>
                  {name} <em>{version}</em>
                </span>
              ))}
            </strong>
          </div>
        </div>

        <div className="model-class-list">
          <span className="fact-label">Classifier output classes</span>
          <div className="chip-row">
            {model.classes.map((label) => (
              <span className="class-chip" key={label}>
                <span
                  className="legend-dot"
                  style={{ background: label === 'benign' ? '#64748b' : categoryMeta(label).color }}
                />
                {label === 'benign' ? 'Benign' : categoryMeta(label).label}
                <code>{label}</code>
              </span>
            ))}
          </div>
        </div>

        <div className="threshold-grid">
          <div className="threshold-card">
            <span className="fact-label">ML classifier alert threshold</span>
            <strong>{formatScore(model.thresholds.ml_classifier, 2)}</strong>
            <Meter value={model.thresholds.ml_classifier} color="#a78bfa" height={5} />
            <span className="muted small">Non-benign predictions below this confidence are scored but not alerted.</span>
          </div>
          <div className="threshold-card">
            <span className="fact-label">Anomaly alert threshold</span>
            <strong>{formatScore(model.thresholds.anomaly, 2)}</strong>
            <Meter value={model.thresholds.anomaly} color="#f472b6" height={5} />
            <span className="muted small">
              Contamination {formatPercent(anomaly.contamination, 0)} · score threshold {formatScore(anomaly.score_threshold, 2)} ·{' '}
              {anomaly.score_calibration}
            </span>
          </div>
        </div>
      </Card>

      <div className="ml-split">
        <Card
          title="Per-class performance"
          subtitle="Precision, recall and F1 on the hold-out test split"
          icon={Layers}
        >
          <div className="table-wrap">
            <table className="data-table metric-table">
              <thead>
                <tr>
                  <th>Class</th>
                  <th>Precision</th>
                  <th>Recall</th>
                  <th>F1</th>
                  <th>Support</th>
                </tr>
              </thead>
              <tbody>
                {metrics.per_class.map((row) => {
                  const label = row.label === 'benign' ? 'Benign' : categoryMeta(row.label).label;
                  const color = row.label === 'benign' ? '#64748b' : categoryMeta(row.label).color;
                  return (
                    <tr key={row.label}>
                      <td>
                        <span className="class-cell">
                          <span className="legend-dot" style={{ background: color }} />
                          <span>
                            <strong>{label}</strong>
                            <span className="cell-sub mono-small">{row.label}</span>
                          </span>
                        </span>
                      </td>
                      <td className="metric-cell">
                        <Meter value={row.precision} color={color} showValue height={5} />
                      </td>
                      <td className="metric-cell">
                        <Meter value={row.recall} color={color} showValue height={5} />
                      </td>
                      <td className="metric-cell">
                        <Meter value={row.f1} color={color} showValue height={5} />
                      </td>
                      <td className="mono-small">{formatNumber(row.support)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <p className="table-hint">
            The bundled training pipeline uses a deterministic synthetic corpus (<code>scripts/train_models.py</code>).
            Perfect hold-out scores confirm pipeline correctness on generated archetypes — production accuracy depends
            on retraining with real labelled telemetry.
          </p>
        </Card>

        <Card
          title="Feature importance"
          subtitle="Gini importance of each engineered feature in the RandomForest"
          icon={BrainCircuit}
        >
          <BarList data={featureData} maxRows={12} />
        </Card>
      </div>

      <Card
        title="Confusion matrix"
        subtitle={`Hold-out predictions across ${labels.length} classes (rows = actual, columns = predicted)`}
        icon={Grid3X3}
      >
        <div className="confusion-wrap">
          <table className="confusion-table">
            <thead>
              <tr>
                <th className="confusion-corner">
                  <span>actual ↓</span>
                  <span>predicted →</span>
                </th>
                {labels.map((label) => (
                  <th key={label} title={label === 'benign' ? 'Benign' : categoryMeta(label).label}>
                    {label === 'benign' ? 'Benign' : categoryMeta(label).short}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {matrix.map((row, rowIndex) => {
                const rowLabel = labels[rowIndex] ?? `row-${rowIndex}`;
                const rowTotal = row.reduce((sum, value) => sum + (Number(value) || 0), 0) || 1;
                return (
                  <tr key={rowLabel}>
                    <th scope="row" title={rowLabel === 'benign' ? 'Benign' : categoryMeta(rowLabel).label}>
                      {rowLabel === 'benign' ? 'Benign' : categoryMeta(rowLabel).short}
                    </th>
                    {row.map((value, colIndex) => {
                      const count = Number(value) || 0;
                      const isDiagonal = rowIndex === colIndex;
                      const intensity = count === 0 ? 0 : 0.16 + 0.84 * (count / maxCell);
                      return (
                        <td
                          key={`${rowLabel}-${labels[colIndex] ?? colIndex}`}
                          className={`confusion-cell ${isDiagonal ? 'correct' : count > 0 ? 'incorrect' : 'zero'}`}
                          style={
                            count > 0
                              ? {
                                  background: isDiagonal
                                    ? `rgba(52, 211, 153, ${intensity})`
                                    : `rgba(244, 63, 94, ${intensity})`,
                                }
                              : undefined
                          }
                          title={`Actual ${rowLabel} → predicted ${labels[colIndex] ?? colIndex}: ${count} (${formatPercent(
                            count / rowTotal,
                            1,
                          )} of row)`}
                        >
                          {count}
                        </td>
                      );
                    })}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <div className="confusion-legend">
          <span>
            <span className="confusion-swatch correct" /> Correct prediction
          </span>
          <span>
            <span className="confusion-swatch incorrect" /> Misclassification
          </span>
          <span className="muted small">Darker cells indicate higher counts. Hover for row percentages.</span>
        </div>
      </Card>

      <Card
        title="Feature contract"
        subtitle="The 17 engineered features shared by training, inference, rules and explanations"
        icon={Layers}
      >
        <div className="table-wrap">
          <table className="data-table contract-table">
            <thead>
              <tr>
                <th>#</th>
                <th>Feature</th>
                <th>Description</th>
                <th>Importance</th>
              </tr>
            </thead>
            <tbody>
              {model.feature_contract.map((item, index) => (
                <tr key={item.name}>
                  <td className="mono-small muted">{String(index + 1).padStart(2, '0')}</td>
                  <td>
                    <strong>{item.label}</strong>
                    <span className="cell-sub mono-small">{item.name}</span>
                  </td>
                  <td className="contract-desc">{item.description}</td>
                  <td className="imp-cell">
                    <Meter value={Math.min(1, item.importance * 6)} color="#a78bfa" height={5} />
                    <span className="mono-small">{item.importance.toFixed(4)}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}

function WorkspaceSection({ insights, onSelectEvent }: { insights: MlInsightsData; onSelectEvent: (event: EventOut) => void }) {
  const labelData = labelSeries(insights.predicted_distribution);
  const categoryData = categorySeries(
    insights.alerts_by_category.map((item) => ({ key: item.category, label: item.label, count: item.count })),
  );
  const sourceData = sourceBreakdown(
    Object.fromEntries(insights.alerts_by_source.map((item) => [item.source, item.count])),
  ).map((item) => ({ key: item.key, label: item.label, value: item.value, color: item.color }));
  const severityData = severityBreakdown(insights.alerts_by_severity).map((item) => ({
    key: item.key,
    label: item.label,
    value: item.count,
    color: item.color,
  }));
  const histogram = insights.alert_confidence_histogram.map((bucket) => ({
    label: bucket.bucket,
    value: bucket.count,
    color: '#22d3ee',
  }));

  return (
    <div className="page-stack">
      <div className="stats-grid ml-metrics-grid">
        <StatCard
          label="Events scored"
          value={formatNumber(insights.events_total)}
          hint={`${formatNumber(insights.anomalies)} flags · ${formatPercent(insights.anomaly_rate, 1)} anomaly rate`}
          icon={Activity}
          tone="#22d3ee"
        />
        <StatCard
          label="Mean anomaly score"
          value={formatScore(insights.mean_anomaly_score, 3)}
          hint={`Max ${formatScore(insights.max_anomaly_score, 3)} · alert threshold ${formatScore(insights.thresholds.anomaly, 2)}`}
          icon={Radar}
          tone="#f472b6"
        />
        <StatCard
          label="Alerts raised"
          value={formatNumber(insights.alerts_total)}
          hint={`ML alerts require classifier confidence ≥ ${formatScore(insights.thresholds.ml_classifier, 2)}`}
          icon={ShieldAlert}
          tone="#fb923c"
        />
        <StatCard
          label="Anomalous share"
          value={formatPercent(insights.anomaly_rate, 1)}
          hint="Share of ingested events above the anomaly score threshold"
          icon={Gauge}
          tone="#a78bfa"
        />
      </div>

      <div className="dashboard-charts">
        <Card title="Predicted label distribution" subtitle="All ingested events by classifier output" icon={BrainCircuit}>
          <BarList data={labelData} />
        </Card>
        <Card title="Alert confidence histogram" subtitle="Confidence distribution across raised alerts" icon={Gauge}>
          <ColumnChart data={histogram} height={140} barWidth={30} color="#22d3ee" />
          <p className="muted small chart-note">
            Confidence combines rule strength, classifier probability or intel-match confidence depending on source.
          </p>
        </Card>
        <Card title="Alert sources and severity" subtitle="Which detection layers fired in this workspace" icon={Layers}>
          <div className="stacked-charts">
            <DonutChart
              data={sourceData}
              centerLabel="detections"
              centerValue={formatNumber(insights.alerts_total)}
              size={160}
            />
            <div className="severity-mini-list">
              {severityData.length === 0 && <span className="muted small">No alerts yet.</span>}
              {severityData.map((item) => (
                <div className="severity-mini" key={item.key}>
                  <SeverityBadge severity={item.key} />
                  <div className="severity-mini-bar">
                    <span style={{ width: `${insights.alerts_total ? (item.value / insights.alerts_total) * 100 : 0}%`, background: item.color }} />
                  </div>
                  <span className="mono-small">{item.value}</span>
                </div>
              ))}
            </div>
          </div>
        </Card>
      </div>

      <div className="ml-split">
        <Card title="Alerts by category" subtitle="Behaviour families that generated detections" icon={Radar}>
          <BarList data={categoryData} />
          {insights.alerts_by_source.length > 0 && (
            <div className="source-count-row">
              {insights.alerts_by_source.map((item) => (
                <span className="source-count" key={item.source} title={sourceMeta(item.source).description}>
                  <SourceBadge source={item.source} /> <strong>{item.count}</strong>
                </span>
              ))}
            </div>
          )}
        </Card>

        <Card
          title="Highest anomaly scores"
          subtitle="Most unusual events with the features that drove their anomaly score"
          icon={Sparkles}
        >
          {insights.top_anomalies.length === 0 ? (
            <EmptyState
              icon={Radar}
              title="No scored events yet"
              description="Ingest telemetry in the Log Analyzer to see anomaly explanations here."
            />
          ) : (
            <ul className="anomaly-list">
              {insights.top_anomalies.map((item) => {
                const event = item.event;
                const contributions: FeatureContribution[] = topContributions(item.top_features, 4);
                return (
                  <li key={event.id}>
                    <button type="button" className="anomaly-item" onClick={() => onSelectEvent(event)}>
                      <div className="anomaly-head">
                        <div className="chip-row">
                          <Badge color={anomalyColor(event.anomaly_score)} bg={`${anomalyColor(event.anomaly_score)}1f`}>
                            anomaly {formatScore(event.anomaly_score, 3)}
                          </Badge>
                          {event.is_anomaly && (
                            <Badge color="#f472b6" bg="rgba(244,114,182,.15)">
                              flagged
                            </Badge>
                          )}
                          {event.predicted_label !== 'benign' && <CategoryBadge category={event.predicted_label} />}
                          <SeverityBadge severity={event.severity_hint ?? 'low'} dot={false} />
                        </div>
                        <span className="muted small mono-small">{formatDateTime(event.timestamp)}</span>
                      </div>
                      <p className="anomaly-message">{truncate(event.message, 140)}</p>
                      <div className="anomaly-meta">
                        <span>
                          <strong>Host</strong> {event.host ?? '—'}
                        </span>
                        <span>
                          <strong>User</strong> {event.user ?? '—'}
                        </span>
                        <span>
                          <strong>Source</strong> {event.source_ip ?? '—'}
                        </span>
                        <span>
                          <strong>Destination</strong>{' '}
                          {event.dest_ip ? `${event.dest_ip}${event.dest_port ? `:${event.dest_port}` : ''}` : '—'}
                        </span>
                      </div>
                      <div className="anomaly-signals">
                        <Confidence value={event.classifier_confidence} />
                        <span className="muted small">
                          predicted <strong>{event.predicted_label}</strong>
                        </span>
                      </div>
                      {contributions.length > 0 && (
                        <div className="anomaly-features">
                          <FeatureImpactChart items={contributions} />
                        </div>
                      )}
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </Card>
      </div>

      <Card title="How detection works" subtitle="Three complementary layers reduce blind spots" icon={Sparkles}>
        <div className="pipeline-grid">
          <div className="pipeline-step" style={{ '--tone': '#a78bfa' } as CSSProperties}>
            <div className="pipeline-num">01</div>
            <span className="pipeline-icon">
              <BrainCircuit size={18} />
            </span>
            <h4>Supervised classifier</h4>
            <p>
              RandomForest trained on engineered behavioural features assigns one of seven attack classes or benign,
              with calibrated confidence. High-confidence attack predictions become ML alerts.
            </p>
            <span className="pipeline-meta">Threshold {formatScore(insights.thresholds.ml_classifier, 2)}</span>
          </div>
          <div className="pipeline-step" style={{ '--tone': '#f472b6' } as CSSProperties}>
            <div className="pipeline-num">02</div>
            <span className="pipeline-icon">
              <Radar size={18} />
            </span>
            <h4>Unsupervised anomaly model</h4>
            <p>
              IsolationForest learned from benign-only traffic flags events that deviate from the baseline, catching
              novel behaviour the classifier has never seen.
            </p>
            <span className="pipeline-meta">Threshold {formatScore(insights.thresholds.anomaly, 2)}</span>
          </div>
          <div className="pipeline-step" style={{ '--tone': '#22d3ee' } as CSSProperties}>
            <div className="pipeline-num">03</div>
            <span className="pipeline-icon">
              <ShieldAlert size={18} />
            </span>
            <h4>Deterministic rules &amp; intel</h4>
            <p>
              Explicit behavioural rules and threat-feed matches provide high-precision alerts that are easy to
              explain and audit alongside the model outputs.
            </p>
            <span className="pipeline-meta">Rule engine · threat intel</span>
          </div>
        </div>
      </Card>
    </div>
  );
}

export function MlInsights() {
  const [selectedEvent, setSelectedEvent] = useState<EventOut | null>(null);
  const [view, setView] = useState<'model' | 'workspace'>('model');

  const model = useAsync<ModelInfo>((signal) => api.model(signal), []);
  const insights = useAsync<MlInsightsData>((signal) => api.insights(8, signal), []);

  const refreshAll = () => {
    model.refresh();
    insights.refresh();
  };

  return (
    <div className="page-stack">
      <div className="section-switch-row">
        <div className="segmented" role="tablist" aria-label="ML insights view">
          <button
            type="button"
            role="tab"
            aria-selected={view === 'model'}
            className={`segment ${view === 'model' ? 'active' : ''}`}
            onClick={() => setView('model')}
          >
            <FlaskConical size={14} /> Model card &amp; evaluation
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={view === 'workspace'}
            className={`segment ${view === 'workspace' ? 'active' : ''}`}
            onClick={() => setView('workspace')}
          >
            <Activity size={14} /> Workspace signals
          </button>
        </div>
        <button type="button" className="btn btn-ghost btn-sm" onClick={refreshAll}>
          <RefreshCw size={14} className={model.loading || insights.loading ? 'spin' : ''} /> Refresh
        </button>
      </div>

      {view === 'model' && (
        <>
          {model.error && !model.data && <ErrorState message={model.error} onRetry={model.refresh} />}
          {!model.data && model.loading && <Loading label="Loading model card…" />}
          {model.data && <ModelSection model={model.data} />}
        </>
      )}

      {view === 'workspace' && (
        <>
          {insights.error && !insights.data && <ErrorState message={insights.error} onRetry={insights.refresh} />}
          {!insights.data && insights.loading && <Loading label="Loading detection signals…" />}
          {insights.data && (
            <WorkspaceSection insights={insights.data} onSelectEvent={(event) => setSelectedEvent(event)} />
          )}
        </>
      )}

      <EventDrawer event={selectedEvent} onClose={() => setSelectedEvent(null)} />
    </div>
  );
}
