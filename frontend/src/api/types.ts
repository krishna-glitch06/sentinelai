/** TypeScript contracts mirroring the SentinelAI FastAPI schemas. */

export type Severity = 'low' | 'medium' | 'high' | 'critical';
export type AlertStatus = 'open' | 'acknowledged' | 'resolved' | 'false_positive';
export type IncidentStatus = 'open' | 'investigating' | 'contained' | 'resolved';
export type IngestFormat = 'auto' | 'syslog' | 'json' | 'csv' | 'zeek';
export type Verdict = 'malicious' | 'suspicious' | 'unknown' | 'informational';
export type Priority = 'Immediate' | 'Short-term' | 'Long-term';

export type QueryValue = string | number | boolean | null | undefined;

export interface HealthOut {
  status: string;
  version: string;
  database: string;
  ml_ready: boolean;
}

export interface MetaOut {
  name: string;
  version: string;
  environment: string;
  llm_enabled: boolean;
  nvd_enabled: boolean;
  auto_seed: boolean;
  demo_seeded: boolean;
  alert_thresholds: { ml_classifier: number; anomaly: number };
  capabilities: string[];
}

// ---------------------------------------------------------------------------
// Events & ingestion
// ---------------------------------------------------------------------------
export interface FeatureContribution {
  feature: string;
  label: string;
  value: number;
  baseline: number;
  impact: number;
  z_score: number;
  direction: string;
}

export interface EventExplanation {
  method?: string;
  impact_kind?: string;
  predicted_label?: string;
  confidence?: number;
  anomaly_score?: number;
  baseline?: string;
  top_features?: FeatureContribution[];
  summary?: string;
}

export interface EventOut {
  id: string;
  batch_id: string;
  timestamp: string;
  source_type: string;
  host: string | null;
  user: string | null;
  source_ip: string | null;
  dest_ip: string | null;
  dest_port: number | null;
  protocol: string | null;
  process: string | null;
  action: string | null;
  bytes_in: number;
  bytes_out: number;
  duration_sec: number;
  message: string;
  raw: string;
  severity_hint: string | null;
  features: Record<string, number>;
  anomaly_score: number;
  is_anomaly: boolean;
  predicted_label: string;
  classifier_confidence: number;
  explanation: EventExplanation;
}

export interface EventListOut {
  items: EventOut[];
  total: number;
  limit: number;
  offset: number;
}

export interface IngestRequest {
  content: string;
  source?: string;
  format?: IngestFormat;
}

export interface IngestStats {
  lines_received: number;
  events_parsed: number;
  lines_skipped: number;
  alerts_created: number;
  incidents_created: number;
  incidents_updated: number;
  anomalies_detected: number;
  by_category: Record<string, number>;
  by_predicted_label: Record<string, number>;
}

export interface IngestResponse {
  batch_id: string;
  format: string;
  source: string;
  message: string;
  stats: IngestStats;
  events: EventOut[];
  alerts: AlertOut[];
  incident_ids: string[];
  incidents: IncidentSummary[];
}

export interface SampleScenario {
  id: string;
  title: string;
  subtitle: string;
  description: string;
  format: string;
  source: string;
  event_count_hint: string;
  highlights: string[];
  content: string;
}

export interface SampleListOut {
  items: SampleScenario[];
}

export interface BatchSummary {
  batch_id: string;
  event_count: number;
  first_seen: string;
  last_seen: string;
  anomalies: number;
  alerts: number;
  incident_ids: string[];
}

export interface BatchListOut {
  items: BatchSummary[];
  total: number;
}

// ---------------------------------------------------------------------------
// Alerts
// ---------------------------------------------------------------------------
export interface AlertExplanation {
  reason?: string;
  rule?: boolean;
  method?: string;
  impact_kind?: string;
  predicted_label?: string;
  confidence?: number;
  anomaly_score?: number;
  baseline?: string;
  top_features?: FeatureContribution[];
  summary?: string;
  matched_indicator?: Record<string, unknown>;
  ml_context?: {
    predicted_label?: string;
    classifier_confidence?: number;
    anomaly_score?: number;
    is_anomaly?: boolean;
    summary?: string;
  };
}

export interface AlertEntities {
  ips?: string[];
  users?: string[];
  hosts?: string[];
  domains?: string[];
  [key: string]: string[] | undefined;
}

export interface AlertEvidence {
  timestamp?: string;
  source_ip?: string | null;
  dest_ip?: string | null;
  dest_port?: number | null;
  protocol?: string | null;
  process?: string | null;
  action?: string | null;
  host?: string | null;
  user?: string | null;
  message?: string;
  raw?: string;
  features?: Record<string, number>;
  ml?: {
    predicted_label?: string;
    classifier_confidence?: number;
    anomaly_score?: number;
    is_anomaly?: boolean;
    explanation_summary?: string;
  };
  reason?: string;
  [key: string]: unknown;
}

export interface AlertOut {
  id: string;
  event_id: string | null;
  incident_id: string | null;
  title: string;
  description: string;
  severity: string;
  category: string;
  confidence: number;
  tactic: string;
  technique_id: string | null;
  technique_name: string | null;
  stage_order: number;
  status: string;
  source: string;
  entities: AlertEntities;
  evidence: AlertEvidence;
  explanation: AlertExplanation;
  created_at: string;
}

export interface AlertListOut {
  items: AlertOut[];
  total: number;
  limit: number;
  offset: number;
}

export interface AlertBulkResult {
  updated: number;
  items: AlertOut[];
}

// ---------------------------------------------------------------------------
// Incidents
// ---------------------------------------------------------------------------
export interface MitreTechnique {
  technique_id: string;
  technique_name: string;
  tactic: string;
  category: string;
}

export interface IocItem {
  type: string;
  value: string;
  malicious: boolean;
  threat_type: string | null;
  source: string;
  confidence: number | null;
}

export interface AffectedAssets {
  hosts?: string[];
  users?: string[];
  internal_ips?: string[];
}

export interface AttackChainStage {
  order: number;
  category: string;
  label: string;
  short: string;
  tactic: string;
  technique_id: string | null;
  technique_name: string | null;
  first_seen: string;
  last_seen: string;
  alert_count: number;
  severity: string;
  confidence: number;
  alert_ids: string[];
  sample_title: string;
}

export interface GraphNode {
  id: string;
  type: string;
  label: string;
  subtype?: string;
  detail?: string;
  severity?: string;
  category?: string;
  confidence?: number;
  source?: string;
}

export interface GraphEdge {
  source: string;
  target: string;
  relation: string;
}

export interface GraphData {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface ReportSummary {
  id: string;
  incident_id: string;
  title: string;
  format: string;
  generated_by: string;
  created_at: string;
}

export interface ReportOut extends ReportSummary {
  content: string;
}

export interface InvestigationSummary {
  id: string;
  incident_id: string;
  query: string | null;
  status: string;
  conclusion: string;
  duration_ms: number;
  llm_used: boolean;
  created_at: string;
}

export interface Recommendation {
  priority: Priority | string;
  action: string;
  rationale: string;
  source: string;
}

export interface InvestigationPlanItem {
  order: number;
  tool: string;
  title: string;
  objective: string;
}

export interface InvestigationStep {
  order: number;
  tool: string;
  title: string;
  status: string;
  duration_ms: number;
  input: Record<string, unknown>;
  summary: string;
  findings: string[];
  data: Record<string, unknown>;
}

export interface InvestigationOut extends InvestigationSummary {
  plan: InvestigationPlanItem[];
  steps: InvestigationStep[];
  recommendations: Recommendation[];
}

export interface IncidentSummary {
  id: string;
  title: string;
  summary: string;
  severity: string;
  status: string;
  confidence: number;
  categories: string[];
  alert_count: number;
  mitre_techniques: MitreTechnique[];
  iocs: IocItem[];
  affected_assets: AffectedAssets;
  first_seen: string;
  last_seen: string;
  created_at: string;
  updated_at: string;
}

export interface IncidentDetail extends IncidentSummary {
  attack_chain: AttackChainStage[];
  alerts: AlertOut[];
  graph: GraphData;
  reports: ReportSummary[];
  investigations: InvestigationSummary[];
}

export type IncidentDetailOut = IncidentDetail;

export interface IncidentListOut {
  items: IncidentSummary[];
  total: number;
}

// ---------------------------------------------------------------------------
// Threat intelligence
// ---------------------------------------------------------------------------
export interface IndicatorOut {
  id: string;
  indicator_type: string;
  value: string;
  threat_type: string;
  confidence: number;
  source: string;
  description: string;
  tags: string[];
  first_seen: string;
  last_seen: string;
}

export interface IndicatorListOut {
  items: IndicatorOut[];
  total: number;
}

export interface Observables {
  ip: string[];
  domain: string[];
  url: string[];
  sha256: string[];
  sha1: string[];
  md5: string[];
  cve: string[];
}

export interface IntelResearchResponse {
  query: string;
  verdict: Verdict | string;
  risk_score: number;
  summary: string;
  observables: Observables;
  local_matches: IndicatorOut[];
  cve_details: Record<string, unknown>[];
  mitre_techniques: Record<string, unknown>[];
  recommendations: Recommendation[];
  related_alerts: number;
  related_events: number;
  sources: string[];
  llm_used: boolean;
  researched_at: string;
}

export interface ResearchHistoryItem {
  id: string;
  query: string;
  verdict: string;
  risk_score: number;
  created_at: string;
}

export interface ResearchHistoryOut {
  items: ResearchHistoryItem[];
  total: number;
}

export interface SyncResult {
  added: number;
  updated: number;
  total: number;
}

// ---------------------------------------------------------------------------
// ML
// ---------------------------------------------------------------------------
export interface PerClassMetric {
  label: string;
  precision: number;
  recall: number;
  f1: number;
  support: number;
}

export interface FeatureImportanceItem {
  feature: string;
  label: string;
  description: string;
  importance: number;
}

export interface FeatureContractItem {
  name: string;
  label: string;
  description: string;
  importance: number;
}

export interface ModelInfo {
  classifier: string;
  anomaly_detector: string;
  trained_at: string;
  training_samples: number;
  test_samples: number;
  classes: string[];
  metrics: {
    accuracy: number;
    precision_macro: number;
    recall_macro: number;
    f1_macro: number;
    per_class: PerClassMetric[];
  };
  confusion_matrix: { labels: string[]; matrix: number[][] };
  feature_importances: FeatureImportanceItem[];
  feature_contract: FeatureContractItem[];
  anomaly: {
    trained_on: string;
    contamination: number;
    score_threshold: number;
    score_calibration: string;
    alert_threshold: number;
  };
  training_policy: string;
  library_versions: Record<string, string>;
  thresholds: { ml_classifier: number; anomaly: number };
}

export interface TopAnomaly {
  event: EventOut;
  top_features: FeatureContribution[];
  summary: string;
}

export interface MlInsights {
  events_total: number;
  anomalies: number;
  anomaly_rate: number;
  mean_anomaly_score: number;
  max_anomaly_score: number;
  predicted_distribution: { label: string; count: number }[];
  alerts_by_category: { category: string; label: string; count: number }[];
  alerts_by_source: { source: string; count: number }[];
  alerts_by_severity: Record<string, number>;
  alerts_total: number;
  alert_confidence_histogram: { bucket: string; count: number }[];
  top_anomalies: TopAnomaly[];
  thresholds: { ml_classifier: number; anomaly: number };
}

// ---------------------------------------------------------------------------
// System overview
// ---------------------------------------------------------------------------
export interface OverviewResponse {
  events: { total: number; anomalies: number; anomaly_rate: number; mean_anomaly_score: number };
  alerts: {
    total: number;
    open: number;
    by_severity: Record<string, number>;
    by_category: { key: string; label: string; count: number }[];
    by_source: { key: string; count: number }[];
    by_status: Record<string, number>;
    by_severity_ordered: { key: string; count: number }[];
  };
  incidents: {
    total: number;
    active: number;
    by_severity: Record<string, number>;
    by_status: Record<string, number>;
    recent: IncidentSummary[];
  };
  artifacts: { reports: number; investigations: number; threat_indicators: number };
  recent_alerts: AlertOut[];
}

// Convenience alias for dynamic step payloads.
export type JsonRecord = Record<string, unknown>;
