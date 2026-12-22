/** Presentation metadata mirroring the backend taxonomy (labels, ordering, colours). */

export interface ToneMeta {
  label: string;
  color: string;
  bg: string;
}

export const SEVERITIES = ['low', 'medium', 'high', 'critical'] as const;

export const SEVERITY_RANK: Record<string, number> = { low: 1, medium: 2, high: 3, critical: 4 };

export const SEVERITY_META: Record<string, ToneMeta> = {
  low: { label: 'Low', color: '#38bdf8', bg: 'rgba(56, 189, 248, 0.14)' },
  medium: { label: 'Medium', color: '#fbbf24', bg: 'rgba(251, 191, 36, 0.14)' },
  high: { label: 'High', color: '#fb923c', bg: 'rgba(251, 146, 60, 0.15)' },
  critical: { label: 'Critical', color: '#f43f5e', bg: 'rgba(244, 63, 94, 0.16)' },
};

export interface CategoryMeta {
  label: string;
  short: string;
  tactic: string;
  techniqueId: string;
  techniqueName: string;
  color: string;
  stage: number;
}

export const CATEGORY_META: Record<string, CategoryMeta> = {
  port_scan: {
    label: 'Network Reconnaissance',
    short: 'Port Scan',
    tactic: 'Discovery',
    techniqueId: 'T1046',
    techniqueName: 'Network Service Discovery',
    color: '#38bdf8',
    stage: 1,
  },
  web_attack: {
    label: 'Web Exploitation',
    short: 'Web Attack',
    tactic: 'Initial Access',
    techniqueId: 'T1190',
    techniqueName: 'Exploit Public-Facing Application',
    color: '#a78bfa',
    stage: 2,
  },
  brute_force: {
    label: 'Credential Attack',
    short: 'Brute Force',
    tactic: 'Credential Access',
    techniqueId: 'T1110',
    techniqueName: 'Brute Force',
    color: '#fbbf24',
    stage: 3,
  },
  privilege_escalation: {
    label: 'Privilege Escalation',
    short: 'Privilege Escalation',
    tactic: 'Privilege Escalation',
    techniqueId: 'T1548',
    techniqueName: 'Abuse Elevation Control Mechanism',
    color: '#f472b6',
    stage: 4,
  },
  lateral_movement: {
    label: 'Lateral Movement',
    short: 'Lateral Movement',
    tactic: 'Lateral Movement',
    techniqueId: 'T1021',
    techniqueName: 'Remote Services',
    color: '#2dd4bf',
    stage: 5,
  },
  malware_beacon: {
    label: 'C2 Beaconing',
    short: 'C2 Beacon',
    tactic: 'Command and Control',
    techniqueId: 'T1071',
    techniqueName: 'Application Layer Protocol',
    color: '#fb923c',
    stage: 6,
  },
  data_exfiltration: {
    label: 'Data Exfiltration',
    short: 'Data Exfiltration',
    tactic: 'Exfiltration',
    techniqueId: 'T1041',
    techniqueName: 'Exfiltration Over C2 Channel',
    color: '#f43f5e',
    stage: 7,
  },
  phishing: {
    label: 'Phishing',
    short: 'Phishing',
    tactic: 'Initial Access',
    techniqueId: 'T1566',
    techniqueName: 'Phishing',
    color: '#c084fc',
    stage: 2,
  },
  malware: {
    label: 'Malware Execution',
    short: 'Malware',
    tactic: 'Execution',
    techniqueId: 'T1204',
    techniqueName: 'User Execution',
    color: '#f87171',
    stage: 5,
  },
  anomalous_activity: {
    label: 'Unclassified Anomaly',
    short: 'Anomaly',
    tactic: 'Anomaly',
    techniqueId: '',
    techniqueName: 'Unclassified anomaly',
    color: '#94a3b8',
    stage: 0,
  },
  benign: {
    label: 'Benign',
    short: 'Benign',
    tactic: 'None',
    techniqueId: '',
    techniqueName: '',
    color: '#64748b',
    stage: 0,
  },
};

export function categoryMeta(category: string): CategoryMeta {
  return (
    CATEGORY_META[category] ?? {
      label: category.replaceAll('_', ' ').replace(/\b\w/g, (char) => char.toUpperCase()),
      short: category.replaceAll('_', ' '),
      tactic: 'Unknown',
      techniqueId: '',
      techniqueName: '',
      color: '#94a3b8',
      stage: 99,
    }
  );
}

export function severityMeta(severity: string): ToneMeta {
  return SEVERITY_META[severity] ?? { label: severity, color: '#94a3b8', bg: 'rgba(148, 163, 184, 0.14)' };
}

export const ALERT_STATUSES = ['open', 'acknowledged', 'resolved', 'false_positive'] as const;

export const ALERT_STATUS_META: Record<string, ToneMeta & { description: string }> = {
  open: { label: 'Open', color: '#38bdf8', bg: 'rgba(56, 189, 248, 0.14)', description: 'Awaiting triage' },
  acknowledged: {
    label: 'Acknowledged',
    color: '#a78bfa',
    bg: 'rgba(167, 139, 250, 0.15)',
    description: 'An analyst is working on it',
  },
  resolved: {
    label: 'Resolved',
    color: '#34d399',
    bg: 'rgba(52, 211, 153, 0.14)',
    description: 'Handled and closed',
  },
  false_positive: {
    label: 'False positive',
    color: '#94a3b8',
    bg: 'rgba(148, 163, 184, 0.14)',
    description: 'Detached from incidents',
  },
};

export const INCIDENT_STATUSES = ['open', 'investigating', 'contained', 'resolved'] as const;

export const INCIDENT_STATUS_META: Record<string, ToneMeta & { description: string }> = {
  open: { label: 'Open', color: '#fb923c', bg: 'rgba(251, 146, 60, 0.15)', description: 'Needs investigation' },
  investigating: {
    label: 'Investigating',
    color: '#38bdf8',
    bg: 'rgba(56, 189, 248, 0.14)',
    description: 'Autonomous or analyst investigation in progress',
  },
  contained: { label: 'Contained', color: '#a78bfa', bg: 'rgba(167, 139, 250, 0.15)', description: 'Threat isolated' },
  resolved: { label: 'Resolved', color: '#34d399', bg: 'rgba(52, 211, 153, 0.14)', description: 'Closed' },
};

export const VERDICT_META: Record<string, ToneMeta & { icon: string }> = {
  malicious: { label: 'Malicious', color: '#f43f5e', bg: 'rgba(244, 63, 94, 0.16)', icon: 'skull' },
  suspicious: { label: 'Suspicious', color: '#fbbf24', bg: 'rgba(251, 191, 36, 0.14)', icon: 'alert' },
  unknown: { label: 'Unknown', color: '#94a3b8', bg: 'rgba(148, 163, 184, 0.14)', icon: 'help' },
  informational: { label: 'Informational', color: '#38bdf8', bg: 'rgba(56, 189, 248, 0.14)', icon: 'info' },
};

export function verdictMeta(verdict: string): ToneMeta & { icon: string } {
  return VERDICT_META[verdict] ?? { label: verdict, color: '#94a3b8', bg: 'rgba(148, 163, 184, 0.14)', icon: 'help' };
}

export interface SourceMeta {
  label: string;
  short: string;
  color: string;
  description: string;
}

export const SOURCE_META: Record<string, SourceMeta> = {
  rule: {
    label: 'Rule engine',
    short: 'Rule',
    color: '#22d3ee',
    description: 'Deterministic behavioural detection rule',
  },
  ml_classifier: {
    label: 'ML classifier',
    short: 'ML classifier',
    color: '#a78bfa',
    description: 'Supervised RandomForest attack classifier',
  },
  anomaly_model: {
    label: 'Anomaly model',
    short: 'Anomaly',
    color: '#f472b6',
    description: 'Unsupervised IsolationForest anomaly detector',
  },
  threat_intel: {
    label: 'Threat intel',
    short: 'Threat intel',
    color: '#fb923c',
    description: 'Match against the threat-intelligence feed',
  },
};

export const SOURCES_ORDER = ['rule', 'ml_classifier', 'anomaly_model', 'threat_intel'] as const;

export function sourceMeta(source: string): SourceMeta {
  return SOURCE_META[source] ?? { label: source, short: source, color: '#94a3b8', description: 'Detection source' };
}

export const PRIORITY_META: Record<string, ToneMeta> = {
  Immediate: { label: 'Immediate', color: '#f43f5e', bg: 'rgba(244, 63, 94, 0.15)' },
  'Short-term': { label: 'Short-term', color: '#fbbf24', bg: 'rgba(251, 191, 36, 0.14)' },
  'Long-term': { label: 'Long-term', color: '#38bdf8', bg: 'rgba(56, 189, 248, 0.14)' },
};

export function priorityMeta(priority: string): ToneMeta {
  return PRIORITY_META[priority] ?? { label: priority, color: '#94a3b8', bg: 'rgba(148, 163, 184, 0.14)' };
}

export const PRIORITY_ORDER = ['Immediate', 'Short-term', 'Long-term'];

export const INDICATOR_TYPE_LABELS: Record<string, string> = {
  ip: 'IP address',
  domain: 'Domain',
  url: 'URL',
  sha256: 'SHA-256',
  sha1: 'SHA-1',
  md5: 'MD5',
  cve: 'CVE',
};

export const INDICATOR_TYPES = ['ip', 'domain', 'url', 'sha256', 'sha1', 'md5'] as const;

export const OBSERVABLE_ORDER = ['ip', 'domain', 'url', 'sha256', 'sha1', 'md5', 'cve'] as const;

/** Human labels for the 17-feature contract (fallback when the API does not carry labels). */
export const FEATURE_LABELS: Record<string, string> = {
  failed_logins_5m: 'Failed logins (5m)',
  login_success_after_fail: 'Success after failures',
  distinct_dest_ports_5m: 'Distinct destination ports (5m)',
  distinct_destinations_5m: 'Distinct destinations (5m)',
  connection_count_5m: 'Connections to destination (5m)',
  bytes_out_mb: 'Outbound volume (MB)',
  bytes_in_mb: 'Inbound volume (MB)',
  out_in_ratio: 'Outbound / inbound ratio',
  duration_sec: 'Connection duration (s)',
  dest_port_risk: 'Destination port risk',
  privileged_action: 'Privileged action',
  suspicious_process_score: 'Suspicious process score',
  web_attack_score: 'Web attack score',
  off_hours: 'Off-hours activity',
  external_source: 'External source',
  auth_failure_ratio_5m: 'Auth failure ratio (5m)',
  unique_users_5m: 'Distinct target users (5m)',
};

export function featureLabel(feature: string, fallback?: string): string {
  return fallback ?? FEATURE_LABELS[feature] ?? feature.replaceAll('_', ' ');
}

/** Features whose values are meaningful even at 0 (binary flags) — used by key-signal summaries. */
export const FEATURE_UNITS: Record<string, string> = {
  bytes_out_mb: 'MB',
  bytes_in_mb: 'MB',
  duration_sec: 's',
};

export interface NavItem {
  to: string;
  label: string;
  description: string;
  end?: boolean;
}

export const NAV_ITEMS: NavItem[] = [
  { to: '/', label: 'Dashboard', description: 'Security posture at a glance', end: true },
  { to: '/analyze', label: 'Log Analyzer', description: 'Ingest logs and inspect detected events' },
  { to: '/alerts', label: 'Alerts', description: 'Triage and explain every detection' },
  { to: '/incidents', label: 'Incidents', description: 'Correlated multi-stage attack chains' },
  { to: '/agent', label: 'SOC Agent', description: 'Autonomous investigation console' },
  { to: '/intel', label: 'Threat Intel', description: 'IOC feed and research workspace' },
  { to: '/ml', label: 'ML Insights', description: 'Model cards, metrics and feature signals' },
];

/** Static description of the analyst agent's playbook (mirrors backend TOOL_PLAN). */
export const AGENT_PLAYBOOK: { tool: string; title: string; objective: string }[] = [
  {
    tool: 'collect_evidence',
    title: 'Collect evidence',
    objective: 'Assemble the alert timeline, affected assets and ML signals for the incident.',
  },
  {
    tool: 'threat_enrichment',
    title: 'Enrich observables',
    objective: 'Match extracted IPs, domains, URLs and hashes against the threat-intelligence feed.',
  },
  {
    tool: 'graph_analysis',
    title: 'Analyse the entity graph',
    objective: 'Examine connectivity between alerts, hosts, accounts and infrastructure to trace attacker paths.',
  },
  {
    tool: 'mitre_mapping',
    title: 'Map to MITRE ATT&CK',
    objective: 'Map observed behaviours to adversary tactics, techniques and mitigations.',
  },
  {
    tool: 'threat_research',
    title: 'Research threats',
    objective: 'Independently research the most suspicious observables for context and corroboration.',
  },
  {
    tool: 'hypothesis',
    title: 'Form a hypothesis',
    objective: 'Synthesise findings into an assessment of initial access, impact, attribution and uncertainty.',
  },
  {
    tool: 'recommendations',
    title: 'Recommend defences',
    objective: 'Produce prioritised, actionable defensive recommendations for the response team.',
  },
];

export const EXAMPLE_RESEARCH_QUERIES: string[] = [
  '203.0.113.45',
  'c2-sync.evil',
  'http://198.51.100.23/upload',
  '40a1512195aa135519f2ebf3025e411708405545a15698ebed0465c2b6e8156e',
  'CVE-2021-44228',
  '203.0.113.210',
  'brute force against ssh',
];

export const EXAMPLE_ANALYST_QUESTIONS: string[] = [
  'Did any sensitive data leave the environment?',
  'How did the attacker gain initial access?',
  'What should the on-call team contain first?',
  'Is there evidence of lateral movement to other hosts?',
];
