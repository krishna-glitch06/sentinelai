import {
  BookOpen,
  CheckCircle2,
  Clock,
  Database,
  Globe2,
  Layers,
  Lightbulb,
  Network,
  ShieldCheck,
  Sparkles,
  type LucideIcon,
} from 'lucide-react';
import type { InvestigationStep, Recommendation } from '../api/types';
import { sortRecommendations } from '../lib/analytics';
import { CATEGORY_META, PRIORITY_ORDER, categoryMeta, priorityMeta } from '../lib/constants';
import { formatDateTimeShort, formatDuration, formatPercent, formatScore, truncate } from '../lib/format';
import {
  Badge,
  CategoryBadge,
  JsonBlock,
  Markdown,
  PriorityBadge,
  SeverityBadge,
  SourceBadge,
  VerdictBadge,
} from './ui';

export const TOOL_ICONS: Record<string, LucideIcon> = {
  collect_evidence: Database,
  threat_enrichment: Globe2,
  graph_analysis: Network,
  mitre_mapping: Layers,
  threat_research: BookOpen,
  hypothesis: Lightbulb,
  recommendations: ShieldCheck,
  llm_synthesis: Sparkles,
};

export function toolLabel(tool: string): string {
  return tool.replaceAll('_', ' ');
}

/* eslint-disable @typescript-eslint/no-explicit-any */
type Loose = Record<string, any>;

function asRecord(value: unknown): Loose {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Loose) : {};
}

function asList<T = Loose>(value: unknown): T[] {
  return Array.isArray(value) ? (value as T[]) : [];
}

function listPreview(values: unknown, max = 5): string {
  const items = asList<string>(values);
  if (items.length === 0) return '—';
  return items.length > max ? `${items.slice(0, max).join(', ')} +${items.length - max} more` : items.join(', ');
}

function EvidenceData({ data }: { data: Loose }) {
  const timeline = asList<Loose>(data.timeline);
  const severityCounts = asRecord(data.severity_counts);
  const sourceCounts = asRecord(data.source_counts);
  const categoryCounts = asRecord(data.category_counts);
  return (
    <div className="step-data">
      <div className="mini-stats four">
        <div className="mini-stat">
          <span>Alerts</span>
          <strong>{String(data.alert_count ?? 0)}</strong>
          <small>{String(data.event_count ?? 0)} linked event(s)</small>
        </div>
        <div className="mini-stat">
          <span>Stages</span>
          <strong>{String(data.stage_count ?? 0)}</strong>
          <small>{Object.keys(categoryCounts).length} behaviour categor(ies)</small>
        </div>
        <div className="mini-stat">
          <span>Anomalous events</span>
          <strong>{String(data.anomalous_events ?? 0)}</strong>
          <small>of {String(data.event_count ?? 0)} linked events</small>
        </div>
        <div className="mini-stat">
          <span>Mean anomaly score</span>
          <strong>{formatScore(Number(data.mean_anomaly_score ?? 0), 3)}</strong>
          <small>max {formatScore(Number(data.max_anomaly_score ?? 0), 3)}</small>
        </div>
      </div>
      <div className="trace-fact-row">
        <div>
          <span className="fact-label">Severity mix</span>
          <div className="chip-row">
            {Object.entries(severityCounts).map(([key, count]) => (
              <span className="count-chip" key={key}>
                <SeverityBadge severity={key} /> <strong>{String(count)}</strong>
              </span>
            ))}
          </div>
        </div>
        <div>
          <span className="fact-label">Detection sources</span>
          <div className="chip-row">
            {Object.entries(sourceCounts).map(([key, count]) => (
              <span className="count-chip" key={key}>
                <SourceBadge source={key} /> <strong>{String(count)}</strong>
              </span>
            ))}
          </div>
        </div>
        <div>
          <span className="fact-label">Scope</span>
          <div className="chip-row">
            {[...asList<string>(data.hosts), ...asList<string>(data.users), ...asList<string>(data.internal_ips)].map((item) => (
              <span className="mono-chip" key={item}>
                {item}
              </span>
            ))}
          </div>
        </div>
      </div>
      {timeline.length > 0 && (
        <div className="step-timeline">
          <span className="fact-label">Evidence timeline</span>
          <ol>
            {timeline.map((item) => (
              <li key={String(item.alert_id)}>
                <span className="tl-time">{formatDateTimeShort(String(item.timestamp))}</span>
                <span className={`alert-sev-dot sev-${String(item.severity)}`} />
                <div className="tl-main">
                  <strong>{String(item.title)}</strong>
                  <span className="muted small">
                    {String(item.category_label ?? categoryMeta(String(item.category)).label)} ·{' '}
                    {String(item.source ?? '').replaceAll('_', ' ')} · {formatPercent(Number(item.confidence ?? 0), 0)}
                    {item.technique_id ? ` · ${String(item.technique_id)}` : ''}
                    {item.host ? ` · host ${String(item.host)}` : ''}
                    {item.user ? ` · user ${String(item.user)}` : ''}
                  </span>
                  {item.message && <code className="tl-message">{truncate(String(item.message), 150)}</code>}
                </div>
              </li>
            ))}
          </ol>
        </div>
      )}
    </div>
  );
}

function EnrichmentData({ data }: { data: Loose }) {
  const matched = asList<Loose>(data.matched);
  const unmatched = asList<string>(data.unmatched_external);
  const cves = asList<Loose>(data.cves);
  return (
    <div className="step-data">
      <div className="trace-fact-row">
        <div>
          <span className="fact-label">Observables checked</span>
          <strong>{String(data.total ?? 0)}</strong>
        </div>
        <div>
          <span className="fact-label">Feed matches</span>
          <strong>{String(data.matched_count ?? matched.length)}</strong>
        </div>
        <div>
          <span className="fact-label">No local reputation</span>
          <strong>{unmatched.length}</strong>
        </div>
      </div>
      {matched.length > 0 && (
        <div className="trace-enrich-list">
          {matched.map((item) => (
            <div className="enrich-card" key={`${String(item.type)}-${String(item.value)}`}>
              <div className="enrich-head">
                <code>{String(item.value)}</code>
                <div className="chip-row">
                  <Badge color="#fb923c" bg="rgba(251,146,60,.14)">
                    {String(item.threat_type ?? 'malicious')}
                  </Badge>
                  <Badge>{String(item.type)}</Badge>
                  <Badge>{String(item.confidence ?? '—')}% confidence</Badge>
                </div>
              </div>
              {item.description && <p>{String(item.description)}</p>}
              <span className="muted small">
                {String(item.source ?? 'Threat feed')}
                {asList<string>(item.tags).length > 0 ? ` · ${asList<string>(item.tags).join(', ')}` : ''}
              </span>
            </div>
          ))}
        </div>
      )}
      {unmatched.length > 0 && (
        <div>
          <span className="fact-label">External observables with no local reputation</span>
          <div className="chip-row">
            {unmatched.map((value) => (
              <span className="mono-chip" key={value}>
                {value}
              </span>
            ))}
          </div>
        </div>
      )}
      {cves.length > 0 && (
        <div className="chip-row">
          {cves.map((cve) => (
            <Badge key={String(cve.cve)} color="#a78bfa" bg="rgba(167,139,250,.14)">
              {String(cve.cve)} · CVSS {cve.cvss_score !== null && cve.cvss_score !== undefined ? String(cve.cvss_score) : 'n/a'}
            </Badge>
          ))}
        </div>
      )}
      {matched.length === 0 && unmatched.length === 0 && cves.length === 0 && (
        <p className="muted small">No observables were available for enrichment.</p>
      )}
    </div>
  );
}

function GraphDataView({ data }: { data: Loose }) {
  const byType = asRecord(data.by_type);
  const topEntities = asList<Loose>(data.top_entities);
  const paths = asList<Loose>(data.paths);
  return (
    <div className="step-data">
      <div className="mini-stats four">
        <div className="mini-stat">
          <span>Nodes</span>
          <strong>{String(data.nodes ?? 0)}</strong>
          <small>alerts and entities</small>
        </div>
        <div className="mini-stat">
          <span>Edges</span>
          <strong>{String(data.edges ?? 0)}</strong>
          <small>relationships</small>
        </div>
        <div className="mini-stat">
          <span>Components</span>
          <strong>{String(data.components ?? 0)}</strong>
          <small>connected subgraphs</small>
        </div>
        <div className="mini-stat">
          <span>Node types</span>
          <strong>{Object.keys(byType).length}</strong>
          <small>{Object.entries(byType).map(([key, count]) => `${key} ${String(count)}`).join(' · ')}</small>
        </div>
      </div>
      {topEntities.length > 0 && (
        <div>
          <span className="fact-label">Most connected entities</span>
          <div className="entity-degree-list">
            {topEntities.map((entity) => (
              <span className="entity-degree" key={String(entity.id)}>
                <span className="mono-chip">{String(entity.label)}</span>
                <span className="muted small">{String(entity.type)}</span>
                <Badge>degree {String(entity.degree)}</Badge>
              </span>
            ))}
          </div>
        </div>
      )}
      {paths.length > 0 && (
        <div>
          <span className="fact-label">Traced paths</span>
          <ul className="trace-paths">
            {paths.map((path, index) => (
              <li key={`${String(path.from)}-${String(path.to)}-${index}`}>
                {asList<string>(path.path).map((node, nodeIndex, nodes) => (
                  <span key={`${node}-${nodeIndex}`} className="path-node-wrap">
                    <span className="path-node">{node}</span>
                    {nodeIndex < nodes.length - 1 && <span className="path-arrow">→</span>}
                  </span>
                ))}
                <span className="muted small"> ({String(path.edges)} edges)</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

function MitreData({ data }: { data: Loose }) {
  const techniques = asList<Loose>(data.techniques);
  if (techniques.length === 0) return <p className="muted small">No techniques were mapped.</p>;
  return (
    <div className="step-data">
      <div className="trace-technique-grid">
        {techniques.map((technique) => (
          <div className="technique-card" key={String(technique.technique_id)}>
            <div className="technique-card-head">
              <span className="technique-id">{String(technique.technique_id)}</span>
              <div>
                <strong>{String(technique.technique_name)}</strong>
                <span className="muted small">{String(technique.tactic)}</span>
              </div>
            </div>
            {asList<string>(technique.mitigations).length > 0 && (
              <ul className="mitigation-list">
                {asList<string>(technique.mitigations).map((mitigation) => (
                  <li key={mitigation}>{mitigation}</li>
                ))}
              </ul>
            )}
          </div>
        ))}
      </div>
    </div>
  );
}

function ResearchData({ data }: { data: Loose }) {
  const queries = asList<Loose>(data.queries);
  if (queries.length === 0) return <p className="muted small">No observables required external research.</p>;
  return (
    <div className="step-data">
      <div className="trace-research-list">
        {queries.map((query, index) => (
          <div className="trace-research-card" key={`${String(query.query)}-${index}`}>
            <div className="trace-research-head">
              <code>{String(query.query)}</code>
              <div className="chip-row">
                <VerdictBadge verdict={String(query.verdict)} />
                <Badge>risk {String(query.risk_score)}/100</Badge>
                <Badge>{String(query.kind ?? 'indicator')}</Badge>
              </div>
            </div>
            {query.summary && <Markdown>{String(query.summary)}</Markdown>}
            <div className="trace-research-foot">
              <span className="muted small">
                Sources: {listPreview(query.sources, 3)}
                {asList<string>(query.techniques).length > 0 ? ` · techniques: ${asList<string>(query.techniques).join(', ')}` : ''}
              </span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

function HypothesisData({ data }: { data: Loose }) {
  const impact = asList<string>(data.impact);
  const uncertainties = asList<string>(data.uncertainties);
  return (
    <div className="step-data">
      <div className="hypothesis-grid">
        <div className="hypothesis-card">
          <span className="fact-label">Assessment</span>
          <div className="chip-row">
            <SeverityBadge severity={String(data.verdict ?? 'low')} />
            <Badge>{formatPercent(Number(data.confidence ?? 0), 0)} confidence</Badge>
            <Badge>{String(data.stage_count ?? 0)} stages</Badge>
          </div>
          <span className="muted small">
            {String(data.evidence_alerts ?? 0)} evidence alert(s) · {String(data.external_sources ?? 0)} external indicator(s)
          </span>
        </div>
        <div className="hypothesis-card">
          <span className="fact-label">Most likely initial access</span>
          <p>{String(data.initial_access ?? '—')}</p>
        </div>
      </div>
      {impact.length > 0 && (
        <div>
          <span className="fact-label">Assessed impact</span>
          <ul className="trace-bullets">
            {impact.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </div>
      )}
      {data.intel && (
        <div className="trace-intel-note">
          <span className="fact-label">Threat-intel corroboration</span>
          <p>{String(data.intel)}</p>
        </div>
      )}
      {uncertainties.length > 0 && (
        <div>
          <span className="fact-label">Uncertainties and validation gaps</span>
          <ul className="trace-bullets warning">
            {uncertainties.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

function ToolData({ step }: { step: InvestigationStep }) {
  const data = asRecord(step.data);
  switch (step.tool) {
    case 'collect_evidence':
      return <EvidenceData data={data} />;
    case 'threat_enrichment':
      return <EnrichmentData data={data} />;
    case 'graph_analysis':
      return <GraphDataView data={data} />;
    case 'mitre_mapping':
      return <MitreData data={data} />;
    case 'threat_research':
      return <ResearchData data={data} />;
    case 'hypothesis':
      return <HypothesisData data={data} />;
    case 'recommendations':
      return <RecommendationList items={asList<Recommendation>(data.recommendations)} compact />;
    case 'llm_synthesis':
      return (
        <div className="step-data">
          <div className="chip-row">
            <Badge color={data.llm_used ? '#34d399' : '#94a3b8'} bg="rgba(148,163,184,.12)">
              {data.llm_used ? 'narrative generated' : 'deterministic fallback retained'}
            </Badge>
            {step.input?.model ? <Badge>model: {String(step.input.model)}</Badge> : null}
          </div>
        </div>
      );
    default:
      return Object.keys(data).length > 0 ? <JsonBlock value={data} label="Step data" /> : null;
  }
}

export function RecommendationList({
  items,
  compact = false,
}: {
  items: Recommendation[];
  compact?: boolean;
}) {
  const sorted = sortRecommendations(items);
  if (sorted.length === 0) return <p className="muted small">No recommendations were produced.</p>;
  const priorities = [...PRIORITY_ORDER, ...sorted.map((item) => item.priority).filter((priority) => !PRIORITY_ORDER.includes(priority))];
  const uniquePriorities = priorities.filter((priority, index) => priorities.indexOf(priority) === index);

  return (
    <div className={`recommendation-groups ${compact ? 'compact' : ''}`}>
      {uniquePriorities.map((priority) => {
        const group = sorted.filter((item) => item.priority === priority);
        if (group.length === 0) return null;
        const meta = priorityMeta(priority);
        return (
          <div className="rec-group" key={priority}>
            <div className="rec-group-head">
              <PriorityBadge priority={priority} />
              <span className="muted small">{group.length} action(s)</span>
            </div>
            <ul className="rec-list">
              {group.map((rec, index) => (
                <li className="rec-card" key={`${rec.action}-${index}`} style={{ borderLeftColor: meta.color }}>
                  <div className="rec-action">
                    <span>{rec.action}</span>
                    {recordSource(rec.source)}
                  </div>
                  <p className="rec-rationale">{rec.rationale}</p>
                </li>
              ))}
            </ul>
          </div>
        );
      })}
    </div>
  );
}

function recordSource(source: string) {
  if (source && source in CATEGORY_META) return <CategoryBadge category={source} />;
  return <Badge>{source || 'general'}</Badge>;
}

export function StepCard({ step }: { step: InvestigationStep }) {
  const Icon = TOOL_ICONS[step.tool] ?? Sparkles;
  const findings = asList<string>(step.findings);
  return (
    <article className="trace-step">
      <div className="trace-step-head">
        <div className="trace-step-title">
          <span className="trace-num">{String(step.order).padStart(2, '0')}</span>
          <span className="trace-icon">
            <Icon size={17} />
          </span>
          <div>
            <h4>{step.title}</h4>
            <span className="eyebrow">{toolLabel(step.tool)}</span>
          </div>
        </div>
        <div className="trace-step-meta">
          <Badge color="#34d399" bg="rgba(52,211,153,.14)">
            <CheckCircle2 size={12} /> {step.status}
          </Badge>
          <span className="muted small">
            <Clock size={12} /> {formatDuration(step.duration_ms)}
          </span>
        </div>
      </div>
      {step.summary && <p className="trace-summary">{step.summary}</p>}
      {findings.length > 0 && (
        <ul className="trace-findings">
          {findings.map((finding, index) => (
            <li key={`${step.tool}-finding-${index}`}>{finding}</li>
          ))}
        </ul>
      )}
      <ToolData step={step} />
    </article>
  );
}

interface CveLike {
  cve?: string;
  description?: string;
  cvss_score?: number | null;
  severity?: string | null;
  vector?: string | null;
  published?: string | null;
  references?: string[];
  error?: string;
}

export function CveCards({ cves }: { cves: Record<string, unknown>[] }) {
  const items = (cves ?? []) as unknown as CveLike[];
  if (items.length === 0) return null;
  return (
    <div className="cve-list">
      {items.map((cve, index) => (
        <div className="cve-card" key={`${cve.cve ?? 'cve'}-${index}`}>
          <div className="cve-head">
            <strong>{cve.cve ?? 'CVE'}</strong>
            {cve.cvss_score !== null && cve.cvss_score !== undefined && (
              <Badge color="#fb923c" bg="rgba(251,146,60,.14)">
                CVSS {cve.cvss_score}
                {cve.severity ? ` · ${cve.severity}` : ''}
              </Badge>
            )}
            {cve.published && <span className="muted small">Published {truncate(String(cve.published), 10)}</span>}
          </div>
          {cve.error ? (
            <p className="muted small">{cve.error}</p>
          ) : (
            <>
              <p>{cve.description}</p>
              {cve.vector && <code className="cve-vector">{cve.vector}</code>}
              {Array.isArray(cve.references) && cve.references.length > 0 && (
                <div className="chip-row">
                  {cve.references.slice(0, 4).map((ref, refIndex) => (
                    <a key={`${ref}-${refIndex}`} href={ref} target="_blank" rel="noreferrer noopener" className="text-link small">
                      Reference {refIndex + 1}
                    </a>
                  ))}
                </div>
              )}
            </>
          )}
        </div>
      ))}
    </div>
  );
}
