import {
  BookOpen,
  Crosshair,
  Database,
  Globe2,
  History,
  RefreshCw,
  Search,
  Sparkles,
  X,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { api, errorMessage } from '../api/client';
import type { IndicatorOut, IntelResearchResponse, ResearchHistoryItem } from '../api/types';
import { RiskGauge } from '../components/charts';
import { CveCards, RecommendationList } from '../components/InvestigationTrace';
import { useToast } from '../components/Toast';
import {
  Badge,
  Card,
  CopyButton,
  EmptyState,
  ErrorState,
  Loading,
  Markdown,
  Meter,
  Pagination,
  Toggle,
  VerdictBadge,
} from '../components/ui';
import { useAsync } from '../hooks/useAsync';
import { flattenObservables, riskBand } from '../lib/analytics';
import {
  EXAMPLE_RESEARCH_QUERIES,
  INDICATOR_TYPES,
  INDICATOR_TYPE_LABELS,
  OBSERVABLE_ORDER,
} from '../lib/constants';
import {
  formatCompactDateTime,
  formatDateTime,
  formatRelative,
  truncate,
} from '../lib/format';
import { useApp } from '../state/AppContext';

const PAGE_SIZE = 12;

interface ResearchTechnique {
  technique_id?: string;
  technique_name?: string;
  tactic?: string;
  mitigations?: string[];
}

export function ThreatIntel() {
  const toast = useToast();
  const { meta, refreshOverview } = useApp();
  const [query, setQuery] = useState('');
  const [useLlm, setUseLlm] = useState(true);
  const [researching, setResearching] = useState(false);
  const [result, setResult] = useState<IntelResearchResponse | null>(null);
  const [researchError, setResearchError] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);

  const [typeFilter, setTypeFilter] = useState('');
  const [searchInput, setSearchInput] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [page, setPage] = useState(0);

  const indicators = useAsync(
    (signal) =>
      api.indicators(
        {
          indicator_type: typeFilter || undefined,
          q: debouncedSearch || undefined,
          limit: PAGE_SIZE,
          offset: page * PAGE_SIZE,
        },
        signal,
      ),
    [typeFilter, debouncedSearch, page],
  );
  const history = useAsync<ResearchHistoryItem[]>(
    (signal) => api.researchHistory(15, signal).then((res) => res.items),
    [],
  );

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedSearch(searchInput.trim());
      setPage(0);
    }, 320);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  const llmEnabled = Boolean(meta?.llm_enabled);
  const effectiveLlm = llmEnabled && useLlm;

  const runResearch = async (value?: string) => {
    const text = (value ?? query).trim();
    if (text.length < 2) {
      toast.error('Enter an IP, domain, URL, file hash, CVE ID or a security question.');
      return;
    }
    setQuery(text);
    setResearching(true);
    setResearchError(null);
    try {
      const response = await api.research(text, effectiveLlm);
      setResult(response);
      history.refresh();
      refreshOverview();
      toast.success(`Research complete — verdict: ${response.verdict} (risk ${response.risk_score}/100).`);
    } catch (cause) {
      const message = errorMessage(cause);
      setResearchError(message);
      toast.error(message);
    } finally {
      setResearching(false);
    }
  };

  const syncFeed = async () => {
    setSyncing(true);
    try {
      const stats = await api.syncIndicators();
      toast.success(`Threat feed synced: ${stats.added} added, ${stats.updated} updated, ${stats.total} total.`);
      indicators.refresh();
      refreshOverview();
    } catch (cause) {
      toast.error(errorMessage(cause));
    } finally {
      setSyncing(false);
    }
  };

  const indicatorItems = indicators.data?.items ?? [];
  const indicatorTotal = indicators.data?.total ?? 0;
  const observableEntries = flattenObservables(result?.observables);
  const localMatches: IndicatorOut[] = result?.local_matches ?? [];
  const techniques = (result?.mitre_techniques ?? []) as unknown as ResearchTechnique[];
  const activeIndicatorFilters = Boolean(typeFilter || debouncedSearch);
  const band = riskBand(result?.risk_score ?? 0);

  return (
    <div className="page-stack">
      <div className="intel-top-grid">
        <Card
          title="Threat research"
          subtitle="Research IPs, domains, URLs, hashes, CVEs or free-text security questions"
          icon={Globe2}
          actions={<Badge color={llmEnabled ? '#a78bfa' : '#94a3b8'} bg="rgba(148,163,184,.12)">{llmEnabled ? 'LLM assist enabled' : 'local knowledge only'}</Badge>}
        >
          <form
            className="research-form"
            onSubmit={(event) => {
              event.preventDefault();
              void runResearch();
            }}
          >
            <label className="search-box research-box">
              <Search size={16} />
              <input
                type="text"
                value={query}
                maxLength={1000}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="e.g. 203.0.113.45, c2-sync.evil, CVE-2021-44228 or 'brute force against ssh'"
                aria-label="Research query"
                disabled={researching}
              />
              {query && (
                <button type="button" className="clear-input" onClick={() => setQuery('')} aria-label="Clear query">
                  <X size={13} />
                </button>
              )}
            </label>
            <button type="submit" className="btn btn-primary" disabled={researching || query.trim().length < 2}>
              {researching ? (
                <>
                  <span className="btn-spinner" /> Researching…
                </>
              ) : (
                <>
                  <Crosshair size={15} /> Research
                </>
              )}
            </button>
          </form>

          <div className="example-queries">
            {EXAMPLE_RESEARCH_QUERIES.map((example) => (
              <button
                key={example}
                type="button"
                className="example-chip"
                onClick={() => void runResearch(example)}
                disabled={researching}
                title={`Research ${example}`}
              >
                {truncate(example, 42)}
              </button>
            ))}
          </div>

          <div className="research-options">
            <Toggle
              checked={llmEnabled && useLlm}
              onChange={setUseLlm}
              disabled={!llmEnabled || researching}
              label="Use LLM synthesis"
              description={
                llmEnabled
                  ? 'When a local feed match exists the analyst brief is enriched with the configured LLM.'
                  : 'No LLM key configured — deterministic knowledge-base research is used.'
              }
            />
          </div>
          {researchError && (
            <div className="inline-error" role="alert">
              {researchError}
            </div>
          )}
          <p className="muted small research-note">
            <Sparkles size={12} /> Built-in feed matching, MITRE ATT&CK knowledge base, workspace event correlation
            {meta?.nvd_enabled ? ', NVD CVE lookup' : ' (NVD lookup disabled)'}. Demo indicators use documentation IP
            ranges and .evil domains only.
          </p>
        </Card>

        <Card
          title="Research history"
          subtitle="Recent queries and verdicts, newest first"
          icon={History}
          actions={<Badge>{history.data?.length ?? 0} shown</Badge>}
        >
          {history.error && <ErrorState message={history.error} onRetry={history.refresh} />}
          {!history.data && history.loading && <Loading label="Loading history…" />}
          {history.data && history.data.length === 0 && (
            <p className="muted small">No research has been run yet. Try one of the example queries.</p>
          )}
          {history.data && history.data.length > 0 && (
            <ul className="intel-history-list">
              {history.data.map((item) => (
                <li key={item.id}>
                  <button
                    type="button"
                    className={`intel-history-item ${result?.query === item.query ? 'active' : ''}`}
                    onClick={() => void runResearch(item.query)}
                    disabled={researching}
                  >
                    <span className="intel-history-main">
                      <code title={item.query}>{truncate(item.query, 58)}</code>
                      <span className="muted small">{formatRelative(item.created_at)}</span>
                    </span>
                    <span className="intel-history-side">
                      <VerdictBadge verdict={item.verdict} />
                      <span className="risk-pill" title="Risk score out of 100">
                        {item.risk_score}
                      </span>
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      {result ? (
        <Card
          title="Research findings"
          subtitle={`Query: ${truncate(result.query, 140)}`}
          icon={BookOpen}
          actions={<CopyButton value={result.summary} label="Copy summary" />}
        >
          <div className="intel-result-grid">
            <div className="intel-result-main">
              <div className="chip-row">
                <VerdictBadge verdict={result.verdict} />
                <Badge color={band.color} bg={`${band.color}1f`}>
                  {band.label} · {result.risk_score}/100
                </Badge>
                <Badge color={result.llm_used ? '#a78bfa' : '#94a3b8'} bg="rgba(148,163,184,.12)">
                  {result.llm_used ? 'LLM brief included' : 'deterministic research'}
                </Badge>
              </div>
              <Markdown>{result.summary}</Markdown>

              <section className="intel-section">
                <h4>Extracted observables</h4>
                {observableEntries.length === 0 ? (
                  <p className="muted small">
                    No IPs, domains, URLs, file hashes or CVE IDs were extracted from this query. Ask about a specific
                    observable for feed-backed results, or keep the question for knowledge-base guidance.
                  </p>
                ) : (
                  <div className="observable-groups">
                    {OBSERVABLE_ORDER.map((type) => {
                      const values = result.observables[type] ?? [];
                      if (!values.length) return null;
                      return (
                        <div className="observable-group" key={type}>
                          <span className="fact-label">{INDICATOR_TYPE_LABELS[type] ?? type}</span>
                          <div className="chip-row">
                            {values.map((value) => (
                              <span className="mono-chip" key={`${type}-${value}`}>
                                {value}
                              </span>
                            ))}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </section>

              <section className="intel-section">
                <h4>
                  Local feed matches <span className="count-badge">{localMatches.length}</span>
                </h4>
                {localMatches.length === 0 ? (
                  <p className="muted small">
                    No indicator in the local feed matched this query. Absence of a match does not guarantee safety —
                    corroborate external observables with additional reputation sources.
                  </p>
                ) : (
                  <div className="trace-enrich-list">
                    {localMatches.map((match) => (
                      <div className="enrich-card" key={match.id}>
                        <div className="enrich-head">
                          <code>{match.value}</code>
                          <div className="chip-row">
                            <Badge color="#fb923c" bg="rgba(251,146,60,.14)">
                              {match.threat_type}
                            </Badge>
                            <Badge>{INDICATOR_TYPE_LABELS[match.indicator_type] ?? match.indicator_type}</Badge>
                            <Badge>{match.confidence}% confidence</Badge>
                          </div>
                        </div>
                        <p>{match.description}</p>
                        <span className="muted small">
                          {match.source}
                          {match.tags.length > 0 ? ` · ${match.tags.join(', ')}` : ''}
                        </span>
                      </div>
                    ))}
                  </div>
                )}
              </section>

              {result.cve_details.length > 0 && (
                <section className="intel-section">
                  <h4>
                    CVE details <span className="count-badge">{result.cve_details.length}</span>
                  </h4>
                  <CveCards cves={result.cve_details} />
                </section>
              )}

              {techniques.length > 0 && (
                <section className="intel-section">
                  <h4>
                    MITRE ATT&CK techniques <span className="count-badge">{techniques.length}</span>
                  </h4>
                  <div className="trace-technique-grid">
                    {techniques.map((technique) => (
                      <div className="technique-card" key={`${technique.technique_id}-${technique.technique_name}`}>
                        <div className="technique-card-head">
                          <span className="technique-id">{technique.technique_id}</span>
                          <div>
                            <strong>{technique.technique_name}</strong>
                            <span className="muted small">{technique.tactic}</span>
                          </div>
                        </div>
                        {Array.isArray(technique.mitigations) && technique.mitigations.length > 0 && (
                          <ul className="mitigation-list">
                            {technique.mitigations.map((mitigation) => (
                              <li key={mitigation}>{mitigation}</li>
                            ))}
                          </ul>
                        )}
                      </div>
                    ))}
                  </div>
                </section>
              )}

              <section className="intel-section">
                <h4>
                  Recommendations <span className="count-badge">{result.recommendations.length}</span>
                </h4>
                <RecommendationList items={result.recommendations} />
              </section>
            </div>

            <aside className="intel-result-side">
              <div className="intel-gauge-card">
                <RiskGauge score={result.risk_score} size={200} />
                <VerdictBadge verdict={result.verdict} />
                <span className="muted small">Composite risk score (0–100)</span>
              </div>
              <div className="intel-relation-grid">
                <div className="intel-relation">
                  <span>Related alerts</span>
                  <strong>{result.related_alerts}</strong>
                </div>
                <div className="intel-relation">
                  <span>Related events</span>
                  <strong>{result.related_events}</strong>
                </div>
              </div>
              <div className="intel-side-block">
                <span className="fact-label">Sources consulted</span>
                <ul className="source-list">
                  {result.sources.map((source) => (
                    <li key={source}>
                      <Database size={12} /> {source}
                    </li>
                  ))}
                </ul>
              </div>
              <div className="intel-side-block">
                <span className="fact-label">Researched at</span>
                <span className="small">{formatDateTime(result.researched_at)}</span>
                <span className="muted small">
                  {result.llm_used ? 'LLM narrative appended to deterministic findings.' : 'Generated without LLM synthesis.'}
                </span>
              </div>
            </aside>
          </div>
        </Card>
      ) : (
        <Card title="How research works" subtitle="What happens when you research an observable or question" icon={BookOpen}>
          <div className="intel-how-grid">
            <div className="intel-how-card">
              <span className="empty-icon">
                <Crosshair size={20} />
              </span>
              <h4>Extract observables</h4>
              <p>IPs, domains, URLs, SHA-256/SHA-1/MD5 hashes and CVE IDs are parsed from free text or structured queries.</p>
            </div>
            <div className="intel-how-card">
              <span className="empty-icon">
                <Database size={20} />
              </span>
              <h4>Correlate with the feed & workspace</h4>
              <p>Observables are matched against the curated threat feed and counted in ingested events and alerts.</p>
            </div>
            <div className="intel-how-card">
              <span className="empty-icon">
                <Globe2 size={20} />
              </span>
              <h4>CVE lookup & MITRE context</h4>
              <p>CVEs resolve through the optional NVD integration (or built-in guidance when offline), with techniques and mitigations.</p>
            </div>
            <div className="intel-how-card">
              <span className="empty-icon">
                <Sparkles size={20} />
              </span>
              <h4>Actionable recommendations</h4>
              <p>Findings are synthesised into a verdict, risk score and prioritised defensive actions for the response team.</p>
            </div>
          </div>
        </Card>
      )}

      <Card
        title="Threat-intelligence feed"
        subtitle="Curated indicators used for enrichment, alerting and research (synthetic, documentation-safe data)"
        icon={Database}
        actions={
          <div className="button-row">
            <button type="button" className="btn btn-ghost btn-sm" onClick={() => indicators.refresh()}>
              <RefreshCw size={14} className={indicators.loading ? 'spin' : ''} /> Refresh
            </button>
            <button type="button" className="btn btn-primary btn-sm" onClick={syncFeed} disabled={syncing}>
              <RefreshCw size={14} className={syncing ? 'spin' : ''} /> {syncing ? 'Syncing…' : 'Sync built-in feed'}
            </button>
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
              placeholder="Search indicator value, threat type, description or source…"
              aria-label="Search indicators"
            />
            {searchInput && (
              <button type="button" className="clear-input" onClick={() => setSearchInput('')} aria-label="Clear search">
                <X size={13} />
              </button>
            )}
          </label>
          <label className="compact-field">
            <span>Type</span>
            <select
              value={typeFilter}
              onChange={(event) => {
                setTypeFilter(event.target.value);
                setPage(0);
              }}
            >
              <option value="">All types</option>
              {INDICATOR_TYPES.map((type) => (
                <option key={type} value={type}>
                  {INDICATOR_TYPE_LABELS[type] ?? type}
                </option>
              ))}
            </select>
          </label>
          {activeIndicatorFilters && (
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={() => {
                setTypeFilter('');
                setSearchInput('');
                setDebouncedSearch('');
                setPage(0);
              }}
            >
              <X size={14} /> Clear filters
            </button>
          )}
        </div>

        {indicators.error && <ErrorState message={indicators.error} onRetry={indicators.refresh} />}
        {!indicators.data && indicators.loading && <Loading label="Loading indicators…" />}
        {indicators.data && indicatorItems.length === 0 && (
          <EmptyState
            icon={Database}
            title="No indicators match these filters"
            description="Clear the search or type filter to see the full feed."
          />
        )}
        {indicators.data && indicatorItems.length > 0 && (
          <>
            <div className={`table-wrap ${indicators.loading ? 'table-refreshing' : ''}`}>
              <table className="data-table indicator-table">
                <thead>
                  <tr>
                    <th>Type</th>
                    <th>Indicator</th>
                    <th>Threat type</th>
                    <th>Confidence</th>
                    <th>Source &amp; context</th>
                    <th>Tags</th>
                    <th>Last seen</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {indicatorItems.map((indicator) => {
                    const tone = threatTone(indicator.threat_type);
                    return (
                      <tr key={indicator.id}>
                        <td>
                          <Badge>{INDICATOR_TYPE_LABELS[indicator.indicator_type] ?? indicator.indicator_type}</Badge>
                        </td>
                        <td className="indicator-value-cell">
                          <code>{indicator.value}</code>
                        </td>
                        <td>
                          <Badge color={tone} bg={`${tone}1f`}>
                            {indicator.threat_type}
                          </Badge>
                        </td>
                        <td className="confidence-cell">
                          <Meter value={indicator.confidence / 100} color={tone} showValue height={5} />
                          <span className="cell-sub">{indicator.confidence}%</span>
                        </td>
                        <td className="indicator-context-cell">
                          <span>{indicator.source}</span>
                          <span className="cell-sub clamp-2">{indicator.description}</span>
                        </td>
                        <td>
                          <div className="chip-row tight">
                            {indicator.tags.map((tag) => (
                              <span className="tag-chip" key={tag}>
                                {tag}
                              </span>
                            ))}
                          </div>
                        </td>
                        <td className="nowrap" title={formatDateTime(indicator.last_seen)}>
                          <span className="mono-small">{formatCompactDateTime(indicator.last_seen)}</span>
                          <span className="cell-sub">{formatRelative(indicator.last_seen)}</span>
                        </td>
                        <td>
                          <button
                            type="button"
                            className="btn btn-ghost btn-sm"
                            onClick={() => {
                              void runResearch(indicator.value);
                              window.scrollTo({ top: 0, behavior: 'smooth' });
                            }}
                            disabled={researching}
                          >
                            <Crosshair size={13} /> Research
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <Pagination page={page} pageSize={PAGE_SIZE} total={indicatorTotal} onPage={setPage} />
          </>
        )}
        <p className="table-hint">
          Feed entries are synthetic and use documentation IP ranges / .evil domains. Sync is idempotent: existing
          indicators are updated in place.
        </p>
      </Card>
    </div>
  );
}

function threatTone(threatType: string): string {
  const key = threatType.toLowerCase();
  if (key.includes('c2') || key.includes('exfil') || key.includes('ransom')) return '#f43f5e';
  if (key.includes('brute') || key.includes('credential') || key.includes('phish')) return '#fb923c';
  if (key.includes('scanner') || key.includes('recon')) return '#38bdf8';
  if (key.includes('malware') || key.includes('trojan') || key.includes('beacon')) return '#f472b6';
  return '#a78bfa';
}
