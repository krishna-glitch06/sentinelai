import {
  Activity,
  BellRing,
  Bot,
  BrainCircuit,
  ChevronRight,
  Database,
  FileSearch,
  Globe2,
  LayoutDashboard,
  Mail,
  Menu,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  X,
  type LucideIcon,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { NavLink, Outlet, useLocation } from 'react-router-dom';
import { NAV_ITEMS } from '../lib/constants';
import { formatCompactNumber } from '../lib/format';
import { useApp } from '../state/AppContext';
import { useToast } from './Toast';

const NAV_ICONS: Record<string, LucideIcon> = {
  '/': LayoutDashboard,
  '/analyze': FileSearch,
  '/alerts': BellRing,
  '/incidents': ShieldAlert,
  '/agent': Bot,
  '/intel': Globe2,
  '/ml': BrainCircuit,
};

function navBadge(path: string, openAlerts: number, activeIncidents: number): number | null {
  if (path === '/alerts') return openAlerts || null;
  if (path === '/incidents') return activeIncidents || null;
  return null;
}

export function Layout() {
  const { meta, health, overview, loading, refreshAll } = useApp();
  const toast = useToast();
  const location = useLocation();
  const [menuOpen, setMenuOpen] = useState(false);

  useEffect(() => {
    setMenuOpen(false);
  }, [location.pathname]);

  useEffect(() => {
    window.scrollTo({ top: 0 });
  }, [location.pathname]);

  const activeItem = [...NAV_ITEMS]
    .sort((a, b) => b.to.length - a.to.length)
    .find((item) => (item.end ? location.pathname === item.to : location.pathname.startsWith(item.to)));
  const isIncidentDetail = /^\/incidents\/[^/]+/.test(location.pathname);
  const isAgent = location.pathname.startsWith('/agent');
  const title = isIncidentDetail ? 'Incident investigation' : isAgent ? 'Autonomous SOC analyst' : activeItem?.label ?? 'SentinelAI';
  const subtitle = isIncidentDetail
    ? 'Attack chain, evidence, entity graph and reporting'
    : isAgent
      ? 'Tool-driven investigation with a full reasoning trace'
      : activeItem?.description ?? 'Autonomous cybersecurity intelligence';

  const openAlerts = overview?.alerts.open ?? 0;
  const activeIncidents = overview?.incidents.active ?? 0;
  const healthy = health?.status === 'ok';
  const operational = health?.database === 'ok';

  const refresh = () => {
    refreshAll();
    toast.push('Refreshing telemetry and detections…', 'info');
  };

  return (
    <div className="app-shell">
      <div className={`sidebar-scrim ${menuOpen ? 'visible' : ''}`} onClick={() => setMenuOpen(false)} aria-hidden />
      <aside className={`sidebar ${menuOpen ? 'open' : ''}`}>
        <div className="brand">
          <div className="brand-mark">
            <ShieldCheck size={24} aria-hidden />
          </div>
          <div>
            <div className="brand-name">Sentinel<span>AI</span></div>
            <div className="brand-tag">Autonomous security intelligence</div>
          </div>
          <button type="button" className="icon-btn sidebar-close" onClick={() => setMenuOpen(false)} aria-label="Close navigation">
            <X size={18} />
          </button>
        </div>

        <div className="sidebar-section-label">Operations</div>
        <nav className="nav" aria-label="Primary">
          {NAV_ITEMS.slice(0, 4).map((item) => {
            const Icon = NAV_ICONS[item.to] ?? Activity;
            const badge = navBadge(item.to, openAlerts, activeIncidents);
            return (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}
              >
                <Icon size={17} aria-hidden />
                <span className="nav-label">{item.label}</span>
                {badge !== null && <span className="nav-badge">{badge}</span>}
              </NavLink>
            );
          })}
        </nav>

        <div className="sidebar-section-label">Intelligence</div>
        <nav className="nav" aria-label="Intelligence">
          {NAV_ITEMS.slice(4).map((item) => {
            const Icon = NAV_ICONS[item.to] ?? Activity;
            return (
              <NavLink
                key={item.to}
                to={item.to}
                className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}
              >
                <Icon size={17} aria-hidden />
                <span className="nav-label">{item.label}</span>
              </NavLink>
            );
          })}
        </nav>

        <div className="sidebar-spacer" />

        <div className="sidebar-status">
          <div className="sidebar-status-title">
            <Sparkles size={14} />
            System status
          </div>
          <div className="status-line">
            <span className={`status-dot ${healthy ? 'ok' : 'warn'}`} />
            <span>API {health?.status ?? 'connecting'}</span>
            <span className="status-sep">·</span>
            <Database size={12} />
            <span>{operational ? 'database ok' : 'checking'}</span>
          </div>
          <div className="status-line">
            <span className={`status-dot ${meta?.llm_enabled ? 'ok' : 'muted'}`} />
            <span>{meta?.llm_enabled ? 'LLM synthesis enabled' : 'Deterministic analysis'}</span>
          </div>
          <div className="sidebar-meta">
            <span>v{meta?.version ?? '1.0.0'}</span>
            <span>{meta?.environment ?? 'local'}</span>
          </div>
        </div>

        <div className="sidebar-credit">
          <span>
            Developed by <strong>Krishna Thakur</strong>
          </span>
          <a href="mailto:25thakurkj@rbunagpur.in" title="Contact the developer">
            <Mail size={11} aria-hidden />
            25thakurkj@rbunagpur.in
          </a>
        </div>
      </aside>

      <div className="main">
        <header className="topbar">
          <button type="button" className="icon-btn menu-btn" onClick={() => setMenuOpen(true)} aria-label="Open navigation">
            <Menu size={20} />
          </button>
          <div className="topbar-heading">
            <div className="breadcrumb">
              <span>SentinelAI</span>
              <ChevronRight size={12} />
              <span className="breadcrumb-current">{title}</span>
            </div>
            <h1>{title}</h1>
            <p>{subtitle}</p>
          </div>
          <div className="topbar-actions">
            <div className="status-cluster">
              <span className="status-pill">
                <span className={`status-dot ${healthy ? 'ok' : 'warn'}`} />
                {healthy ? 'Operational' : 'Degraded'}
              </span>
              <span className="status-pill hide-sm">
                <BrainCircuit size={13} />
                ML {health?.ml_ready === false ? 'warming' : 'ready'}
              </span>
              <span className="status-pill hide-md">
                <Globe2 size={13} />
                {meta?.nvd_enabled ? 'NVD online' : 'Offline intel'}
              </span>
            </div>
            <button type="button" className="btn btn-ghost btn-sm" onClick={refresh} title="Refresh dashboard data">
              <RefreshCw size={15} className={loading ? 'spin' : ''} />
              <span className="hide-sm">Refresh</span>
            </button>
          </div>
        </header>

        <main className="content">
          <Outlet />
        </main>
        <footer className="app-footer">
          <span>
            <ShieldCheck size={13} /> SentinelAI — autonomous detection, correlation and investigation
          </span>
          <span className="footer-credit">
            Developed by <strong>Krishna Thakur</strong>
            <span aria-hidden>·</span>
            <a href="mailto:25thakurkj@rbunagpur.in" title="Contact the developer">
              <Mail size={11} aria-hidden />
              25thakurkj@rbunagpur.in
            </a>
          </span>
          <span>
            {formatCompactNumber(overview?.events.total ?? 0)} events · {formatCompactNumber(overview?.alerts.total ?? 0)} alerts ·{' '}
            {formatCompactNumber(overview?.incidents.total ?? 0)} incidents
          </span>
        </footer>
      </div>
    </div>
  );
}
