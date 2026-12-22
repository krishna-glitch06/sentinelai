import {
  AlertCircle,
  Check,
  ChevronLeft,
  ChevronRight,
  Clipboard,
  Loader2,
  X,
  type LucideIcon,
} from 'lucide-react';
import {
  useEffect,
  useId,
  useRef,
  useState,
  type CSSProperties,
  type ReactNode,
} from 'react';
import ReactMarkdown from 'react-markdown';
import remarkGfm from 'remark-gfm';
import type { AlertStatus, IncidentStatus } from '../api/types';
import {
  ALERT_STATUS_META,
  INCIDENT_STATUS_META,
  categoryMeta,
  priorityMeta,
  severityMeta,
  sourceMeta,
  verdictMeta,
} from '../lib/constants';
import { formatPercent } from '../lib/format';

type ToneStyle = CSSProperties & { '--tone': string; '--tone-bg': string };

function toneStyle(color: string, bg: string): ToneStyle {
  return { '--tone': color, '--tone-bg': bg };
}

export function Badge({
  children,
  color = '#94a3b8',
  bg = 'rgba(148, 163, 184, 0.14)',
  className = '',
  title,
}: {
  children: ReactNode;
  color?: string;
  bg?: string;
  className?: string;
  title?: string;
}) {
  return (
    <span className={`badge ${className}`.trim()} style={toneStyle(color, bg)} title={title}>
      {children}
    </span>
  );
}

export function SeverityBadge({ severity, dot = true }: { severity: string; dot?: boolean }) {
  const meta = severityMeta(severity);
  return (
    <Badge color={meta.color} bg={meta.bg} className="badge-severity">
      {dot && <span className="badge-dot" style={{ background: meta.color }} />}
      {meta.label}
    </Badge>
  );
}

export function AlertStatusBadge({ status }: { status: AlertStatus | string }) {
  const meta = ALERT_STATUS_META[status] ?? { label: status, color: '#94a3b8', bg: 'rgba(148,163,184,.14)', description: '' };
  return (
    <Badge color={meta.color} bg={meta.bg} title={meta.description}>
      {meta.label}
    </Badge>
  );
}

export function IncidentStatusBadge({ status }: { status: IncidentStatus | string }) {
  const meta = INCIDENT_STATUS_META[status] ?? { label: status, color: '#94a3b8', bg: 'rgba(148,163,184,.14)', description: '' };
  return (
    <Badge color={meta.color} bg={meta.bg} title={meta.description}>
      {meta.label}
    </Badge>
  );
}

export function SourceBadge({ source }: { source: string }) {
  const meta = sourceMeta(source);
  return (
    <Badge color={meta.color} bg={`${meta.color}22`} title={meta.description}>
      {meta.short}
    </Badge>
  );
}

export function CategoryBadge({ category, short = true }: { category: string; short?: boolean }) {
  const meta = categoryMeta(category);
  return (
    <Badge color={meta.color} bg={`${meta.color}1f`} title={meta.label}>
      {short ? meta.short : meta.label}
    </Badge>
  );
}

export function VerdictBadge({ verdict }: { verdict: string }) {
  const meta = verdictMeta(verdict);
  return (
    <Badge color={meta.color} bg={meta.bg}>
      {meta.label}
    </Badge>
  );
}

export function PriorityBadge({ priority }: { priority: string }) {
  const meta = priorityMeta(priority);
  return (
    <Badge color={meta.color} bg={meta.bg}>
      {meta.label}
    </Badge>
  );
}

export function Card({
  children,
  title,
  subtitle,
  actions,
  className = '',
  bodyClassName = '',
  icon: Icon,
}: {
  children: ReactNode;
  title?: ReactNode;
  subtitle?: ReactNode;
  actions?: ReactNode;
  className?: string;
  bodyClassName?: string;
  icon?: LucideIcon;
}) {
  return (
    <section className={`card ${className}`.trim()}>
      {(title || actions) && (
        <header className="card-header">
          <div className="card-heading">
            {Icon && (
              <span className="card-icon">
                <Icon size={17} aria-hidden />
              </span>
            )}
            <div>
              {title && <h2 className="card-title">{title}</h2>}
              {subtitle && <p className="card-subtitle">{subtitle}</p>}
            </div>
          </div>
          {actions && <div className="card-actions">{actions}</div>}
        </header>
      )}
      <div className={`card-body ${bodyClassName}`.trim()}>{children}</div>
    </section>
  );
}

export function StatCard({
  label,
  value,
  hint,
  icon: Icon,
  tone = '#22d3ee',
  detail,
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  icon: LucideIcon;
  tone?: string;
  detail?: ReactNode;
}) {
  return (
    <div className="stat-card" style={{ '--tone': tone } as CSSProperties}>
      <div className="stat-top">
        <span className="stat-label">{label}</span>
        <span className="stat-icon">
          <Icon size={18} aria-hidden />
        </span>
      </div>
      <div className="stat-value">{value}</div>
      {hint && <div className="stat-hint">{hint}</div>}
      {detail && <div className="stat-detail">{detail}</div>}
    </div>
  );
}

export function Loading({ label = 'Loading telemetry…' }: { label?: string }) {
  return (
    <div className="state-box state-loading" role="status">
      <Loader2 className="spin" size={22} aria-hidden />
      <span>{label}</span>
    </div>
  );
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="state-box state-error" role="alert">
      <AlertCircle size={22} aria-hidden />
      <div>
        <strong>Something went wrong</strong>
        <p>{message}</p>
      </div>
      {onRetry && (
        <button type="button" className="btn btn-ghost btn-sm" onClick={onRetry}>
          Retry
        </button>
      )}
    </div>
  );
}

export function EmptyState({
  icon: Icon,
  title,
  description,
  action,
}: {
  icon: LucideIcon;
  title: string;
  description?: string;
  action?: ReactNode;
}) {
  return (
    <div className="state-box state-empty">
      <span className="empty-icon">
        <Icon size={24} aria-hidden />
      </span>
      <div>
        <strong>{title}</strong>
        {description && <p>{description}</p>}
      </div>
      {action}
    </div>
  );
}

export function Meter({
  value,
  color,
  label,
  showValue = false,
  height = 6,
}: {
  value: number;
  color?: string;
  label?: string;
  showValue?: boolean;
  height?: number;
}) {
  const safe = Number.isFinite(value) ? Math.min(1, Math.max(0, value)) : 0;
  return (
    <div className="meter-wrap">
      {(label || showValue) && (
        <div className="meter-label">
          <span>{label}</span>
          {showValue && <span>{formatPercent(safe, 0)}</span>}
        </div>
      )}
      <div className="meter" style={{ height }}>
        <span
          className="meter-fill"
          style={{ width: `${safe * 100}%`, background: color ?? 'var(--accent)' }}
        />
      </div>
    </div>
  );
}

export function Drawer({
  title,
  subtitle,
  onClose,
  children,
  footer,
  width = 560,
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  width?: number;
}) {
  const titleId = useId();
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', onKey);
    const previous = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      document.removeEventListener('keydown', onKey);
      document.body.style.overflow = previous;
    };
  }, [onClose]);

  return (
    <div className="drawer-layer">
      <button type="button" className="drawer-backdrop" aria-label="Close panel" onClick={onClose} />
      <aside className="drawer" style={{ '--drawer-width': `${width}px` } as CSSProperties} role="dialog" aria-modal="true" aria-labelledby={titleId}>
        <header className="drawer-header">
          <div>
            <h2 id={titleId}>{title}</h2>
            {subtitle && <div className="drawer-subtitle">{subtitle}</div>}
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close panel">
            <X size={18} />
          </button>
        </header>
        <div className="drawer-body">{children}</div>
        {footer && <footer className="drawer-footer">{footer}</footer>}
      </aside>
    </div>
  );
}

export function Modal({
  title,
  subtitle,
  onClose,
  children,
  footer,
  wide = false,
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  wide?: boolean;
}) {
  const titleId = useId();
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', onKey);
    const previous = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      document.removeEventListener('keydown', onKey);
      document.body.style.overflow = previous;
    };
  }, [onClose]);
  return (
    <div className="modal-layer">
      <button type="button" className="drawer-backdrop" aria-label="Close dialog" onClick={onClose} />
      <div className={`modal ${wide ? 'modal-wide' : ''}`} role="dialog" aria-modal="true" aria-labelledby={titleId}>
        <header className="drawer-header">
          <div>
            <h2 id={titleId}>{title}</h2>
            {subtitle && <div className="drawer-subtitle">{subtitle}</div>}
          </div>
          <button type="button" className="icon-btn" onClick={onClose} aria-label="Close dialog">
            <X size={18} />
          </button>
        </header>
        <div className="modal-body">{children}</div>
        {footer && <footer className="drawer-footer">{footer}</footer>}
      </div>
    </div>
  );
}

export function Tabs<T extends string>({
  tabs,
  active,
  onChange,
}: {
  tabs: { id: T; label: string; count?: number }[];
  active: T;
  onChange: (id: T) => void;
}) {
  return (
    <div className="tabs" role="tablist">
      {tabs.map((tab) => (
        <button
          key={tab.id}
          type="button"
          role="tab"
          aria-selected={active === tab.id}
          className={`tab ${active === tab.id ? 'active' : ''}`}
          onClick={() => onChange(tab.id)}
        >
          {tab.label}
          {typeof tab.count === 'number' && <span className="tab-count">{tab.count}</span>}
        </button>
      ))}
    </div>
  );
}

export function Toggle({
  checked,
  onChange,
  label,
  description,
  disabled = false,
}: {
  checked: boolean;
  onChange: (value: boolean) => void;
  label: string;
  description?: string;
  disabled?: boolean;
}) {
  return (
    <label className={`toggle ${disabled ? 'disabled' : ''}`}>
      <input
        type="checkbox"
        checked={checked}
        disabled={disabled}
        onChange={(event) => onChange(event.target.checked)}
      />
      <span className="toggle-track" aria-hidden>
        <span className="toggle-thumb" />
      </span>
      <span className="toggle-text">
        <strong>{label}</strong>
        {description && <small>{description}</small>}
      </span>
    </label>
  );
}

export function CopyButton({ value, label = 'Copy' }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  const timer = useRef<number | null>(null);
  useEffect(
    () => () => {
      if (timer.current) window.clearTimeout(timer.current);
    },
    [],
  );
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      if (timer.current) window.clearTimeout(timer.current);
      timer.current = window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };
  return (
    <button type="button" className="btn btn-ghost btn-sm" onClick={copy} title={`Copy ${label.toLowerCase()}`}>
      {copied ? <Check size={14} /> : <Clipboard size={14} />}
      {copied ? 'Copied' : label}
    </button>
  );
}

export function Pagination({
  page,
  pageSize,
  total,
  onPage,
}: {
  page: number;
  pageSize: number;
  total: number;
  onPage: (page: number) => void;
}) {
  const pages = Math.max(1, Math.ceil(total / Math.max(1, pageSize)));
  const current = Math.min(Math.max(0, page), pages - 1);
  const start = total === 0 ? 0 : current * pageSize + 1;
  const end = Math.min(total, (current + 1) * pageSize);
  return (
    <div className="pagination">
      <span>
        {total === 0 ? 'No results' : `Showing ${start}–${end} of ${total}`}
      </span>
      <div className="pagination-controls">
        <button type="button" className="btn btn-ghost btn-sm" disabled={current <= 0} onClick={() => onPage(current - 1)}>
          <ChevronLeft size={15} /> Prev
        </button>
        <span className="page-indicator">
          {current + 1} / {pages}
        </span>
        <button
          type="button"
          className="btn btn-ghost btn-sm"
          disabled={current >= pages - 1}
          onClick={() => onPage(current + 1)}
        >
          Next <ChevronRight size={15} />
        </button>
      </div>
    </div>
  );
}

export function Markdown({ children }: { children: string }) {
  return (
    <div className="markdown">
      <ReactMarkdown
        remarkPlugins={[remarkGfm]}
        components={{
          a: ({ href, children: linkChildren }) => (
            <a href={href} target="_blank" rel="noreferrer noopener">
              {linkChildren}
            </a>
          ),
        }}
      >
        {children}
      </ReactMarkdown>
    </div>
  );
}

export function JsonBlock({ value, label = 'Raw JSON', open = false }: { value: unknown; label?: string; open?: boolean }) {
  let text: string;
  try {
    text = JSON.stringify(value, null, 2);
  } catch {
    text = String(value);
  }
  return (
    <details className="json-block" open={open}>
      <summary>{label}</summary>
      <pre>{text}</pre>
    </details>
  );
}

export function KeyValue({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="kv">
      <dt>{label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

export function InfoNote({ children, tone = '#38bdf8' }: { children: ReactNode; tone?: string }) {
  return (
    <div className="info-note" style={{ '--tone': tone } as CSSProperties}>
      <AlertCircle size={15} aria-hidden />
      <span>{children}</span>
    </div>
  );
}

export function Confidence({ value }: { value: number }) {
  const color = value >= 0.9 ? '#f43f5e' : value >= 0.75 ? '#fb923c' : value >= 0.5 ? '#fbbf24' : '#38bdf8';
  return (
    <div className="confidence">
      <Meter value={value} color={color} height={5} />
      <span>{formatPercent(value, 0)}</span>
    </div>
  );
}
