import { ArrowLeft, Compass, LayoutDashboard } from 'lucide-react';
import { Link } from 'react-router-dom';
import { NAV_ITEMS } from '../lib/constants';

export function NotFound() {
  return (
    <div className="not-found">
      <div className="not-found-card">
        <span className="not-found-code">404</span>
        <span className="empty-icon">
          <Compass size={26} />
        </span>
        <h2>This route is outside the monitored perimeter</h2>
        <p>
          The page you requested does not exist in the SentinelAI console. Return to the dashboard or jump to one of the
          operational workspaces below.
        </p>
        <div className="hero-actions">
          <Link to="/" className="btn btn-primary">
            <LayoutDashboard size={15} /> Back to dashboard
          </Link>
          <Link to="/analyze" className="btn btn-ghost">
            <ArrowLeft size={15} /> Analyze telemetry
          </Link>
        </div>
        <nav className="not-found-links" aria-label="Workspace links">
          {NAV_ITEMS.filter((item) => item.to !== '/').map((item) => (
            <Link key={item.to} to={item.to} className="text-link">
              {item.label}
            </Link>
          ))}
        </nav>
      </div>
    </div>
  );
}
