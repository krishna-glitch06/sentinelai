import { Component, type ErrorInfo, type ReactNode } from 'react';
import { AlertTriangle, RefreshCw } from 'lucide-react';

interface ErrorBoundaryProps {
  children: ReactNode;
}

interface ErrorBoundaryState {
  error: Error | null;
}

/**
 * Catches unexpected rendering errors so a single broken view never blanks the
 * whole security console. Technical details stay collapsed behind a summary.
 */
export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  state: ErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    // Surface the component stack in the browser console for debugging.
    console.error('SentinelAI view crashed:', error, info.componentStack);
  }

  private reset = () => {
    this.setState({ error: null });
  };

  render(): ReactNode {
    const { error } = this.state;
    if (!error) return this.props.children;
    return (
      <div className="crash-screen" role="alert">
        <div className="crash-card">
          <span className="empty-icon">
            <AlertTriangle size={26} />
          </span>
          <h2>This view hit an unexpected error</h2>
          <p>
            The rest of the console is unaffected. Retry the view, or reload the page if the problem persists. No
            telemetry has been lost — all data lives in the backend workspace.
          </p>
          <div className="hero-actions">
            <button type="button" className="btn btn-primary" onClick={this.reset}>
              <RefreshCw size={15} /> Retry view
            </button>
            <button type="button" className="btn btn-ghost" onClick={() => window.location.reload()}>
              Reload console
            </button>
          </div>
          <details className="crash-details">
            <summary>Technical details</summary>
            <pre>{error.message}</pre>
          </details>
        </div>
      </div>
    );
  }
}
