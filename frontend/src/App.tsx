import { BrowserRouter, Route, Routes } from 'react-router-dom';
import { ErrorBoundary } from './components/ErrorBoundary';
import { Layout } from './components/Layout';
import { ToastProvider } from './components/Toast';
import { Alerts } from './pages/Alerts';
import { Dashboard } from './pages/Dashboard';
import { IncidentDetail } from './pages/IncidentDetail';
import { Incidents } from './pages/Incidents';
import { LogAnalyzer } from './pages/LogAnalyzer';
import { MlInsights } from './pages/MlInsights';
import { NotFound } from './pages/NotFound';
import { SocAgent } from './pages/SocAgent';
import { ThreatIntel } from './pages/ThreatIntel';
import { AppProvider } from './state/AppContext';

export default function App() {
  return (
    <BrowserRouter>
      <ToastProvider>
        <AppProvider>
          <Routes>
            <Route
              element={
                <ErrorBoundary>
                  <Layout />
                </ErrorBoundary>
              }
            >
              <Route index element={<ErrorBoundary><Dashboard /></ErrorBoundary>} />
              <Route path="analyze" element={<ErrorBoundary><LogAnalyzer /></ErrorBoundary>} />
              <Route path="alerts" element={<ErrorBoundary><Alerts /></ErrorBoundary>} />
              <Route path="incidents" element={<ErrorBoundary><Incidents /></ErrorBoundary>} />
              <Route path="incidents/:incidentId" element={<ErrorBoundary><IncidentDetail /></ErrorBoundary>} />
              <Route path="agent" element={<ErrorBoundary><SocAgent /></ErrorBoundary>} />
              <Route path="intel" element={<ErrorBoundary><ThreatIntel /></ErrorBoundary>} />
              <Route path="ml" element={<ErrorBoundary><MlInsights /></ErrorBoundary>} />
              <Route path="*" element={<NotFound />} />
            </Route>
          </Routes>
        </AppProvider>
      </ToastProvider>
    </BrowserRouter>
  );
}
