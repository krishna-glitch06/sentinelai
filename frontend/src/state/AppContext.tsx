import { createContext, useCallback, useContext, useMemo, type ReactNode } from 'react';
import { api } from '../api/client';
import type { HealthOut, MetaOut, OverviewResponse } from '../api/types';
import { useAsync } from '../hooks/useAsync';

interface AppContextValue {
  meta: MetaOut | null;
  health: HealthOut | null;
  overview: OverviewResponse | null;
  loading: boolean;
  error: string | null;
  refreshAll: () => void;
  refreshOverview: () => void;
  refreshMeta: () => void;
}

const AppContext = createContext<AppContextValue | null>(null);

export function AppProvider({ children }: { children: ReactNode }) {
  const meta = useAsync<MetaOut>((signal) => api.meta(signal), []);
  const health = useAsync<HealthOut>((signal) => api.health(signal), []);
  const overview = useAsync<OverviewResponse>((signal) => api.overview(signal), []);

  const refreshAll = useCallback(() => {
    meta.refresh();
    health.refresh();
    overview.refresh();
  }, [meta.refresh, health.refresh, overview.refresh]);

  const refreshOverview = useCallback(() => overview.refresh(), [overview.refresh]);
  const refreshMeta = useCallback(() => {
    meta.refresh();
    health.refresh();
  }, [meta.refresh, health.refresh]);

  const value = useMemo<AppContextValue>(
    () => ({
      meta: meta.data,
      health: health.data,
      overview: overview.data,
      loading: meta.loading || health.loading || overview.loading,
      error: overview.error ?? meta.error ?? health.error,
      refreshAll,
      refreshOverview,
      refreshMeta,
    }),
    [
      meta.data,
      meta.loading,
      meta.error,
      health.data,
      health.loading,
      health.error,
      overview.data,
      overview.loading,
      overview.error,
      refreshAll,
      refreshOverview,
      refreshMeta,
    ],
  );

  return <AppContext.Provider value={value}>{children}</AppContext.Provider>;
}

export function useApp(): AppContextValue {
  const context = useContext(AppContext);
  if (!context) throw new Error('useApp must be used inside <AppProvider>');
  return context;
}
