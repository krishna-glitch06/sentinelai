import { useCallback, useEffect, useRef, useState, type DependencyList } from 'react';
import { errorMessage, isAbortError } from '../api/client';

export interface AsyncResult<T> {
  data: T | null;
  error: string | null;
  loading: boolean;
  refresh: () => void;
  setData: (updater: T | null | ((current: T | null) => T | null)) => void;
}

/**
 * Minimal data-fetching hook with abort handling and manual refresh.
 *
 * The loader is kept in a ref so callers can pass an inline arrow function without
 * causing an effect loop; `deps` controls when the request is re-run.
 */
export function useAsync<T>(
  loader: (signal: AbortSignal) => Promise<T>,
  deps: DependencyList,
  options: { enabled?: boolean; initial?: T | null } = {},
): AsyncResult<T> {
  const { enabled = true, initial = null } = options;
  const loaderRef = useRef(loader);
  loaderRef.current = loader;
  const [data, setData] = useState<T | null>(initial);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState<boolean>(enabled);
  const [nonce, setNonce] = useState(0);
  const depsKey = JSON.stringify(deps);

  useEffect(() => {
    if (!enabled) {
      setLoading(false);
      setError(null);
      return;
    }
    const controller = new AbortController();
    let active = true;
    setLoading(true);
    setError(null);
    loaderRef
      .current(controller.signal)
      .then((result) => {
        if (!active) return;
        setData(result);
        setLoading(false);
      })
      .catch((cause: unknown) => {
        if (!active || isAbortError(cause)) return;
        setError(errorMessage(cause));
        setLoading(false);
      });
    return () => {
      active = false;
      controller.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [depsKey, enabled, nonce]);

  const refresh = useCallback(() => setNonce((value) => value + 1), []);
  const update = useCallback((updater: T | null | ((current: T | null) => T | null)) => {
    setData((current) => (typeof updater === 'function' ? (updater as (value: T | null) => T | null)(current) : updater));
  }, []);

  return { data, error, loading, refresh, setData: update };
}
