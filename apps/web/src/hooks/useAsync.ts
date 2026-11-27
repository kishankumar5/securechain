import { useCallback, useEffect, useRef, useState } from 'react';

export type AsyncState<T> =
  { status: 'loading' } | { status: 'error'; error: unknown } | { status: 'ready'; data: T };

const LOADING = { status: 'loading' } as const;

/**
 * Runs `load` whenever `key` changes (or reload() is called), aborting the
 * previous run. Results for an outdated key are ignored.
 */
export function useAsync<T>(key: string, load: (signal: AbortSignal) => Promise<T>) {
  const loadRef = useRef(load);
  useEffect(() => {
    loadRef.current = load;
  });

  const [reloads, setReloads] = useState(0);
  const token = `${reloads}:${key}`;
  const [settled, setSettled] = useState<{ token: string; state: AsyncState<T> } | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    loadRef.current(controller.signal).then(
      (data) => {
        if (!controller.signal.aborted) setSettled({ token, state: { status: 'ready', data } });
      },
      (error: unknown) => {
        if (!controller.signal.aborted) setSettled({ token, state: { status: 'error', error } });
      },
    );
    return () => controller.abort();
  }, [token]);

  const reload = useCallback(() => setReloads((n) => n + 1), []);
  /** Updates loaded data in place (after a successful mutation). */
  const mutate = useCallback(
    (update: (data: T) => T) =>
      setSettled((s) =>
        s && s.state.status === 'ready'
          ? { token: s.token, state: { status: 'ready', data: update(s.state.data) } }
          : s,
      ),
    [],
  );

  const state: AsyncState<T> = settled?.token === token ? settled.state : LOADING;
  return { state, reload, mutate };
}
