"use client";
import { type DependencyList, useCallback, useEffect, useRef, useState } from "react";
import { ApiError } from "@/lib/api";

export interface Loaded<T> { data: T | null; error: ApiError | null; loading: boolean; reload: () => void }

export const toApiError = (err: unknown) =>
  err instanceof ApiError ? err : new ApiError(0, "page_error", "Something went wrong in this page. Reload it and try again.", null);

/** Reads from the API again whenever `deps` change. Old data stays until the new arrives. */
export function useApi<T>(read: (signal: AbortSignal) => Promise<T>, deps: DependencyList): Loaded<T> {
  const [state, setState] = useState<{ data: T | null; error: ApiError | null; loading: boolean }>({ data: null, error: null, loading: true });
  const [turn, setTurn] = useState(0);
  const latest = useRef(read);
  latest.current = read;
  useEffect(() => {
    const ctl = new AbortController();
    setState((s) => ({ ...s, loading: true }));
    latest.current(ctl.signal).then(
      (data) => { if (!ctl.signal.aborted) setState({ data, error: null, loading: false }); },
      (err: unknown) => { if (!ctl.signal.aborted) setState((s) => ({ ...s, error: toApiError(err), loading: false })); },
    );
    return () => ctl.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [turn, ...deps]);
  const reload = useCallback(() => setTurn((t) => t + 1), []);
  return { ...state, reload };
}

/** A list that grows with "Show more". */
export function usePaged<T>(read: (cursor: string | undefined, signal?: AbortSignal) => Promise<{ items: T[]; next_cursor: string | null }>, deps: DependencyList) {
  const first = useApi((s) => read(undefined, s), deps);
  const [extra, setExtra] = useState<{ base: unknown; items: T[]; next: string | null } | null>(null);
  const [busy, setBusy] = useState(false);
  const [moreError, setMoreError] = useState<ApiError | null>(null);
  const mine = extra && extra.base === first.data ? extra : null; // a reload starts over
  const next = mine ? mine.next : (first.data?.next_cursor ?? null);

  async function more() {
    if (!next || busy) return;
    const base = first.data;
    setBusy(true);
    setMoreError(null);
    try {
      const page = await read(next);
      setExtra({ base, items: [...(mine?.items ?? []), ...page.items], next: page.next_cursor });
    } catch (err) {
      setMoreError(toApiError(err));
    } finally {
      setBusy(false);
    }
  }
  return { ...first, items: first.data ? [...first.data.items, ...(mine?.items ?? [])] : null, hasMore: next !== null, more, busy, moreError };
}
