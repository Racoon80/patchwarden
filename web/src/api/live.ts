// One EventSource for the whole app (/api/events) + a tiny external store for live state.
import { useEffect, useSyncExternalStore } from "react";
import { useQueryClient } from "@tanstack/react-query";
import { invalidateFor, keys } from "./hooks";
import { getLang } from "../i18n";
import type { ChangedEvent, Dashboard, Progress, StateEvent } from "./types";

export type LiveStatus = "connecting" | "open" | "down";
export interface LiveState {
  status: LiveStatus;
  /** undefined = no progress event received yet (fall back to /api/dashboard). */
  progress: Progress | null | undefined;
  busy: boolean | undefined;
  scanRunning: boolean | undefined;
  /** Bumped on every progress event so timers can re-render. */
  tick: number;
}

let state: LiveState = { status: "connecting", progress: undefined, busy: undefined, scanRunning: undefined, tick: 0 };
const subs = new Set<() => void>();
function set(p: Partial<LiveState>) {
  state = { ...state, ...p };
  subs.forEach((f) => f());
}
const subscribe = (f: () => void) => {
  subs.add(f);
  return () => subs.delete(f);
};
export const useLive = () => useSyncExternalStore(subscribe, () => state);

/** Live progress with a fallback to what the dashboard said. */
export function useProgress(dash?: Dashboard): Progress | null {
  const live = useLive();
  if (live.progress !== undefined) return live.progress;
  return dash?.progress ?? null;
}

function parse<T>(e: MessageEvent): T | null {
  try {
    return JSON.parse(String(e.data)) as T;
  } catch {
    return null;
  }
}

/** Mount once (inside the logged-in shell). */
export function useEventStream(enabled: boolean) {
  const qc = useQueryClient();
  useEffect(() => {
    if (!enabled) return;
    let es: EventSource | null = null;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let attempt = 0;
    let stopped = false;
    let wasDown = false;

    const connect = () => {
      if (stopped) return;
      set({ status: attempt ? "down" : "connecting" });
      es = new EventSource("/api/events?lang=" + getLang(), { withCredentials: true });
      es.onopen = () => {
        attempt = 0;
        set({ status: "open" });
        if (wasDown) {
          // we may have missed events: refresh everything that is on screen
          void qc.invalidateQueries();
          wasDown = false;
        }
      };
      es.addEventListener("progress", (e) => {
        const p = parse<Progress | null>(e as MessageEvent);
        set({ progress: p, tick: state.tick + 1 });
        if (p === null) void qc.invalidateQueries({ queryKey: keys.dashboard });
      });
      es.addEventListener("state", (e) => {
        const s = parse<StateEvent>(e as MessageEvent);
        if (!s) return;
        const scanEnded = state.scanRunning === true && !s.scan_running;
        set({ busy: s.busy, scanRunning: s.scan_running });
        if (scanEnded) void qc.invalidateQueries({ queryKey: keys.dashboard });
        qc.setQueryData<Dashboard>(keys.dashboard, (d) => (d ? { ...d, busy: s.busy, scan: { ...d.scan, running: s.scan_running } } : d));
      });
      es.addEventListener("changed", (e) => {
        const c = parse<ChangedEvent>(e as MessageEvent);
        if (c?.what) invalidateFor(qc, c.what);
      });
      es.onerror = () => {
        // The browser retries by itself while readyState is CONNECTING. If it gave up (CLOSED,
        // e.g. 401/5xx), we reconnect with backoff; a 401 is caught by the /me check below.
        set({ status: "down" });
        wasDown = true;
        if (es && es.readyState === EventSource.CLOSED) {
          es.close();
          const delay = Math.min(30_000, 1000 * 2 ** attempt) + Math.random() * 500;
          attempt++;
          timer = setTimeout(() => {
            void qc.invalidateQueries({ queryKey: keys.me });
            connect();
          }, delay);
        }
      };
    };
    connect();
    return () => {
      stopped = true;
      clearTimeout(timer);
      es?.close();
      set({ status: "connecting", progress: undefined, busy: undefined, scanRunning: undefined });
    };
  }, [enabled, qc]);
}
