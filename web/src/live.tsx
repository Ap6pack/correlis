import { useCallback, useEffect, useRef, useState } from "react";

export const SCENE_DETAIL_REFRESH_MS = 10_000;
export const SCENE_LIST_REFRESH_MS = 15_000;
/** Safety-net polling interval while server push is connected. */
export const PUSH_FALLBACK_REFRESH_MS = 60_000;
/** How long to wait before reopening a stream the server refused or failed. */
export const STREAM_RETRY_MS = 30_000;
const STORAGE_KEY = "correlis.live";

/**
 * Run ``refresh`` every ``intervalMs`` while ``enabled`` and the page is visible.
 * Runs are never concurrent; a hidden tab pauses, and becoming visible refreshes
 * immediately. The returned function requests a refresh now; one requested
 * during a run happens right after it.
 */
export function usePolling(refresh: () => Promise<unknown>, intervalMs: number, enabled: boolean): () => void {
  const latest = useRef(refresh);
  latest.current = refresh;
  const trigger = useRef<() => void>(() => {});

  useEffect(() => {
    if (!enabled) {
      trigger.current = () => {};
      return undefined;
    }
    let timer: ReturnType<typeof setTimeout> | undefined;
    let running = false;
    let pending = false;
    let stopped = false;

    const tick = async () => {
      if (stopped || document.visibilityState === "hidden") return;
      if (running) {
        pending = true;
        return;
      }
      running = true;
      pending = false;
      try {
        await latest.current();
      } finally {
        running = false;
        if (pending && !stopped) void tick();
        else schedule();
      }
    };
    trigger.current = () => void tick();
    const schedule = () => {
      if (stopped) return;
      clearTimeout(timer);
      timer = setTimeout(() => void tick(), intervalMs);
    };
    const onVisibility = () => {
      if (document.visibilityState === "visible") void tick();
    };

    schedule();
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      stopped = true;
      clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [intervalMs, enabled]);

  return useCallback(() => trigger.current(), []);
}

export type StreamStatus = "off" | "connecting" | "open" | "unavailable";

export type TenantEvent =
  | { type: "ready" }
  | { type: "resync" }
  | { type: "scenes_changed"; scenes: { projection_version: string; scene_id: string; state: string }[] }
  | { type: "actions_recorded"; actions: { target_type: string; target_id: string; action_type: string }[] };

const tenantEventsUrl = (tenant: string) => `/api/v1/tenants/${encodeURIComponent(tenant)}/events`;

/**
 * Subscribe to the tenant's server-sent change notifications while ``enabled``.
 * Events only say what changed; callers refetch through the normal API. The
 * browser reconnects on its own after a dropped connection; if the server
 * refuses the stream or reports an error, it is reopened after a pause.
 */
export function useTenantEvents(tenant: string, enabled: boolean, onEvent: (event: TenantEvent) => void): StreamStatus {
  const handler = useRef(onEvent);
  handler.current = onEvent;
  const [status, setStatus] = useState<StreamStatus>("off");

  useEffect(() => {
    if (!enabled) {
      setStatus("off");
      return undefined;
    }
    if (typeof EventSource === "undefined") {
      setStatus("unavailable");
      return undefined;
    }
    let source: EventSource | null = null;
    let retry: ReturnType<typeof setTimeout> | undefined;
    let stopped = false;

    const parse = (event: MessageEvent): Record<string, unknown> => {
      try {
        const data = JSON.parse(String(event.data));
        return data && typeof data === "object" ? data : {};
      } catch {
        return {};
      }
    };
    const pauseThenReopen = () => {
      source?.close();
      source = null;
      setStatus("unavailable");
      clearTimeout(retry);
      retry = setTimeout(open, STREAM_RETRY_MS);
    };
    function open() {
      if (stopped) return;
      setStatus("connecting");
      const es = new EventSource(tenantEventsUrl(tenant));
      source = es;
      es.addEventListener("ready", () => {
        setStatus("open");
        handler.current({ type: "ready" });
      });
      es.addEventListener("resync", () => handler.current({ type: "resync" }));
      es.addEventListener("scenes_changed", (e) => {
        const scenes = parse(e as MessageEvent).scenes;
        if (Array.isArray(scenes)) handler.current({ type: "scenes_changed", scenes });
      });
      es.addEventListener("actions_recorded", (e) => {
        const actions = parse(e as MessageEvent).actions;
        if (Array.isArray(actions)) handler.current({ type: "actions_recorded", actions });
      });
      es.addEventListener("stream_error", pauseThenReopen);
      es.onerror = () => {
        if (es.readyState === EventSource.CLOSED) pauseThenReopen();
        else setStatus("connecting");
      };
    }

    open();
    return () => {
      stopped = true;
      clearTimeout(retry);
      source?.close();
    };
  }, [tenant, enabled]);

  return status;
}

/**
 * Keep a view fresh: refetch as soon as a relevant change is pushed (and after
 * every stream (re)connect or resync), and poll on ``intervalMs`` only when push
 * is not connected; while it is, poll rarely as a safety net.
 */
export function useLiveRefresh(options: {
  tenant: string;
  refresh: () => Promise<unknown>;
  intervalMs: number;
  enabled: boolean;
  relevant: (event: TenantEvent) => boolean;
}): StreamStatus {
  const { tenant, refresh, intervalMs, enabled, relevant } = options;
  const isRelevant = useRef(relevant);
  isRelevant.current = relevant;
  const triggerRef = useRef<() => void>(() => {});
  const status = useTenantEvents(tenant, enabled, (event) => {
    if (event.type === "ready" || event.type === "resync" || isRelevant.current(event)) triggerRef.current();
  });
  triggerRef.current = usePolling(refresh, status === "open" ? PUSH_FALLBACK_REFRESH_MS : intervalMs, enabled);
  return status;
}

function readPreference(): boolean {
  try {
    return window.localStorage.getItem(STORAGE_KEY) !== "off";
  } catch {
    return true;
  }
}

/** Per-viewer live-refresh preference, remembered in localStorage when available. */
export function useLive(): [boolean, (on: boolean) => void] {
  const [live, setLive] = useState(readPreference);
  const update = useCallback((on: boolean) => {
    setLive(on);
    try {
      window.localStorage.setItem(STORAGE_KEY, on ? "on" : "off");
    } catch {
      // Storage can be unavailable (private mode); the toggle still works for this page.
    }
  }, []);
  return [live, update];
}

/** Replace state only when the new value differs, so polling does not re-render needlessly. */
export function changed(previous: unknown, next: unknown): boolean {
  return JSON.stringify(previous) !== JSON.stringify(next);
}

export function LiveIndicator({
  live,
  onToggle,
  updatedAt,
  failed,
  stream = "off",
}: {
  live: boolean;
  onToggle: (on: boolean) => void;
  updatedAt: number | null;
  failed: boolean;
  stream?: StreamStatus;
}) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 5_000);
    return () => clearInterval(id);
  }, []);
  const age = updatedAt === null ? null : Math.max(0, Math.round((now - updatedAt) / 1000));
  return (
    <span className="live">
      <label>
        <input type="checkbox" checked={live} onChange={(e) => onToggle(e.target.checked)} /> Live
      </label>{" "}
      {live && (
        <span
          className={`stream stream-${stream}`}
          title={stream === "open" ? "Changes are pushed by the server" : "Checking for changes periodically"}
        >
          {stream === "open" ? "push" : "polling"}
        </span>
      )}{" "}
      <span className="muted" aria-live="polite">
        {failed ? "refresh failed; retrying" : age === null ? "" : age < 5 ? "updated just now" : `updated ${age}s ago`}
      </span>
    </span>
  );
}
