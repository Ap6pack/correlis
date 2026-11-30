import { useCallback, useEffect, useRef, useState } from "react";

export const SCENE_DETAIL_REFRESH_MS = 10_000;
export const SCENE_LIST_REFRESH_MS = 15_000;
const STORAGE_KEY = "correlis.live";

/**
 * Run ``refresh`` every ``intervalMs`` while ``enabled`` and the page is visible.
 * Runs are never concurrent; a hidden tab pauses, and becoming visible refreshes
 * immediately.
 */
export function usePolling(refresh: () => Promise<unknown>, intervalMs: number, enabled: boolean) {
  const latest = useRef(refresh);
  latest.current = refresh;

  useEffect(() => {
    if (!enabled) return undefined;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let running = false;
    let stopped = false;

    const tick = async () => {
      if (stopped || running || document.visibilityState === "hidden") return;
      running = true;
      try {
        await latest.current();
      } finally {
        running = false;
        schedule();
      }
    };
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
}: {
  live: boolean;
  onToggle: (on: boolean) => void;
  updatedAt: number | null;
  failed: boolean;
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
      <span className="muted" aria-live="polite">
        {failed ? "refresh failed; retrying" : age === null ? "" : age < 5 ? "updated just now" : `updated ${age}s ago`}
      </span>
    </span>
  );
}
