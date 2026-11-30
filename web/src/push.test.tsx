import { act, render, renderHook, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { PUSH_FALLBACK_REFRESH_MS, STREAM_RETRY_MS, usePolling, useLiveRefresh } from "./live";

class FakeEventSource {
  static CONNECTING = 0;
  static OPEN = 1;
  static CLOSED = 2;
  static instances: FakeEventSource[] = [];
  readyState = FakeEventSource.CONNECTING;
  onerror: (() => void) | null = null;
  closed = false;
  private listeners = new Map<string, ((e: MessageEvent) => void)[]>();
  constructor(readonly url: string) {
    FakeEventSource.instances.push(this);
  }
  addEventListener(type: string, fn: (e: MessageEvent) => void) {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), fn]);
  }
  close() {
    this.closed = true;
    this.readyState = FakeEventSource.CLOSED;
  }
  emit(type: string, data: unknown = {}) {
    if (type === "ready") this.readyState = FakeEventSource.OPEN;
    for (const fn of this.listeners.get(type) ?? []) fn(new MessageEvent(type, { data: JSON.stringify(data) }));
  }
  fail() {
    this.readyState = FakeEventSource.CLOSED;
    this.onerror?.();
  }
}

const latest = (): FakeEventSource => FakeEventSource.instances[FakeEventSource.instances.length - 1]!;

beforeEach(() => {
  FakeEventSource.instances = [];
  vi.useFakeTimers({ shouldAdvanceTime: true });
  vi.stubGlobal("EventSource", FakeEventSource);
  Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "visible" });
  window.localStorage.clear();
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("usePolling trigger", () => {
  it("runs on demand and coalesces a request made during a run into one rerun", async () => {
    let release: () => void = () => {};
    const refresh = vi.fn(() => new Promise<void>((resolve) => (release = resolve)));
    const { result } = renderHook(() => usePolling(refresh, 60_000, true));
    act(() => result.current());
    act(() => result.current());
    act(() => result.current());
    expect(refresh).toHaveBeenCalledTimes(1);
    await act(async () => release());
    expect(refresh).toHaveBeenCalledTimes(2);
    await act(async () => release());
    expect(refresh).toHaveBeenCalledTimes(2);
  });
});

describe("useLiveRefresh", () => {
  it("refreshes on push, ignores unrelated events, and polls rarely while connected", async () => {
    const refresh = vi.fn(async () => {});
    const { result } = renderHook(() =>
      useLiveRefresh({
        tenant: "demo",
        refresh,
        intervalMs: 10_000,
        enabled: true,
        relevant: (e) => e.type === "scenes_changed" && e.scenes.some((s) => s.scene_id === "mine"),
      }),
    );
    expect(latest().url).toBe("/api/v1/tenants/demo/events");
    expect(result.current).toBe("connecting");
    await act(async () => latest().emit("ready"));
    expect(result.current).toBe("open");
    expect(refresh).toHaveBeenCalledTimes(1);
    await act(async () => latest().emit("scenes_changed", { scenes: [{ projection_version: "1", scene_id: "other", state: "x" }] }));
    expect(refresh).toHaveBeenCalledTimes(1);
    await act(async () => latest().emit("scenes_changed", { scenes: [{ projection_version: "1", scene_id: "mine", state: "x" }] }));
    expect(refresh).toHaveBeenCalledTimes(2);
    await act(async () => latest().emit("resync"));
    expect(refresh).toHaveBeenCalledTimes(3);
    await act(async () => vi.advanceTimersByTimeAsync(30_000));
    expect(refresh).toHaveBeenCalledTimes(3);
    await act(async () => vi.advanceTimersByTimeAsync(PUSH_FALLBACK_REFRESH_MS));
    expect(refresh).toHaveBeenCalledTimes(4);
  });

  it("falls back to polling when the stream is refused and reopens it later", async () => {
    const refresh = vi.fn(async () => {});
    const { result, unmount } = renderHook(() =>
      useLiveRefresh({ tenant: "demo", refresh, intervalMs: 10_000, enabled: true, relevant: () => false }),
    );
    const first = latest();
    await act(async () => first.fail());
    expect(result.current).toBe("unavailable");
    expect(first.closed).toBe(true);
    await act(async () => vi.advanceTimersByTimeAsync(10_000));
    expect(refresh).toHaveBeenCalledTimes(1);
    await act(async () => vi.advanceTimersByTimeAsync(STREAM_RETRY_MS));
    expect(FakeEventSource.instances).toHaveLength(2);
    unmount();
    expect(latest().closed).toBe(true);
  });
});

describe("pushed updates in the app", () => {
  const SCENE = "/api/v1/tenants/demo/attack-scene-projections/1/scenes/scene%3Aabc";
  let state = "confirmed";
  let lineageCalls = 0;

  beforeEach(() => {
    state = "confirmed";
    lineageCalls = 0;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status });
        if (url === "/auth/session")
          return json(200, { operator_id: "ada", display_name: "Ada", authentication: "session", csrf_token: "c", expires_at: null });
        if (url === "/api/v1/operators/me")
          return json(200, { operator_id: "ada", display_name: "Ada", tenants: [{ tenant_id: "demo", role: "viewer" }] });
        if (url === `${SCENE}/lineage`) {
          lineageCalls += 1;
          return json(200, {
            scene: {
              scene_id: "scene:abc",
              projection_version: "1",
              title: "Attack Scene abc",
              state,
              first_seen: "2026-07-18T14:00:00Z",
              last_seen: "2026-07-18T14:14:00Z",
              summary: null,
              uncertainty: [],
              updated_at: "",
              review_summary: {
                disputed: false, root_relationship_id: null, root_review_status: null, root_disputed: false,
                relationship_count: 0, confirmed: 0, rejected: 0, suppressed: 0, unreviewed: 0,
              },
            },
            entities: [],
            relationships: [],
            observations: [],
            state_transitions: [],
          });
        }
        if (url === `${SCENE}/actions?limit=100`) return json(200, { items: [], page: { has_more: false, next_cursor: null } });
        return json(404, { detail: { code: "not_found", message: "x" } });
      }),
    );
    window.location.hash = "#/t/demo/s/scene%3Aabc";
  });

  it("shows a pushed state change without waiting for the poll", async () => {
    render(<App />);
    await screen.findByRole("heading", { name: "Attack Scene abc" });
    await act(async () => latest().emit("ready"));
    expect(screen.getByText("push")).toBeTruthy();
    const calls = lineageCalls;
    state = "contained";
    await act(async () =>
      latest().emit("scenes_changed", { scenes: [{ projection_version: "1", scene_id: "scene:abc", state: "contained" }] }),
    );
    expect(await screen.findAllByText("contained")).not.toHaveLength(0);
    expect(lineageCalls).toBe(calls + 1);
  });
});
