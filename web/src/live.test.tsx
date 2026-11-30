import { act, fireEvent, render, renderHook, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { usePolling } from "./live";

function setVisibility(state: "visible" | "hidden") {
  Object.defineProperty(document, "visibilityState", { configurable: true, get: () => state });
  document.dispatchEvent(new Event("visibilitychange"));
}

describe("usePolling", () => {
  beforeEach(() => {
    vi.useFakeTimers();
    setVisibility("visible");
  });
  afterEach(() => {
    vi.useRealTimers();
    setVisibility("visible");
  });

  it("polls while visible, pauses when hidden, and resumes immediately", async () => {
    const refresh = vi.fn(async () => {});
    renderHook(() => usePolling(refresh, 1000, true));
    await act(async () => vi.advanceTimersByTimeAsync(3000));
    expect(refresh).toHaveBeenCalledTimes(3);
    setVisibility("hidden");
    await act(async () => vi.advanceTimersByTimeAsync(5000));
    expect(refresh).toHaveBeenCalledTimes(3);
    await act(async () => setVisibility("visible"));
    expect(refresh).toHaveBeenCalledTimes(4);
  });

  it("never overlaps a slow refresh and stops when disabled", async () => {
    let release: () => void = () => {};
    const refresh = vi.fn(() => new Promise<void>((resolve) => (release = resolve)));
    const { rerender } = renderHook(({ on }) => usePolling(refresh, 1000, on), { initialProps: { on: true } });
    await act(async () => vi.advanceTimersByTimeAsync(5000));
    expect(refresh).toHaveBeenCalledTimes(1);
    await act(async () => setVisibility("visible"));
    expect(refresh).toHaveBeenCalledTimes(1);
    await act(async () => release());
    await act(async () => vi.advanceTimersByTimeAsync(1000));
    expect(refresh).toHaveBeenCalledTimes(2);
    rerender({ on: false });
    await act(async () => release());
    await act(async () => vi.advanceTimersByTimeAsync(10_000));
    expect(refresh).toHaveBeenCalledTimes(2);
  });
});

describe("live scene detail", () => {
  const BASE = "/api/v1/tenants/demo/attack-scene-projections/1/scenes/scene%3Aabc";
  let sceneState = "confirmed";
  let failLineage = false;
  let lineageCalls = 0;

  const lineage = () => ({
    scene: {
      scene_id: "scene:abc",
      projection_version: "1",
      title: "Attack Scene abc",
      state: sceneState,
      first_seen: "2026-07-18T14:00:00Z",
      last_seen: "2026-07-18T14:14:00Z",
      summary: null,
      uncertainty: [],
      updated_at: "",
      review_summary: {
        disputed: false,
        root_relationship_id: null,
        root_review_status: null,
        root_disputed: false,
        relationship_count: 0,
        confirmed: 0,
        rejected: 0,
        suppressed: 0,
        unreviewed: 0,
      },
    },
    entities: [],
    relationships: [],
    observations: [],
    state_transitions: [],
  });

  beforeEach(() => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    setVisibility("visible");
    sceneState = "confirmed";
    failLineage = false;
    lineageCalls = 0;
    window.localStorage.clear();
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status });
        if (url === "/auth/session")
          return json(200, { operator_id: "ada", display_name: "Ada", authentication: "session", csrf_token: "c", expires_at: null });
        if (url === "/api/v1/operators/me")
          return json(200, { operator_id: "ada", display_name: "Ada", tenants: [{ tenant_id: "demo", role: "analyst" }] });
        if (url === `${BASE}/lineage`) {
          lineageCalls += 1;
          return failLineage ? json(503, { detail: { code: "unavailable", message: "down" } }) : json(200, lineage());
        }
        if (url === `${BASE}/actions?limit=100`) return json(200, { items: [], page: { has_more: false, next_cursor: null } });
        return json(404, { detail: { code: "not_found", message: "x" } });
      }),
    );
    window.location.hash = "#/t/demo/s/scene%3Aabc";
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.useRealTimers();
  });

  it("picks up background changes without clobbering a typed reason", async () => {
    render(<App />);
    const reason = await screen.findByLabelText("Reason (required)");
    fireEvent.change(reason, { target: { value: "half-typed reason" } });
    expect(screen.getAllByText("confirmed").length).toBeGreaterThan(0);

    sceneState = "contained";
    await act(async () => vi.advanceTimersByTimeAsync(10_000));
    expect(await screen.findAllByText("contained")).not.toHaveLength(0);
    expect((screen.getByLabelText("Reason (required)") as HTMLTextAreaElement).value).toBe("half-typed reason");
    expect(screen.getByText("updated just now")).toBeTruthy();

    failLineage = true;
    await act(async () => vi.advanceTimersByTimeAsync(10_000));
    expect(await screen.findByText("refresh failed; retrying")).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Attack Scene abc" })).toBeTruthy();
  });

  it("stops polling when live updates are turned off and remembers the choice", async () => {
    render(<App />);
    await screen.findByLabelText("Reason (required)");
    fireEvent.click(screen.getByRole("checkbox", { name: "Live" }));
    const calls = lineageCalls;
    await act(async () => vi.advanceTimersByTimeAsync(30_000));
    expect(lineageCalls).toBe(calls);
    expect(window.localStorage.getItem("correlis.live")).toBe("off");
  });
});
