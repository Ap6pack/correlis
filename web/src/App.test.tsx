import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";

type Handler = (init: RequestInit) => { status: number; body?: unknown };
interface Call {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: unknown;
}

const BASE = "/api/v1/tenants/demo/attack-scene-projections/1/scenes";
const SCENE_ID = "scene:abc";

const scene = (overrides: Record<string, unknown> = {}) => ({
  scene_id: SCENE_ID,
  projection_version: "1",
  title: "Attack Scene abc",
  state: "confirmed",
  first_seen: "2026-07-18T14:00:00Z",
  last_seen: "2026-07-18T14:14:00Z",
  summary: null,
  uncertainty: [],
  updated_at: "2026-07-18T14:14:00Z",
  review_summary: {
    disputed: true,
    root_relationship_id: "abc",
    root_review_status: "rejected",
    root_disputed: true,
    relationship_count: 4,
    confirmed: 0,
    rejected: 1,
    suppressed: 0,
    unreviewed: 3,
  },
  ...overrides,
});

let routes: Record<string, Handler>;
let calls: Call[];

function mockFetch() {
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit = {}) => {
      const method = init.method ?? "GET";
      calls.push({
        url,
        method,
        headers: (init.headers ?? {}) as Record<string, string>,
        body: init.body ? JSON.parse(String(init.body)) : undefined,
      });
      const handler = routes[`${method} ${url}`];
      const { status, body } = handler ? handler(init) : { status: 404, body: { detail: { code: "not_found", message: "Not found" } } };
      return new Response(body === undefined ? null : JSON.stringify(body), { status });
    }),
  );
}

function signedIn(role: "viewer" | "analyst") {
  routes = {
    "GET /auth/session": () => ({
      status: 200,
      body: { operator_id: "ada", display_name: "Ada Analyst", authentication: "session", csrf_token: "csrf-123", expires_at: null },
    }),
    "GET /api/v1/operators/me": () => ({
      status: 200,
      body: { operator_id: "ada", display_name: "Ada Analyst", tenants: [{ tenant_id: "demo", role }] },
    }),
    [`GET ${BASE}?sort=recent`]: () => ({
      status: 200,
      body: { items: [scene()], page: { limit: 50, returned: 1, has_more: false, next_after_scene_id: null } },
    }),
    [`GET ${BASE}/${encodeURIComponent(SCENE_ID)}/lineage`]: () => ({
      status: 200,
      body: {
        scene: scene(),
        entities: [{ entity_id: "asset:web-01", first_seen: "", last_seen: "" }],
        relationships: [
          { relationship_id: "abc", first_seen: "", last_seen: "", review: { status: "rejected", action_id: "a1", reviewed_at: null, operator_id: "ada" } },
        ],
        observations: [{ observation_id: "obs-003-exploit", event_time: "2026-07-18T14:05:00Z" }],
        state_transitions: [
          { trigger_observation_id: "obs-3", from_state: "potential", to_state: "observed", reason_code: "deterministic_exploit_observed", created_at: "" },
          { trigger_observation_id: "obs-4", from_state: "observed", to_state: "confirmed", reason_code: "deterministic_compromise_confirmed", created_at: "" },
        ],
      },
    }),
    [`GET ${BASE}/${encodeURIComponent(SCENE_ID)}/actions?limit=100`]: () => ({
      status: 200,
      body: {
        items: [
          {
            id: "act-1",
            type: "request_evidence",
            occurred_at: "2026-07-18T15:00:00Z",
            actor: { operator_id: "ian", display_name: "Ian Responder", role: "analyst" },
            reason: "<b>need EDR</b>",
            details: {},
            expected_state: null,
          },
        ],
        page: { has_more: false, next_cursor: null },
      },
    }),
    [`POST ${BASE}/${encodeURIComponent(SCENE_ID)}/actions`]: () => ({
      status: 202,
      body: { action: { id: "act-2", type: "mark_contained" }, scene_state: "confirmed", pending_state: "contained", replayed: false },
    }),
    "POST /auth/logout": () => ({ status: 204 }),
  };
}

beforeEach(() => {
  calls = [];
  mockFetch();
});

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("Correlis web app", () => {
  it("offers sign-in that returns to the requested view", async () => {
    routes = { "GET /auth/session": () => ({ status: 401, body: { detail: { code: "operator_credentials_required", message: "x" } } }) };
    window.location.hash = `#/t/demo/s/${encodeURIComponent(SCENE_ID)}`;
    render(<App />);
    const link = await screen.findByRole("link", { name: "Sign in" });
    const next = new URL(link.getAttribute("href") ?? "", "https://x").searchParams.get("next");
    expect(next).toBe(`/app/#/t/demo/s/${encodeURIComponent(SCENE_ID)}`);
  });

  it("lists tenants and disputed scenes", async () => {
    signedIn("viewer");
    render(<App />);
    await userEvent.click(await screen.findByRole("link", { name: "demo" }));
    const row = (await screen.findByRole("link", { name: "Attack Scene abc" })).closest("tr");
    expect(row).not.toBeNull();
    expect(within(row as HTMLElement).getByText("confirmed")).toBeTruthy();
    expect(within(row as HTMLElement).getByText("disputed")).toBeTruthy();
  });

  it("shows scene detail; viewers get no action form and markup stays inert", async () => {
    signedIn("viewer");
    window.location.hash = `#/t/demo/s/${encodeURIComponent(SCENE_ID)}`;
    render(<App />);
    expect(await screen.findByRole("heading", { name: "Attack Scene abc" })).toBeTruthy();
    expect(screen.getByText("deterministic compromise confirmed", { exact: false })).toBeTruthy();
    const entitiesPanel = screen.getByRole("heading", { name: "Entities" }).parentElement as HTMLElement;
    expect(within(entitiesPanel).getByText("asset:web-01")).toBeTruthy();
    expect(screen.getByText("<b>need EDR</b>")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Mark contained" })).toBeNull();
  });

  it("lets analysts record actions with CSRF and idempotency headers", async () => {
    signedIn("analyst");
    window.location.hash = `#/t/demo/s/${encodeURIComponent(SCENE_ID)}`;
    render(<App />);
    const contain = await screen.findByRole("button", { name: "Mark contained" });
    expect((contain as HTMLButtonElement).disabled).toBe(true);
    expect((screen.getByRole("button", { name: "Close scene" }) as HTMLButtonElement).disabled).toBe(true);
    await userEvent.type(screen.getByLabelText("Reason (required)"), "Isolated web-01");
    await userEvent.click(contain);
    await screen.findByText(/becomes contained when the projector next runs/);
    const post = calls.find((c) => c.method === "POST");
    expect(post?.headers["X-CSRF-Token"]).toBe("csrf-123");
    expect(post?.headers["Idempotency-Key"]).toMatch(/.{8,}/);
    expect(post?.body).toEqual({ type: "mark_contained", reason: "Isolated web-01" });
    await waitFor(() => expect(calls.filter((c) => c.url.endsWith("/lineage")).length).toBe(2));
  });

  it("reports action errors and missing scenes", async () => {
    signedIn("analyst");
    routes[`POST ${BASE}/${encodeURIComponent(SCENE_ID)}/actions`] = () => ({
      status: 409,
      body: { detail: { code: "scene_action_not_applicable", message: "mark_contained cannot be applied to a closed scene" } },
    });
    window.location.hash = `#/t/demo/s/${encodeURIComponent(SCENE_ID)}`;
    render(<App />);
    await userEvent.type(await screen.findByLabelText("Reason (required)"), "x");
    await userEvent.click(screen.getByRole("button", { name: "Request evidence" }));
    expect((await screen.findByRole("status")).textContent).toContain("cannot be applied to a closed scene");
  });

  it("shows not found for an unknown scene", async () => {
    signedIn("viewer");
    window.location.hash = "#/t/demo/s/scene%3Amissing";
    render(<App />);
    expect((await screen.findByRole("alert")).textContent).toBe("Scene not found.");
  });

  it("signs out with the CSRF token", async () => {
    signedIn("viewer");
    render(<App />);
    await userEvent.click(await screen.findByRole("button", { name: "Sign out" }));
    expect(await screen.findByRole("link", { name: "Sign in" })).toBeTruthy();
    const logout = calls.find((c) => c.url === "/auth/logout");
    expect(logout?.headers["X-CSRF-Token"]).toBe("csrf-123");
  });
});
