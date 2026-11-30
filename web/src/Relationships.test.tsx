import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { href, parseRoute, type Route } from "./router";

const REL = "/api/v1/tenants/demo/relationship-projections/1/relationships";
const ENT = "/api/v1/tenants/demo/entity-projections/1/entities";
const EXPLOIT = "a".repeat(32);
const SUPPORT = "b".repeat(32);

interface Call {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: unknown;
}

type Reply = { status: number; body?: unknown };
let routes: Record<string, () => Reply | Promise<Reply>>;
let calls: Call[];

const review = (status: string) => ({ status, action_id: null, reviewed_at: null, operator_id: null });
const relationship = (overrides: Record<string, unknown> = {}) => ({
  relationship_id: EXPLOIT,
  projection_version: "1",
  relationship_type: "exploited",
  provenance: "deterministic",
  rule_id: "COR-SEQ-001",
  rule_version: "1",
  source_entity_id: "ip:203.0.113.44",
  source_entity_type: "ip_address",
  target_entity_id: "asset:web-01",
  target_entity_type: "asset",
  confidence: 0.85,
  first_seen: "2026-07-18T14:08:00Z",
  last_seen: "2026-07-18T14:08:00Z",
  review: review("unreviewed"),
  ...overrides,
});

function setup(role: "viewer" | "analyst") {
  routes = {
    "GET /auth/session": () => ({
      status: 200,
      body: { operator_id: "ada", display_name: "Ada", authentication: "session", csrf_token: "csrf-xyz", expires_at: null },
    }),
    "GET /api/v1/operators/me": () => ({
      status: 200,
      body: { operator_id: "ada", display_name: "Ada", tenants: [{ tenant_id: "demo", role }] },
    }),
    [`GET ${REL}`]: () => ({
      status: 200,
      body: {
        items: [relationship({ review: review("rejected") }), relationship({ relationship_id: SUPPORT, relationship_type: "has_vulnerability", provenance: "observed", rule_id: null })],
        page: { has_more: false, next_after_relationship_id: null },
      },
    }),
    [`GET ${REL}/${EXPLOIT}/lineage`]: () => ({
      status: 200,
      body: {
        relationship: relationship(),
        observations: [{ observation_id: "obs-003-exploit", event_time: "2026-07-18T14:08:00Z", source: "suricata", sensor_id: "s" }],
        evidence: [{ evidence_id: "ev-1", first_seen: "", last_seen: "" }],
        derivations: [
          {
            trigger_observation_id: "obs-003-exploit",
            rule_id: "COR-SEQ-001",
            rule_version: "1",
            reason_code: "exploit_against_known_vulnerability",
            confidence: 0.85,
            support_relationship_ids: [SUPPORT],
            evidence: [{ evidence_id: "ev-1", role: "trigger" }],
          },
        ],
        truncated: { observations: false, evidence: false },
      },
    }),
    [`GET ${REL}/${EXPLOIT}/actions?limit=100`]: () => ({
      status: 200,
      body: { review: review("unreviewed"), items: [], page: { has_more: false, next_cursor: null } },
    }),
    [`POST ${REL}/${EXPLOIT}/actions`]: () => ({
      status: 202,
      body: { review_status: "unreviewed", expected_review_status: "rejected" },
    }),
    [`GET ${ENT}/${encodeURIComponent("asset:web-01")}/lineage`]: () => ({
      status: 200,
      body: {
        entity: {
          entity_id: "asset:web-01",
          entity_type: "asset",
          label: "Public Web Server",
          attributes: { ip: "198.51.100.20", note: '<img src=x onerror="alert(1)">' },
          first_seen: "2026-07-18T14:00:00Z",
          last_seen: "2026-07-18T14:14:00Z",
        },
        observations: [{ observation_id: "obs-001-exposure", role: "subject", event_time: "", source: "outrider", sensor_id: "x" }],
        evidence: [],
        identity_claims: [{ identity_key_name: "hostname", value: { hostname: "web-01" } }],
        truncated: { observations: false, evidence: false, identity_claims: false },
      },
    }),
  };
}

beforeEach(() => {
  calls = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string, init: RequestInit = {}) => {
      const method = init.method ?? "GET";
      calls.push({ url, method, headers: (init.headers ?? {}) as Record<string, string>, body: init.body ? JSON.parse(String(init.body)) : undefined });
      const handler = routes[`${method} ${url}`];
      const { status, body } = handler ? await handler() : { status: 404, body: { detail: { code: "not_found", message: "Not found" } } };
      return new Response(body === undefined ? null : JSON.stringify(body), { status });
    }),
  );
});

afterEach(() => vi.unstubAllGlobals());

describe("relationship and entity views", () => {
  it("round-trips the new routes", () => {
    const cases: Route[] = [
      { name: "relationships", tenant: "demo" },
      { name: "relationship", tenant: "demo", relationshipId: EXPLOIT },
      { name: "entity", tenant: "demo", entityId: "ip:203.0.113.44" },
    ];
    for (const route of cases) expect(parseRoute(href(route))).toEqual(route);
  });

  it("lists relationships with review badges and entity links", async () => {
    setup("viewer");
    window.location.hash = "#/t/demo/r";
    render(<App />);
    const link = await screen.findByRole("link", { name: "exploited" });
    const row = link.closest("tr") as HTMLElement;
    expect(within(row).getByText("rejected")).toBeTruthy();
    expect(within(row).getByText("COR-SEQ-001", { exact: false })).toBeTruthy();
    expect(within(row).getByRole("link", { name: "asset:web-01" }).getAttribute("href")).toBe(
      `#/t/demo/e/${encodeURIComponent("asset:web-01")}`,
    );
    expect(screen.getByRole("link", { name: "Relationships" }).getAttribute("aria-current")).toBe("page");
  });

  it("shows derivation lineage and lets analysts review", async () => {
    setup("analyst");
    window.location.hash = `#/t/demo/r/${EXPLOIT}`;
    render(<App />);
    const support = await screen.findByRole("link", { name: SUPPORT });
    expect(support.getAttribute("href")).toBe(`#/t/demo/r/${SUPPORT}`);
    expect(screen.getByText("exploit against known vulnerability", { exact: false })).toBeTruthy();
    expect(screen.getByRole("link", { name: "ev-1" }).getAttribute("href")).toBe("#/t/demo/v/ev-1");
    const reject = screen.getByRole("button", { name: "Reject" });
    expect((reject as HTMLButtonElement).disabled).toBe(true);
    await userEvent.type(screen.getByLabelText("Reason (required)"), "Authorized pen test");
    await userEvent.click(reject);
    expect((await screen.findByRole("status")).textContent).toBe("Review recorded: rejected.");
    const post = calls.find((c) => c.method === "POST");
    expect(post?.headers["X-CSRF-Token"]).toBe("csrf-xyz");
    expect(post?.headers["Idempotency-Key"]).toBeTruthy();
    expect(post?.body).toEqual({ type: "reject_relationship", reason: "Authorized pen test" });
  });

  it("hides review controls from viewers", async () => {
    setup("viewer");
    window.location.hash = `#/t/demo/r/${EXPLOIT}`;
    render(<App />);
    await screen.findByRole("link", { name: SUPPORT });
    expect(screen.queryByRole("button", { name: "Confirm" })).toBeNull();
  });

  it("renders entity attributes as inert text", async () => {
    setup("viewer");
    window.location.hash = `#/t/demo/e/${encodeURIComponent("asset:web-01")}`;
    const { container } = render(<App />);
    expect(await screen.findByRole("heading", { name: "Public Web Server" })).toBeTruthy();
    expect(screen.getByText('<img src=x onerror="alert(1)">')).toBeTruthy();
    expect(container.querySelector("img")).toBeNull();
    expect(screen.getByText("198.51.100.20")).toBeTruthy();
    expect(screen.getByText("obs-001-exposure")).toBeTruthy();
  });

  it("reports a missing relationship", async () => {
    setup("viewer");
    window.location.hash = `#/t/demo/r/${"c".repeat(32)}`;
    render(<App />);
    expect((await screen.findByRole("alert")).textContent).toBe("Relationship not found.");
  });
});

describe("review refresh ordering", () => {
  it("shows the success notice only after the refreshed review status", async () => {
    setup("analyst");
    let reviewed = false;
    let release: () => void = () => {};
    const refreshed = new Promise<void>((resolve) => {
      release = resolve;
    });
    routes[`POST ${REL}/${EXPLOIT}/actions`] = () => {
      reviewed = true;
      return { status: 202, body: { review_status: "unreviewed", expected_review_status: "rejected" } };
    };
    routes[`GET ${REL}/${EXPLOIT}/actions?limit=100`] = async () => {
      if (reviewed) await refreshed;
      return {
        status: 200,
        body: { review: review(reviewed ? "rejected" : "unreviewed"), items: [], page: { has_more: false, next_cursor: null } },
      };
    };
    window.location.hash = `#/t/demo/r/${EXPLOIT}`;
    render(<App />);
    await userEvent.type(await screen.findByLabelText("Reason (required)"), "x");
    await userEvent.click(screen.getByRole("button", { name: "Reject" }));
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(screen.queryByRole("status")).toBeNull();
    release();
    await screen.findByRole("status");
    const header = screen.getByRole("heading", { level: 2 }).nextElementSibling as HTMLElement;
    expect(within(header).getByText("rejected")).toBeTruthy();
  });
});
