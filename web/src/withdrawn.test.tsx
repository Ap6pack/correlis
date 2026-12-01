import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";

const BASE = "/api/v1/tenants/demo/attack-scene-projections/1/scenes";
const summary = {
  disputed: true, root_relationship_id: "r", root_review_status: "rejected", root_disputed: true,
  relationship_count: 4, confirmed: 0, rejected: 1, suppressed: 0, unreviewed: 3,
};
const scene = (id: string, withdrawn: boolean) => ({
  scene_id: id,
  projection_version: "1",
  title: `Attack Scene ${id}`,
  state: "confirmed",
  first_seen: "2026-07-18T14:00:00Z",
  last_seen: "2026-07-18T14:14:00Z",
  summary: null,
  uncertainty: [],
  updated_at: "",
  review_summary: summary,
  withdrawn: withdrawn ? { reason_code: "root_relationship_rejected", withdrawn_at: "2026-07-18T15:00:00Z" } : null,
});
let urls: string[] = [];

beforeEach(() => {
  urls = [];
  vi.stubGlobal(
    "fetch",
    vi.fn(async (url: string) => {
      urls.push(url);
      const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200 });
      if (url === "/auth/session")
        return json({ operator_id: "ada", display_name: "Ada", authentication: "session", csrf_token: "c", expires_at: null });
      if (url === "/api/v1/operators/me")
        return json({ operator_id: "ada", display_name: "Ada", tenants: [{ tenant_id: "demo", role: "viewer" }] });
      if (url === `${BASE}?sort=recent`) return json({ items: [scene("live", false)], page: { has_more: false, next_after_scene_id: null } });
      if (url === `${BASE}?include_withdrawn=true&sort=recent`)
        return json({ items: [scene("live", false), scene("gone", true)], page: { has_more: false, next_after_scene_id: null } });
      if (url === `${BASE}/gone/lineage`)
        return json({
          scene: scene("gone", true),
          entities: [
            { entity_id: "ip:203.0.113.44", first_seen: "", last_seen: "", entity_type: "ip_address", label: "Attacker" },
            { entity_id: "asset:web-01", first_seen: "", last_seen: "", entity_type: "asset", label: "" },
          ],
          relationships: [
            {
              relationship_id: "a".repeat(32), relationship_projection_version: "1", first_seen: "", last_seen: "",
              review: { status: "rejected", action_id: null, reviewed_at: null, operator_id: null },
              relationship_type: "exploited", provenance: "deterministic", rule_id: "COR-SEQ-001",
              source_entity_id: "ip:203.0.113.44", target_entity_id: "asset:web-01",
            },
          ],
          observations: [],
          state_transitions: [],
        });
      if (url === `${BASE}/gone/actions?limit=100`) return json({ items: [], page: { has_more: false, next_cursor: null } });
      return new Response(JSON.stringify({ detail: { code: "not_found", message: "x" } }), { status: 404 });
    }),
  );
});

afterEach(() => vi.unstubAllGlobals());

describe("withdrawn scenes", () => {
  it("are hidden by default and shown with a badge on request", async () => {
    window.location.hash = "#/t/demo";
    render(<App />);
    await screen.findByRole("link", { name: "Attack Scene live" });
    expect(screen.queryByText("withdrawn")).toBeNull();
    await userEvent.click(screen.getByRole("checkbox", { name: "Show withdrawn" }));
    await screen.findByRole("link", { name: "Attack Scene gone" });
    expect(urls).toContain(`${BASE}?include_withdrawn=true&sort=recent`);
    const badge = screen.getByText("withdrawn");
    expect(badge.getAttribute("title")).toBe("root relationship rejected");
  });

  it("explain the withdrawal on the scene page", async () => {
    window.location.hash = "#/t/demo/s/gone";
    render(<App />);
    const note = await screen.findByRole("note");
    expect(note.textContent).toContain("root relationship rejected");
    expect(note.textContent).toContain("2026-07-18 15:00:00Z");
    const edge = screen.getByRole("link", { name: "exploited" });
    expect(edge.getAttribute("title")).toBe("a".repeat(32));
    expect(edge.parentElement?.textContent).toContain("Attacker → asset:web-01");
  });
});
