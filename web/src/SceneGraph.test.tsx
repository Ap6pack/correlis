import { render, screen, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { SceneLineage } from "./api";
import { COLUMN_WIDTH, layeredLayout } from "./graphLayout";
import { SceneGraph } from "./SceneGraph";
import { SceneTimeline } from "./SceneTimeline";

describe("layeredLayout", () => {
  it("places a chain left to right and orders rows deterministically", () => {
    const layout = layeredLayout(["c", "b", "a", "x"], [
      { id: "1", source: "a", target: "b" },
      { id: "2", source: "b", target: "c" },
      { id: "3", source: "a", target: "c" },
    ]);
    const x = (id: string) => layout.positions.get(id)?.x ?? -1;
    expect(x("b") - x("a")).toBe(COLUMN_WIDTH);
    expect(x("c") - x("b")).toBe(COLUMN_WIDTH);
    expect(layout.positions.get("a")?.y).toBeLessThan(layout.positions.get("x")?.y ?? 0);
    expect(layeredLayout(["x", "a", "b", "c"], [...[{ id: "3", source: "a", target: "c" }, { id: "1", source: "a", target: "b" }, { id: "2", source: "b", target: "c" }]]).positions).toEqual(layout.positions);
  });

  it("handles cycles, self-loops, and unknown endpoints", () => {
    const layout = layeredLayout(["a", "b", "c"], [
      { id: "1", source: "a", target: "b" },
      { id: "2", source: "b", target: "c" },
      { id: "3", source: "c", target: "b" },
      { id: "4", source: "a", target: "a" },
      { id: "5", source: "a", target: "ghost" },
    ]);
    expect(layout.positions.size).toBe(3);
    expect(layeredLayout([], []).positions.size).toBe(0);
  });
});

const lineage: SceneLineage = {
  scene: {} as SceneLineage["scene"],
  entities: [
    { entity_id: "ip:203.0.113.44", first_seen: "", last_seen: "", entity_type: "ip_address", label: "Attacker" },
    { entity_id: "asset:web-01", first_seen: "", last_seen: "", entity_type: "asset", label: "Public Web Server" },
    { entity_id: "vuln:LAB-CVE-001", first_seen: "", last_seen: "", entity_type: "vulnerability", label: "Synthetic RCE" },
  ],
  relationships: [
    {
      relationship_id: "r-vuln",
      first_seen: "",
      last_seen: "",
      review: { status: "confirmed", action_id: null, reviewed_at: null, operator_id: null },
      relationship_type: "has_vulnerability",
      provenance: "observed",
      source_entity_id: "asset:web-01",
      target_entity_id: "vuln:LAB-CVE-001",
    },
    {
      relationship_id: "r-exploit",
      first_seen: "",
      last_seen: "",
      review: { status: "rejected", action_id: null, reviewed_at: null, operator_id: null },
      relationship_type: "exploited",
      provenance: "deterministic",
      rule_id: "COR-SEQ-001",
      source_entity_id: "ip:203.0.113.44",
      target_entity_id: "asset:web-01",
    },
  ],
  observations: [
    { observation_id: "obs-1", event_time: "2026-07-18T14:00:00Z" },
    { observation_id: "obs-3", event_time: "2026-07-18T14:08:00Z" },
  ],
  state_transitions: [
    { trigger_observation_id: "obs-3", from_state: "potential", to_state: "observed", reason_code: "x", created_at: "" },
  ],
};

describe("scene visualizations", () => {
  it("draws linked nodes and styled edges", () => {
    const { container } = render(<SceneGraph tenant="demo" lineage={lineage} />);
    expect(screen.getByRole("img").getAttribute("aria-label")).toBe("Attack graph with 3 entities and 2 relationships");
    const node = screen.getByText("Public Web Server").closest("a");
    expect(node?.getAttribute("href")).toBe(`#/t/demo/e/${encodeURIComponent("asset:web-01")}`);
    const exploit = screen.getByTestId("edge-r-exploit");
    expect(exploit.getAttribute("class")).toBe("edge derived disputed-edge");
    expect(exploit.closest("a")?.getAttribute("href")).toBe("#/t/demo/r/r-exploit");
    expect(screen.getByTestId("edge-r-vuln").getAttribute("class")).toBe("edge observed");
    expect(within(exploit.closest("a") as HTMLElement).getByText("exploited")).toBeTruthy();
    expect(container.querySelectorAll("rect")).toHaveLength(3);
  });

  it("marks state transitions on the timeline", () => {
    render(<SceneTimeline lineage={lineage} />);
    expect(screen.getByTestId("tick-obs-3").querySelector("circle")?.getAttribute("class")).toBe("tick transition");
    expect(screen.getByTestId("tick-obs-1").querySelector("circle")?.getAttribute("class")).toBe("tick");
    expect(screen.getByText("observed")).toBeTruthy();
  });
});

describe("parallel edges", () => {
  it("fans out edges that share endpoints and leaves single edges straight", async () => {
    const { parallelOffsets } = await import("./graphLayout");
    const offsets = parallelOffsets([
      { id: "b", source: "x", target: "y" },
      { id: "a", source: "x", target: "y" },
      { id: "c", source: "y", target: "x" },
      { id: "d", source: "y", target: "z" },
    ]);
    expect(offsets.get("d")).toBe(0);
    expect([offsets.get("a"), offsets.get("b"), offsets.get("c")]).toEqual([-34, 0, 34]);
  });
});
