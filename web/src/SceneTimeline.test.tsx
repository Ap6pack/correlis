import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { SceneLineage } from "./api";
import { SceneTimeline } from "./SceneTimeline";

type Transition = SceneLineage["state_transitions"][number];

const observations = [
  { observation_id: "obs-1", event_time: "2026-07-18T14:00:00Z" },
  { observation_id: "obs-2", event_time: "2026-07-18T14:10:00Z" },
];

const decision = (id: string, at: string, to: Transition["to_state"], action: string): Transition => ({
  trigger_observation_id: id,
  from_state: "confirmed",
  to_state: to,
  reason_code: `analyst_${action}`,
  created_at: at,
  trigger: {
    kind: "analyst_action",
    occurred_at: at,
    action_type: action,
    actor_display_name: "Ada",
    target_type: action.includes("relationship") ? "relationship" : "attack_scene",
    target_id: action.includes("relationship") ? "rel-1" : "scene:1",
  },
});

const lineage = (state_transitions: Transition[]): SceneLineage =>
  ({ scene: {}, entities: [], relationships: [], observations, state_transitions }) as unknown as SceneLineage;

const x = (testId: string) => {
  const points = screen.getByTestId(testId).querySelector("polygon, circle");
  if (points?.tagName === "circle") return Number(points.getAttribute("cx"));
  return Number(points?.getAttribute("points")?.split(",")[0]);
};

describe("scene timeline decisions", () => {
  it("places decisions in the window to scale and later ones after a break, in order", () => {
    render(
      <SceneTimeline
        lineage={lineage([
          {
            trigger_observation_id: "obs-1",
            from_state: "potential",
            to_state: "observed",
            reason_code: "deterministic_exploit_observed",
            created_at: "",
            trigger: { kind: "observation", occurred_at: "2026-07-18T14:00:00Z", action_type: null, actor_display_name: null, target_type: null, target_id: null },
          },
          decision("act-in", "2026-07-18T14:05:00Z", "contained", "mark_contained"),
          decision("act-late-2", "2026-11-30T16:00:00Z", "closed", "close_scene"),
          decision("act-late-1", "2026-11-30T15:00:00Z", "observed", "reject_relationship"),
        ])}
      />,
    );
    expect(screen.getByTestId("tick-obs-1").querySelector("circle")?.getAttribute("class")).toBe("tick transition");
    const inWindow = x("decision-act-in");
    expect(inWindow).toBeGreaterThan(x("tick-obs-1"));
    expect(inWindow).toBeLessThan(x("tick-obs-2"));
    expect(Math.abs(inWindow - (x("tick-obs-1") + x("tick-obs-2")) / 2)).toBeLessThan(1);
    expect(screen.getByTestId("timeline-break")).toBeTruthy();
    expect(x("decision-act-late-1")).toBeGreaterThan(x("tick-obs-2"));
    expect(x("decision-act-late-2")).toBeGreaterThan(x("decision-act-late-1"));
    expect(screen.getByTestId("decision-act-in").querySelector("polygon")?.getAttribute("class")).toBe(
      "decision decision-contained",
    );
    expect(screen.getByTestId("decision-act-late-1").querySelector("title")?.textContent).toBe(
      "reject relationship on relationship rel-1 by Ada · confirmed → observed · 2026-11-30 15:00:00Z",
    );
    expect(screen.getByText(/2 after the observed window/)).toBeTruthy();
    expect(screen.getByRole("img").getAttribute("aria-label")).toBe("Timeline of 2 observations and 3 analyst decisions");
  });

  it("keeps the full axis when no decision comes later", () => {
    render(<SceneTimeline lineage={lineage([decision("act-in", "2026-07-18T14:05:00Z", "contained", "mark_contained")])} />);
    expect(screen.queryByTestId("timeline-break")).toBeNull();
    expect(x("tick-obs-2")).toBe(860);
    expect(screen.queryByText(/after the observed window/)).toBeNull();
  });
});
