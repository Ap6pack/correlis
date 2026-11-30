import type { SceneLineage } from "./api";
import { formatTime, label } from "./format";

const WIDTH = 900;
const HEIGHT = 130;
const PAD = 40;
const AXIS_Y = 75;
/** Where the attack window ends when later decisions need their own segment. */
const MAIN_END = WIDTH * 0.72;
const LATER_START = WIDTH * 0.8;

type Transition = SceneLineage["state_transitions"][number];

interface Decision {
  transition: Transition;
  t: number;
  x: number;
}

function decisionText(transition: Transition): string {
  const trigger = transition.trigger;
  const who = trigger?.actor_display_name ? ` by ${trigger.actor_display_name}` : "";
  const what = trigger?.action_type ? label(trigger.action_type) : label(transition.reason_code);
  const target =
    trigger?.target_type === "relationship" && trigger.target_id ? ` on relationship ${trigger.target_id}` : "";
  return `${what}${target}${who} · ${label(transition.from_state)} → ${label(transition.to_state)} · ${formatTime(trigger?.occurred_at)}`;
}

const plural = (n: number, noun: string) => `${n} ${noun}${n === 1 ? "" : "s"}`;

/** A diamond marks a state change an analyst caused; circles are observations. */
function Diamond({ x, className }: { x: number; className: string }) {
  const r = 8;
  return <polygon className={className} points={`${x},${AXIS_Y - r} ${x + r},${AXIS_Y} ${x},${AXIS_Y + r} ${x - r},${AXIS_Y}`} />;
}

export function SceneTimeline({ lineage }: { lineage: SceneLineage }) {
  const points = lineage.observations
    .map((o) => ({ ...o, t: Date.parse(o.event_time) }))
    .filter((o) => Number.isFinite(o.t))
    .sort((a, b) => a.t - b.t || a.observation_id.localeCompare(b.observation_id));
  if (points.length === 0) return <p className="muted">No observations.</p>;

  const members = new Set(points.map((p) => p.observation_id));
  const transitionsByTrigger = new Map(
    lineage.state_transitions.filter((t) => members.has(t.trigger_observation_id)).map((t) => [t.trigger_observation_id, t]),
  );
  const start = points[0]?.t ?? 0;
  const end = points[points.length - 1]?.t ?? start;
  const decisionsRaw = lineage.state_transitions
    .filter((t) => !members.has(t.trigger_observation_id) && t.trigger)
    .map((transition) => ({ transition, t: Date.parse(transition.trigger?.occurred_at ?? "") }))
    .filter((d) => Number.isFinite(d.t))
    .sort((a, b) => a.t - b.t);
  const later = decisionsRaw.filter((d) => d.t > end);
  const mainEnd = later.length > 0 ? MAIN_END : WIDTH - PAD;
  const span = Math.max(end - start, 1);
  const x = (t: number) => PAD + ((Math.max(t, start) - start) / span) * (mainEnd - PAD);
  const laterX = (i: number) =>
    later.length === 1 ? (LATER_START + WIDTH - PAD) / 2 : LATER_START + (i / (later.length - 1)) * (WIDTH - PAD - LATER_START);
  const decisions: Decision[] = [
    ...decisionsRaw.filter((d) => d.t <= end).map((d) => ({ ...d, x: x(d.t) })),
    ...later.map((d, i) => ({ ...d, x: laterX(i) })),
  ];

  return (
    <figure className="timeline">
      <svg
        viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
        width="100%"
        role="img"
        aria-label={`Timeline of ${plural(points.length, "observation")} and ${plural(decisions.length, "analyst decision")}`}
      >
        <line className="axis" x1={PAD} x2={mainEnd} y1={AXIS_Y} y2={AXIS_Y} />
        {later.length > 0 && (
          <g data-testid="timeline-break">
            <title>Later analyst decisions, spaced in order rather than to scale</title>
            <text className="tick-label" x={(MAIN_END + LATER_START) / 2} y={AXIS_Y + 4} textAnchor="middle">
              ⋯
            </text>
            <line className="axis later" x1={LATER_START} x2={WIDTH - PAD} y1={AXIS_Y} y2={AXIS_Y} />
          </g>
        )}
        {points.map((o, i) => {
          const transition = transitionsByTrigger.get(o.observation_id);
          return (
            <g key={o.observation_id} data-testid={`tick-${o.observation_id}`}>
              <title>{`${o.observation_id} · ${formatTime(o.event_time)}${transition ? ` · ${label(transition.from_state)} → ${label(transition.to_state)}` : ""}`}</title>
              <circle className={transition ? "tick transition" : "tick"} cx={x(o.t)} cy={AXIS_Y} r={transition ? 7 : 5} />
              <text
                className="tick-label"
                x={x(o.t)}
                y={i % 2 === 0 ? 55 : 103}
                textAnchor={i === 0 && points.length > 1 ? "start" : i === points.length - 1 && points.length > 1 && later.length === 0 ? "end" : "middle"}
              >
                {transition ? label(transition.to_state) : o.observation_id}
              </text>
            </g>
          );
        })}
        {decisions.map((d, i) => (
          <g key={`${d.transition.trigger_observation_id}-${d.transition.to_state}`} data-testid={`decision-${d.transition.trigger_observation_id}`}>
            <title>{decisionText(d.transition)}</title>
            <Diamond x={d.x} className={`decision decision-${d.transition.to_state}`} />
            <text className="tick-label decision-label" x={d.x} y={i % 2 === 0 ? 22 : 36} textAnchor={d.x > WIDTH - PAD - 30 ? "end" : "middle"}>
              {label(d.transition.to_state)}
            </text>
          </g>
        ))}
      </svg>
      <figcaption className="muted">
        {formatTime(points[0]?.event_time)} → {formatTime(points[points.length - 1]?.event_time)} · larger circles change
        scene state
        {decisions.length > 0 && (
          <>
            {" "}
            · ◆ analyst {decisions.length === 1 ? "decision" : "decisions"}
            {later.length > 0 ? `, ${later.length} after the observed window (in order, not to scale)` : ""}
          </>
        )}
      </figcaption>
    </figure>
  );
}
