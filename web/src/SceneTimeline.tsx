import type { SceneLineage } from "./api";
import { formatTime, label } from "./format";

const WIDTH = 900;
const HEIGHT = 120;
const PAD = 40;

export function SceneTimeline({ lineage }: { lineage: SceneLineage }) {
  const points = lineage.observations
    .map((o) => ({ ...o, t: Date.parse(o.event_time) }))
    .filter((o) => Number.isFinite(o.t))
    .sort((a, b) => a.t - b.t || a.observation_id.localeCompare(b.observation_id));
  if (points.length === 0) return <p className="muted">No observations.</p>;

  const start = points[0]?.t ?? 0;
  const end = points[points.length - 1]?.t ?? start;
  const span = Math.max(end - start, 1);
  const x = (t: number) => PAD + ((t - start) / span) * (WIDTH - PAD * 2);
  const transitionsByTrigger = new Map(lineage.state_transitions.map((t) => [t.trigger_observation_id, t]));

  return (
    <figure className="timeline">
      <svg viewBox={`0 0 ${WIDTH} ${HEIGHT}`} width="100%" role="img" aria-label={`Timeline of ${points.length} observations`}>
        <line className="axis" x1={PAD} x2={WIDTH - PAD} y1={70} y2={70} />
        {points.map((o, i) => {
          const transition = transitionsByTrigger.get(o.observation_id);
          return (
            <g key={o.observation_id} data-testid={`tick-${o.observation_id}`}>
              <title>{`${o.observation_id} · ${formatTime(o.event_time)}${transition ? ` · ${label(transition.from_state)} → ${label(transition.to_state)}` : ""}`}</title>
              <circle className={transition ? "tick transition" : "tick"} cx={x(o.t)} cy={70} r={transition ? 7 : 5} />
              <text
                className="tick-label"
                x={x(o.t)}
                y={i % 2 === 0 ? 50 : 98}
                textAnchor={i === 0 && points.length > 1 ? "start" : i === points.length - 1 && points.length > 1 ? "end" : "middle"}
              >
                {transition ? label(transition.to_state) : o.observation_id}
              </text>
            </g>
          );
        })}
      </svg>
      <figcaption className="muted">
        {formatTime(points[0]?.event_time)} → {formatTime(points[points.length - 1]?.event_time)} · larger markers change scene state
      </figcaption>
    </figure>
  );
}
