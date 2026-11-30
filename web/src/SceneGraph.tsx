import type { SceneLineage } from "./api";
import { label } from "./format";
import { layeredLayout, NODE_HEIGHT, NODE_WIDTH, parallelOffsets } from "./graphLayout";
import { href } from "./router";

const DISPUTED = new Set(["rejected", "suppressed"]);

function truncate(text: string, max = 24): string {
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

export function SceneGraph({ tenant, lineage }: { tenant: string; lineage: SceneLineage }) {
  const edges = lineage.relationships.flatMap((r) =>
    r.source_entity_id && r.target_entity_id ? [{ ...r, source: r.source_entity_id, target: r.target_entity_id, id: r.relationship_id }] : [],
  );
  const nodeIds = [...lineage.entities.map((e) => e.entity_id), ...edges.flatMap((e) => [e.source, e.target])];
  const layout = layeredLayout(nodeIds, edges);
  const offsets = parallelOffsets(edges);
  const entities = new Map(lineage.entities.map((e) => [e.entity_id, e]));
  if (layout.positions.size === 0) return <p className="muted">No graph members.</p>;

  const center = (id: string) => {
    const p = layout.positions.get(id) ?? { x: 0, y: 0 };
    return { x: p.x + NODE_WIDTH / 2, y: p.y + NODE_HEIGHT / 2 };
  };

  return (
    <figure className="graph">
      <svg
        viewBox={`0 0 ${layout.width} ${layout.height}`}
        width="100%"
        role="img"
        aria-label={`Attack graph with ${layout.positions.size} entities and ${edges.length} relationships`}
      >
        <defs>
          <marker id="arrow" viewBox="0 0 10 10" refX="10" refY="5" markerUnits="userSpaceOnUse" markerWidth="9" markerHeight="9" orient="auto-start-reverse">
            <path d="M 0 0 L 10 5 L 0 10 z" className="arrowhead" />
          </marker>
        </defs>
        {edges.map((e) => {
          const from = center(e.source);
          const to = center(e.target);
          const forward = to.x >= from.x;
          const x1 = from.x + (forward ? NODE_WIDTH / 2 : -NODE_WIDTH / 2);
          const x2 = to.x + (forward ? -NODE_WIDTH / 2 : NODE_WIDTH / 2);
          const midX = (x1 + x2) / 2;
          const offset = offsets.get(e.id) ?? 0;
          const labelY = (from.y + to.y) / 2 + offset * 0.75 - 6;
          const classes = ["edge", e.provenance === "deterministic" ? "derived" : "observed"];
          if (DISPUTED.has(e.review.status)) classes.push("disputed-edge");
          return (
            <a key={e.id} href={href({ name: "relationship", tenant, relationshipId: e.id })}>
              <title>{`${label(e.relationship_type ?? "relationship")} (${e.provenance ?? "unknown"}${e.rule_id ? `, ${e.rule_id}` : ""}) · review ${e.review.status}`}</title>
              <path
                className={classes.join(" ")}
                d={`M ${x1} ${from.y} C ${midX} ${from.y + offset}, ${midX} ${to.y + offset}, ${x2} ${to.y}`}
                markerEnd="url(#arrow)"
                data-testid={`edge-${e.id}`}
              />
              <text className="edge-label" x={midX} y={labelY} textAnchor="middle">
                {label(e.relationship_type ?? "")}
              </text>
            </a>
          );
        })}
        {[...layout.positions.entries()].map(([id, p]) => {
          const entity = entities.get(id);
          return (
            <a key={id} href={href({ name: "entity", tenant, entityId: id })}>
              <title>{`${entity?.label ?? id} (${entity?.entity_type ?? "entity"}) · ${id}`}</title>
              <rect className={`node node-${entity?.entity_type ?? "unknown"}`} x={p.x} y={p.y} width={NODE_WIDTH} height={NODE_HEIGHT} rx={8} />
              <text className="node-label" x={p.x + 10} y={p.y + 18}>
                {truncate(entity?.label ?? id)}
              </text>
              <text className="node-type" x={p.x + 10} y={p.y + 34}>
                {label(entity?.entity_type ?? "entity")}
              </text>
            </a>
          );
        })}
      </svg>
      <figcaption className="muted">
        Solid grey: observed · dashed purple: deterministic correlation · thick red: rejected or suppressed by an analyst. Select a node or edge for detail.
      </figcaption>
    </figure>
  );
}
