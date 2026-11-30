// Deterministic layered layout for small directed graphs (Attack Scenes have
// tens of nodes). A node's column is the length of the longest path reaching it
// from a source node, so an attack chain reads left to right; nodes on cycles
// are placed after the acyclic part. Rows are ordered by node ID.

export interface LayoutEdge {
  id: string;
  source: string;
  target: string;
}

export interface Point {
  x: number;
  y: number;
}

export interface Layout {
  positions: Map<string, Point>;
  width: number;
  height: number;
}

export const COLUMN_WIDTH = 340;
export const ROW_HEIGHT = 96;
export const NODE_WIDTH = 180;
export const NODE_HEIGHT = 44;
const MARGIN = 24;

export function layeredLayout(nodeIds: string[], edges: LayoutEdge[]): Layout {
  const nodes = [...new Set(nodeIds)].sort();
  const known = new Set(nodes);
  const outgoing = new Map<string, string[]>(nodes.map((n) => [n, []]));
  const indegree = new Map<string, number>(nodes.map((n) => [n, 0]));
  for (const e of edges) {
    if (!known.has(e.source) || !known.has(e.target) || e.source === e.target) continue;
    outgoing.get(e.source)?.push(e.target);
    indegree.set(e.target, (indegree.get(e.target) ?? 0) + 1);
  }

  const layer = new Map<string, number>();
  const queue = nodes.filter((n) => indegree.get(n) === 0);
  for (const n of queue) layer.set(n, 0);
  while (queue.length > 0) {
    const node = queue.shift() as string;
    for (const next of outgoing.get(node) ?? []) {
      layer.set(next, Math.max(layer.get(next) ?? 0, (layer.get(node) ?? 0) + 1));
      const remaining = (indegree.get(next) ?? 0) - 1;
      indegree.set(next, remaining);
      if (remaining === 0) queue.push(next);
    }
  }
  const acyclicDepth = Math.max(-1, ...layer.values());
  for (const n of nodes) if (!layer.has(n)) layer.set(n, acyclicDepth + 1);

  const columns = new Map<number, string[]>();
  for (const n of nodes) {
    const column = layer.get(n) ?? 0;
    columns.set(column, [...(columns.get(column) ?? []), n]);
  }
  const positions = new Map<string, Point>();
  let maxRows = 0;
  for (const [column, members] of columns) {
    members.forEach((n, row) => positions.set(n, { x: MARGIN + column * COLUMN_WIDTH, y: MARGIN + row * ROW_HEIGHT }));
    maxRows = Math.max(maxRows, members.length);
  }
  const columnCount = columns.size === 0 ? 0 : Math.max(...columns.keys()) + 1;
  return {
    positions,
    width: MARGIN * 2 + Math.max(0, columnCount - 1) * COLUMN_WIDTH + NODE_WIDTH,
    height: MARGIN * 2 + Math.max(0, maxRows - 1) * ROW_HEIGHT + NODE_HEIGHT,
  };
}

/** Vertical offsets that fan out edges sharing the same pair of endpoints. */
export function parallelOffsets(edges: LayoutEdge[], spacing = 34): Map<string, number> {
  const groups = new Map<string, string[]>();
  for (const e of [...edges].sort((a, b) => a.id.localeCompare(b.id))) {
    const key = [e.source, e.target].sort().join("\u0000");
    groups.set(key, [...(groups.get(key) ?? []), e.id]);
  }
  const offsets = new Map<string, number>();
  for (const ids of groups.values()) {
    ids.forEach((id, i) => offsets.set(id, (i - (ids.length - 1) / 2) * spacing));
  }
  return offsets;
}
