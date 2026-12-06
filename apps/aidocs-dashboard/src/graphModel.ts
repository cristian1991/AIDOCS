/**
 * Pure graph helpers shared by the Memory and Code Graph pages
 * (dashboard-graphs). No vis-network, no React: testable in plain vitest.
 *
 * The old Memory page dumped ~2.6k nodes into vis-network and turned physics
 * off for being "heavy", which left every node on vis's initial circle (the
 * "ring"). Here every visible graph is bounded: the server caps a response
 * and these helpers cap what accumulates on screen as the user expands.
 */

export const MAX_VISIBLE = 150;
export const HUB_THRESHOLD = 12;

export type GNode = {
  id: string;
  label: string;
  type: string;
  group: string;
  degree?: number;
  parent?: string;
  [key: string]: unknown;
};

export type GEdge = { from: string; to: string; type: string; weight?: number };

export type Graph = { nodes: GNode[]; edges: GEdge[] };

export const EMPTY_GRAPH: Graph = { nodes: [], edges: [] };

const edgeKey = (e: GEdge) => `${e.from}|${e.to}|${e.type}`;

/**
 * Merge an expansion into what is on screen, never exceeding `cap` nodes.
 * Priority: the `keep` ids (the node just expanded and its neighbours), then
 * the incoming nodes, then the rest of the current graph by degree. Edges
 * survive only when both ends do.
 */
export function mergeCapped(
  current: Graph,
  incoming: Graph,
  cap: number = MAX_VISIBLE,
  keep: Iterable<string> = [],
): Graph {
  const byId = new Map<string, GNode>();
  for (const n of current.nodes) byId.set(n.id, n);
  for (const n of incoming.nodes) byId.set(n.id, { ...byId.get(n.id), ...n });
  const order: string[] = [];
  const seen = new Set<string>();
  const push = (id: string) => {
    if (!seen.has(id) && byId.has(id)) {
      seen.add(id);
      order.push(id);
    }
  };
  for (const id of keep) push(id);
  for (const n of incoming.nodes) push(n.id);
  const rest = current.nodes
    .map((n, i) => ({ n, i }))
    .sort((a, b) => (b.n.degree ?? 0) - (a.n.degree ?? 0) || a.i - b.i);
  for (const { n } of rest) push(n.id);
  const kept = new Set(order.slice(0, Math.max(0, cap)));
  const nodes = order.filter((id) => kept.has(id)).map((id) => byId.get(id) as GNode);
  const edges: GEdge[] = [];
  const edgeSeen = new Set<string>();
  for (const e of [...current.edges, ...incoming.edges]) {
    if (!kept.has(e.from) || !kept.has(e.to)) continue;
    const k = edgeKey(e);
    if (edgeSeen.has(k)) continue;
    edgeSeen.add(k);
    edges.push(e);
  }
  return { nodes, edges };
}

/** Bound a single response too (defence in depth: a server that ignores its cap). */
export function capGraph(g: Graph, cap: number = MAX_VISIBLE): Graph {
  return mergeCapped(EMPTY_GRAPH, g, cap);
}

/**
 * Hub clustering: a node with more than `threshold` neighbours has its LEAF
 * neighbours (connected to nothing else) folded into one "N leaves" cluster
 * node. Hubs in `expanded` stay open.
 */
export function collapseHubLeaves(
  g: Graph,
  threshold: number = HUB_THRESHOLD,
  expanded: ReadonlySet<string> = new Set(),
): Graph {
  const adj = new Map<string, Set<string>>();
  for (const e of g.edges) {
    if (e.from === e.to) continue;
    (adj.get(e.from) ?? adj.set(e.from, new Set()).get(e.from)!).add(e.to);
    (adj.get(e.to) ?? adj.set(e.to, new Set()).get(e.to)!).add(e.from);
  }
  const folded = new Map<string, string>(); // leaf -> cluster id
  const clusters: GNode[] = [];
  const clusterEdges: GEdge[] = [];
  for (const n of g.nodes) {
    const nbs = adj.get(n.id);
    if (!nbs || nbs.size <= threshold || expanded.has(n.id) || folded.has(n.id)) continue;
    const leaves = [...nbs].filter((id) => (adj.get(id)?.size ?? 0) === 1 && !folded.has(id));
    if (leaves.length < 2) continue;
    const cid = `cluster:${n.id}`;
    for (const leaf of leaves) folded.set(leaf, cid);
    clusters.push({
      id: cid,
      label: `${leaves.length} leaves`,
      type: "cluster",
      group: "cluster",
      degree: leaves.length,
      parent: n.id,
      members: leaves,
    });
    clusterEdges.push({ from: n.id, to: cid, type: "cluster" });
  }
  if (!clusters.length) return g;
  return {
    nodes: [...g.nodes.filter((n) => !folded.has(n.id)), ...clusters],
    edges: [...g.edges.filter((e) => !folded.has(e.from) && !folded.has(e.to)), ...clusterEdges],
  };
}

/**
 * Coefficient of variation of the nodes' distances from their centroid. A ring
 * layout (every node on one circle, the old bug) scores ~0; a real force
 * layout scores well above 0.15. Used by the Playwright no-ring check.
 */
export function radiusSpread(points: ReadonlyArray<{ x: number; y: number }>): number {
  if (points.length < 3) return 1;
  const cx = points.reduce((s, p) => s + p.x, 0) / points.length;
  const cy = points.reduce((s, p) => s + p.y, 0) / points.length;
  const d = points.map((p) => Math.hypot(p.x - cx, p.y - cy));
  const mean = d.reduce((s, v) => s + v, 0) / d.length;
  if (mean === 0) return 0;
  const variance = d.reduce((s, v) => s + (v - mean) ** 2, 0) / d.length;
  return Math.sqrt(variance) / mean;
}

const PALETTE = [
  "#58a6ff", "#3fb950", "#f0883e", "#a371f7", "#e3b341", "#39c5cf",
  "#db61a2", "#f85149", "#7ee787", "#79c0ff", "#d2a8ff", "#ffa657",
];

const FIXED: Record<string, string> = {
  // memory kinds (kept from the old page so muscle memory still applies)
  rule: "#f0883e",
  doctrine: "#a371f7",
  system: "#f85149",
  project: "#3fb950",
  reference: "#58a6ff",
  aidocs: "#8b949e",
  spec: "#e3b341",
  // code kinds
  file: "#58a6ff",
  symbol: "#3fb950",
  route: "#f0883e",
  test: "#6e7681",
  unit: "#1f6feb",
  more: "#30363d",
  cluster: "#484f58",
};

/** A stable colour per kind: fixed for known kinds, hashed into the palette otherwise. */
export function kindColor(kind: string): string {
  const k = String(kind || "other");
  if (FIXED[k]) return FIXED[k];
  let h = 0;
  for (let i = 0; i < k.length; i++) h = (h * 31 + k.charCodeAt(i)) | 0;
  return PALETTE[Math.abs(h) % PALETTE.length];
}

/** Trim a label for the canvas (the full text stays in the side panel). */
export function shortLabel(label: string, max = 28): string {
  const s = String(label ?? "");
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}
