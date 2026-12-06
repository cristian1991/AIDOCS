/**
 * GraphCanvas — the one vis-network wrapper both graph pages use
 * (dashboard-graphs).
 *
 * Layout law (the fix for the "ring"): every layout runs with physics ON and
 * a fixed seed. vis places un-positioned nodes on a circle and only physics
 * moves them off it, so the old "heavy graph -> physics off" branch is gone;
 * the pages keep graphs small instead (graphModel.MAX_VISIBLE). The canvas
 * stays hidden behind a "Laying out" veil until stabilization finishes, then
 * is revealed already laid out and FROZEN (physics paused, so a force layout
 * that never quite reaches minVelocity does not jiggle forever). Any
 * structural change turns physics back on and re-stabilizes. Nodes added by
 * an expansion start next to the node that was expanded, so the layout grows
 * instead of being redone.
 *
 * The container has NO React children: vis owns and wipes its DOM.
 */
import { useEffect, useRef, useState } from "react";
import { DataSet, Network } from "vis-network/standalone/esm/vis-network";
import { kindColor, shortLabel, type GEdge, type GNode, type Graph } from "./graphModel";

type DebugHook = {
  positions: () => Array<{ x: number; y: number }>;
  count: () => number;
  ids: () => string[];
  domPosition: (id: string) => { x: number; y: number } | null;
};

declare global {
  interface Window {
    __aidocsGraph?: Record<string, DebugHook>;
  }
}

export type GraphCanvasProps = {
  /** Stable name: test id, debug hook key. */
  name: string;
  graph: Graph;
  /** The node an expansion grew from: new nodes start next to it. */
  anchorId?: string | null;
  selectedId?: string | null;
  onSelect: (id: string | null) => void;
  colorFor?: (node: GNode) => string;
  className?: string;
};

function shapeFor(n: GNode): string {
  if (n.type === "more" || n.type === "cluster") return "box";
  if (n.type === "unit") return "diamond";
  if (n.type === "route") return "square";
  if (n.type === "file") return "dot";
  return "dot";
}

function visNode(n: GNode, colorFor: (node: GNode) => string): Record<string, unknown> {
  const color = colorFor(n);
  const muted = n.type === "more" || n.type === "cluster";
  const item: Record<string, unknown> = {
    id: n.id,
    label: shortLabel(n.label),
    title: n.label,
    shape: shapeFor(n),
    value: Math.max(1, Number(n.degree ?? 1)),
    color: { background: color, border: muted ? "#6e7681" : color, highlight: { background: color, border: "#e6edf3" } },
  };
  // vis-network reads option objects it is given: an explicit `undefined`
  // (rather than an absent key) crashes its option merge. Only set them.
  if (muted) {
    item.font = { color: "#8b949e", size: 11, face: "ui-monospace, monospace" };
    item.shapeProperties = { borderDashes: [4, 3] };
  }
  return item;
}

function visEdge(e: GEdge): Record<string, unknown> {
  const strong = e.type === "shared" || e.type === "call" || e.type === "import";
  const item: Record<string, unknown> = {
    id: `${e.from}|${e.to}|${e.type}`,
    from: e.from,
    to: e.to,
    width: e.type === "shared" ? Math.min(4, 1 + (e.weight ?? 1) / 3) : 1,
    color: { color: strong ? "#3fb950" : "#484f58", opacity: strong ? 0.55 : 0.35 },
    dashes: e.type === "more" || e.type === "cluster",
  };
  if (e.type === "import" || e.type === "call") item.arrows = { to: { enabled: true, scaleFactor: 0.4 } };
  return item;
}

export function GraphCanvas({
  name,
  graph,
  anchorId,
  selectedId,
  onSelect,
  colorFor = (n) => kindColor(n.group),
  className,
}: GraphCanvasProps) {
  const hostRef = useRef<HTMLDivElement | null>(null);
  const netRef = useRef<Network | null>(null);
  const nodesRef = useRef<DataSet<Record<string, unknown>> | null>(null);
  const edgesRef = useRef<DataSet<Record<string, unknown>> | null>(null);
  const onSelectRef = useRef(onSelect);
  onSelectRef.current = onSelect;
  const [ready, setReady] = useState(false);

  // Create the network once.
  useEffect(() => {
    if (!hostRef.current) return;
    const nodes = new DataSet<Record<string, unknown>>([]);
    const edges = new DataSet<Record<string, unknown>>([]);
    const net = new Network(
      hostRef.current,
      { nodes, edges } as never,
      {
        autoResize: true,
        layout: { randomSeed: 7, improvedLayout: false },
        nodes: {
          font: { color: "#e6edf3", size: 12 },
          borderWidth: 1,
          scaling: { min: 6, max: 26, label: { enabled: false } },
        },
        edges: { smooth: false, selectionWidth: 2 },
        physics: {
          enabled: true,
          solver: "forceAtlas2Based",
          forceAtlas2Based: { gravitationalConstant: -60, centralGravity: 0.012, springLength: 110, springConstant: 0.06, avoidOverlap: 0.4 },
          stabilization: { enabled: true, iterations: 400, updateInterval: 50, fit: true },
          minVelocity: 0.75,
        },
        interaction: { hover: true, hideEdgesOnDrag: true, tooltipDelay: 250 },
      } as never,
    );
    const done = () => {
      // Laid out: freeze, fit, reveal.
      net.setOptions({ physics: { enabled: false } } as never);
      net.fit({ animation: false });
      setReady(true);
    };
    net.on("stabilizationIterationsDone", done);
    net.on("stabilized", done);
    net.on("selectNode", (p: { nodes: string[] }) => onSelectRef.current(p.nodes[0] ?? null));
    net.on("deselectNode", () => onSelectRef.current(null));
    netRef.current = net;
    nodesRef.current = nodes;
    edgesRef.current = edges;
    if (import.meta.env.DEV) {
      window.__aidocsGraph = {
        ...(window.__aidocsGraph ?? {}),
        [name]: {
          positions: () => Object.values(net.getPositions()) as Array<{ x: number; y: number }>,
          count: () => nodes.length,
          ids: () => nodes.getIds().map(String),
          domPosition: (id: string) => {
            const pos = net.getPositions([id])[id];
            if (!pos) return null;
            const dom = net.canvasToDOM(pos);
            const rect = hostRef.current?.getBoundingClientRect();
            return rect ? { x: rect.left + dom.x, y: rect.top + dom.y } : null;
          },
        },
      };
    }
    // A container that was display:none (phone list view) has no size; when it
    // gets one, redraw and fit so the graph is not drawn into a 0x0 canvas.
    let ro: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      let wasEmpty = true;
      ro = new ResizeObserver((entries) => {
        const box = entries[0]?.contentRect;
        const empty = !box || box.width === 0 || box.height === 0;
        if (wasEmpty && !empty) {
          net.redraw();
          net.fit({ animation: false });
        }
        wasEmpty = empty;
      });
      ro.observe(hostRef.current);
    }
    return () => {
      ro?.disconnect();
      if (import.meta.env.DEV && window.__aidocsGraph) delete window.__aidocsGraph[name];
      try {
        net.destroy();
      } catch {
        // teardown must never throw during unmount
      }
      netRef.current = null;
    };
  }, [name]);

  // Diff the graph into the DataSets, then stabilize and reveal.
  useEffect(() => {
    const net = netRef.current;
    const nodes = nodesRef.current;
    const edges = edgesRef.current;
    if (!net || !nodes || !edges) return;
    const wanted = new Set(graph.nodes.map((n) => n.id));
    const stale = nodes.getIds().filter((id) => !wanted.has(String(id)));
    if (stale.length) nodes.remove(stale);
    const anchor = anchorId ? net.getPositions([anchorId])[anchorId] : undefined;
    const fresh: Record<string, unknown>[] = [];
    const known: Record<string, unknown>[] = [];
    graph.nodes.forEach((n, i) => {
      const item = visNode(n, colorFor);
      if (nodes.get(n.id)) {
        known.push(item);
      } else {
        if (anchor) {
          const a = (i * 2.399963) % (Math.PI * 2); // golden-angle spread around the anchor
          Object.assign(item, { x: anchor.x + Math.cos(a) * 60, y: anchor.y + Math.sin(a) * 60 });
        }
        fresh.push(item);
      }
    });
    if (known.length) nodes.update(known);
    if (fresh.length) nodes.add(fresh);
    const wantedEdges = new Map(graph.edges.map((e) => [`${e.from}|${e.to}|${e.type}`, e]));
    const staleEdges = edges.getIds().filter((id) => !wantedEdges.has(String(id)));
    if (staleEdges.length) edges.remove(staleEdges);
    const newEdges = [...wantedEdges.values()].filter((e) => !edges.get(`${e.from}|${e.to}|${e.type}`)).map(visEdge);
    if (newEdges.length) edges.add(newEdges);
    if (!graph.nodes.length) {
      setReady(true);
      return;
    }
    if (fresh.length || stale.length || newEdges.length) {
      // Only a structural change re-runs the layout; a recolour does not.
      if (!anchor) setReady(false);
      net.setOptions({ physics: { enabled: true } } as never);
      net.stabilize(anchor ? 150 : 400);
    } else {
      setReady(true);
    }
    // colorFor is a render-time function; the graph identity drives updates.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [graph, anchorId]);

  useEffect(() => {
    const net = netRef.current;
    if (!net) return;
    if (selectedId && nodesRef.current?.get(selectedId)) net.selectNodes([selectedId]);
    else net.unselectAll();
  }, [selectedId, graph]);

  return (
    <div className={className ?? "relative h-full min-h-[320px] w-full"}>
      <div
        ref={hostRef}
        data-testid={`graph-canvas-${name}`}
        data-ready={ready ? "1" : "0"}
        data-node-count={graph.nodes.length}
        className={"absolute inset-0 transition-opacity duration-200 " + (ready ? "opacity-100" : "opacity-0")}
      />
      {!ready ? (
        <div className="pointer-events-none absolute inset-0 grid place-items-center text-xs uppercase tracking-widest text-castle-mute">
          Laying out…
        </div>
      ) : null}
    </div>
  );
}
