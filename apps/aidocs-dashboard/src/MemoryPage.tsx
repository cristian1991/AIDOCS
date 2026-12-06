/**
 * MemoryPage — what the system remembers and how it connects
 * (dashboard-war (d), #200; rebuilt bounded by dashboard-graphs).
 *
 * The old page pulled every memory, code unit and route keyword (~2.6k nodes,
 * 90% keywords) and vis-network turned physics off for the "heavy" graph, so
 * every node stayed on its initial circle: a ring of grey keyword boxes and a
 * hairball. Now:
 *
 *  - the server answers a BOUNDED overview (memories only, at most 150,
 *    keywords folded into weighted "shared" edges, top 4 per memory);
 *  - search and the kind legend filter SERVER-side;
 *  - clicking a memory expands its neighbourhood (at most 20 + "+N more"),
 *    merged under a hard on-screen cap (graphModel.MAX_VISIBLE);
 *  - hubs with many leaf neighbours fold them into one cluster node;
 *  - physics is always on and the canvas is revealed only once laid out;
 *  - phones get the list by default (CSS-only), the graph is one tap away;
 *  - keywords show as chips in the detail panel, never as nodes.
 *
 * Add/edit (#200 clause 2) is deliberately NOT a local write path: memory
 * writes go through the governed memory_capture path in BOTH builds
 * (desktop → dashboard-memory-capture CLI, web → the gate's memory_capture
 * tool, two-phase confirm). The capture form is a THIN client of that path.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  memoryCapture,
  memoryKgGet,
  memoryKgGraph,
  type MemoryDetail,
  type MemoryKgGraph,
  type MemoryKgNode,
} from "./dashboardApi";
import { AnchorAdminPanel } from "./AnchorAdminPanel";
import { MemoryAnchorHealthPanel } from "./MemoryAnchorHealthPanel";
import { GraphCanvas } from "./GraphCanvas";
import {
  EMPTY_GRAPH,
  HUB_THRESHOLD,
  MAX_VISIBLE,
  capGraph,
  collapseHubLeaves,
  kindColor,
  mergeCapped,
  type GNode,
  type Graph,
} from "./graphModel";
import { LegendChip, ViewToggle, viewClasses, type ViewMode } from "./graphUi";
import { Button, Chip, cx } from "./ui/primitives";

export type MemoryPageProps = {
  projectRoot: string | null;
};

// Canonical capture kinds (memory_store._ACCEPTED_KINDS) — aliases resolve
// server-side; the form only offers the strict enum.
const CAPTURE_KINDS = ["workflow-rule", "invariant", "preference", "infrastructure", "caveat", "related-project"];

const REFRESH_MS = 60_000;

function signature(g: Graph): string {
  let h = 5381;
  const mix = (s: string) => {
    for (let i = 0; i < s.length; i++) h = ((h << 5) + h + s.charCodeAt(i)) | 0;
  };
  for (const n of g.nodes) mix(`${n.id}${n.label}${n.degree ?? ""}`);
  for (const e of g.edges) mix(`${e.from}${e.to}${e.type}`);
  return `${g.nodes.length}:${g.edges.length}:${h >>> 0}`;
}

function memoryColor(n: GNode): string {
  if (n.type === "memory") return kindColor(String(n.kind ?? n.group));
  return kindColor(n.type);
}

export function MemoryPage({ projectRoot }: MemoryPageProps) {
  const root = projectRoot ?? undefined;
  const [graph, setGraph] = useState<Graph>(EMPTY_GRAPH);
  const [overview, setOverview] = useState<MemoryKgGraph | null>(null);
  const [anchorId, setAnchorId] = useState<string | null>(null);
  const [expandedHubs, setExpandedHubs] = useState<Set<string>>(new Set());
  const [query, setQuery] = useState("");
  const [debouncedQuery, setDebouncedQuery] = useState("");
  const [hiddenKinds, setHiddenKinds] = useState<Set<string>>(new Set());
  const [view, setView] = useState<ViewMode>("auto");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<MemoryDetail | null>(null);
  const [nonce, setNonce] = useState(0);
  const expandedRef = useRef<Set<string>>(new Set());
  const sigRef = useRef("");
  // Governed capture form (#200 clause 2) — thin client of memory_capture.
  const [showCapture, setShowCapture] = useState(false);
  const [capKind, setCapKind] = useState("workflow-rule");
  const [capContent, setCapContent] = useState("");
  const [capHint, setCapHint] = useState("");
  const [capBusy, setCapBusy] = useState(false);
  const [capMsg, setCapMsg] = useState<string | null>(null);

  // Root generation: a project switch starts over and drops every answer
  // that was asked for the previous project (expansions, detail reads).
  const genRef = useRef(0);
  useEffect(() => {
    genRef.current += 1;
    expandedRef.current = new Set();
    setSelectedId(null);
    setDetail(null);
    setGraph(EMPTY_GRAPH);
    setOverview(null);
    setHiddenKinds(new Set());
    setQuery("");
    setDebouncedQuery("");
  }, [root]);

  useEffect(() => {
    const t = window.setTimeout(() => setDebouncedQuery(query.trim()), 300);
    return () => window.clearTimeout(t);
  }, [query]);

  const allKinds = useMemo(() => Object.keys(overview?.kinds ?? {}).sort(), [overview]);
  const shownKinds = useMemo(() => allKinds.filter((k) => !hiddenKinds.has(k)), [allKinds, hiddenKinds]);
  // Only send a kinds filter when the legend actually hides something. A
  // string key, so a fresh overview (new kinds array) never refetches itself.
  const kindsKey = hiddenKinds.size && shownKinds.length ? shownKinds.join("\n") : "";
  const params = useMemo(
    () => ({
      limit: MAX_VISIBLE,
      q: debouncedQuery || undefined,
      kinds: kindsKey ? kindsKey.split("\n") : undefined,
    }),
    [debouncedQuery, kindsKey],
  );

  // Overview: bounded, filtered server-side.
  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    memoryKgGraph(root, params)
      .then((res) => {
        if (cancelled) return;
        const g = capGraph({ nodes: (res.nodes ?? []) as GNode[], edges: res.edges ?? [] });
        sigRef.current = signature(g);
        expandedRef.current = new Set();
        setExpandedHubs(new Set());
        setAnchorId(null);
        setOverview((prev) => ({ ...res, kinds: res.kinds ?? prev?.kinds }));
        setGraph(g);
      })
      .catch((e) => !cancelled && setError(e instanceof Error ? e.message : String(e)))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, [root, params, nonce]);

  // Live refresh (#200 residual): cheap fetch + signature compare, and only
  // while nothing has been expanded (an exploration is never yanked away).
  useEffect(() => {
    const t = window.setInterval(() => {
      if (document.visibilityState !== "visible" || expandedRef.current.size) return;
      memoryKgGraph(root, params)
        .then((res) => {
          const g = capGraph({ nodes: (res.nodes ?? []) as GNode[], edges: res.edges ?? [] });
          if (signature(g) !== sigRef.current) setNonce((n) => n + 1);
        })
        .catch(() => undefined);
    }, REFRESH_MS);
    return () => window.clearInterval(t);
  }, [root, params]);

  const shown = useMemo(() => collapseHubLeaves(graph, HUB_THRESHOLD, expandedHubs), [graph, expandedHubs]);
  const byId = useMemo(() => new Map(shown.nodes.map((n) => [n.id, n])), [shown]);
  const selected = selectedId ? (byId.get(selectedId) as MemoryKgNode | undefined) ?? null : null;

  const expand = useCallback(
    async (node: GNode) => {
      if (node.type !== "memory" || !node.path || expandedRef.current.has(node.id)) return;
      expandedRef.current.add(node.id);
      const gen = genRef.current;
      try {
        const res = await memoryKgGraph(root, { focus: String(node.path) });
        if (gen !== genRef.current) return; // a previous project's expansion
        const incoming: Graph = { nodes: (res.nodes ?? []) as GNode[], edges: res.edges ?? [] };
        setAnchorId(node.id);
        // A node the user expanded stays open (hub clustering is for the rest).
        setExpandedHubs((s) => new Set(s).add(node.id));
        setGraph((g) => mergeCapped(g, incoming, MAX_VISIBLE, [node.id, ...incoming.nodes.map((n) => n.id)]));
      } catch (e) {
        expandedRef.current.delete(node.id);
        setError(e instanceof Error ? e.message : String(e));
      }
    },
    [root],
  );

  const choose = useCallback(
    (id: string | null) => {
      setSelectedId(id);
      setDetail(null);
      if (!id) return;
      const node = byId.get(id);
      if (!node) return;
      if (node.type === "cluster" && node.parent) {
        setExpandedHubs((s) => new Set(s).add(String(node.parent)));
        return;
      }
      if (node.type === "memory" && node.path) {
        void expand(node);
        const gen = genRef.current;
        memoryKgGet(String(node.path), root)
          .then((d) => gen === genRef.current && setDetail(d))
          .catch((e) => gen === genRef.current && setDetail({ ok: false, _detail: e instanceof Error ? e.message : String(e) }));
      }
    },
    [byId, expand, root],
  );

  const neighbours = useMemo(() => {
    if (!selectedId) return [] as GNode[];
    const ids = new Set<string>();
    for (const e of shown.edges) {
      if (e.from === selectedId) ids.add(e.to);
      if (e.to === selectedId) ids.add(e.from);
    }
    return [...ids].map((id) => byId.get(id)).filter(Boolean) as GNode[];
  }, [selectedId, shown, byId]);

  const listRows = useMemo(
    () => shown.nodes.filter((n) => n.type === "memory").sort((a, b) => (b.degree ?? 0) - (a.degree ?? 0)),
    [shown],
  );

  const submitCapture = useCallback(async () => {
    const content = capContent.trim();
    if (!content) {
      setCapMsg("content is required");
      return;
    }
    setCapBusy(true);
    setCapMsg(null);
    try {
      const out = await memoryCapture(capKind, content, capHint.trim() || undefined, root);
      if (out && out.ok) {
        setCapMsg(`captured → ${out.target ?? "(stored)"}`);
        setCapContent("");
        setNonce((n) => n + 1); // re-pull the overview so the new memory appears
      } else {
        setCapMsg(String(out?._detail || out?.message || "capture rejected"));
      }
    } catch (e) {
      setCapMsg(e instanceof Error ? e.message : String(e));
    } finally {
      setCapBusy(false);
    }
  }, [capContent, capHint, capKind, root]);

  const c = overview?.counts ?? {};
  const panes = viewClasses(view);
  const inputCls =
    "w-full min-h-touch rounded-box border border-castle-line bg-black/30 px-2.5 text-sm text-slate-100 placeholder:text-castle-mute focus:border-castle-allow/50 focus:outline-none md:min-h-row";

  return (
    <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-y-auto md:flex-row md:overflow-hidden">
      <section aria-label="Memory graph" className="flex min-w-0 shrink-0 flex-col md:min-h-0 md:flex-1 md:shrink">
        {/* ── toolbar ───────────────────────────────────────────── */}
        <div className="flex flex-col gap-2 border-b border-castle-line px-pad-2 py-pad-1">
          <div className="flex flex-wrap items-center gap-2">
            <input
              type="search"
              aria-label="Search memories"
              placeholder="Search memories (title, path, keyword)…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              className={cx(inputCls, "min-w-0 flex-1 basis-48")}
            />
            <ViewToggle mode={view} onChange={setView} />
            <Button onClick={() => setNonce((n) => n + 1)} aria-label="Reload memory graph">
              Reload
            </Button>
          </div>
          {allKinds.length ? (
            <div role="group" aria-label="Memory kinds" className="flex flex-wrap gap-1">
              {allKinds.map((k) => (
                <LegendChip
                  key={k}
                  label={k}
                  color={kindColor(k)}
                  count={overview?.kinds?.[k]}
                  active={!hiddenKinds.has(k)}
                  onClick={() =>
                    setHiddenKinds((s) => {
                      const next = new Set(s);
                      if (next.has(k)) next.delete(k);
                      else next.add(k);
                      // Hiding every kind would show nothing: reset instead.
                      return next.size >= allKinds.length ? new Set() : next;
                    })
                  }
                />
              ))}
            </div>
          ) : null}
          <div className="text-[11px] text-castle-mute" data-testid="memory-graph-counts">
            {shown.nodes.length} shown · {c.matching ?? 0} matching of {c.memories ?? 0} memories · {c.units ?? 0} code
            units · {c.keywords ?? 0} keywords folded into links
            {overview?.truncated ? ` · top ${MAX_VISIBLE} by connections` : ""}
          </div>
        </div>

        {/* ── graph ─────────────────────────────────────────────── */}
        <div className={cx("relative h-[65vh] min-h-[320px] md:h-auto md:min-h-0 md:flex-1", panes.graph)}>
          <GraphCanvas
            name="memory"
            graph={shown}
            anchorId={anchorId}
            selectedId={selectedId}
            onSelect={choose}
            colorFor={memoryColor}
            className="absolute inset-0"
          />
          {loading ? (
            <div className="absolute left-3 top-3 text-[11px] uppercase tracking-widest text-castle-mute">Loading…</div>
          ) : null}
          {!loading && !shown.nodes.length ? (
            <div className="absolute inset-0 grid place-items-center text-xs text-castle-mute">No memories match.</div>
          ) : null}
        </div>

        {/* ── list (phones by default) ─────────────────────────── */}
        <ul aria-label="Memory list" className={cx("divide-y divide-castle-line md:flex-1 md:overflow-y-auto", panes.list)}>
          {listRows.map((n) => (
            <li key={n.id}>
              <button
                type="button"
                onClick={() => choose(n.id)}
                aria-current={selectedId === n.id ? "true" : undefined}
                className={cx(
                  "flex min-h-touch w-full min-w-0 items-center gap-2 px-pad-2 py-1 text-left hover:bg-white/[0.03]",
                  selectedId === n.id && "bg-castle-allow/10",
                )}
              >
                <span aria-hidden="true" className="h-2 w-2 shrink-0 rounded-full" style={{ background: memoryColor(n) }} />
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-xs font-bold text-slate-100">{n.label}</span>
                  <span className="block truncate font-mono text-[10px] text-castle-mute">{String(n.path ?? "")}</span>
                </span>
                <Chip>{String(n.kind ?? n.group)}</Chip>
                <span className="w-8 shrink-0 text-right font-mono text-[11px] text-castle-mute" title="connections">
                  {n.degree ?? 0}
                </span>
              </button>
            </li>
          ))}
          {!listRows.length && !loading ? <li className="px-pad-2 py-pad-2 text-xs text-castle-mute">No memories match.</li> : null}
        </ul>

        {error ? (
          <div role="alert" className="m-pad-2 rounded-box border border-castle-deny/40 bg-castle-deny/10 px-3 py-2 text-xs text-castle-deny">
            {error}
          </div>
        ) : null}
      </section>

      {/* ── side panel: a right column from md, below the page on phones;
          the selected node's detail is a bottom sheet on phones ──────── */}
      <aside
        aria-label="Memory panel"
        className="flex w-full shrink-0 flex-col border-t border-castle-line bg-black/15 md:w-[320px] md:overflow-y-auto md:border-l md:border-t-0"
      >
        {selected ? (
          <div
            role="dialog"
            aria-label="Memory detail"
            className="fixed inset-x-0 bottom-0 z-30 max-h-[70vh] shrink-0 overflow-y-auto border-t border-castle-line bg-castle-panel p-pad-2 md:static md:z-auto md:max-h-none md:border-t-0 md:bg-transparent"
          >
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="break-words text-sm font-black text-slate-100">{selected.label}</div>
                <div className="mt-0.5 break-all font-mono text-[10px] text-castle-mute">
                  {selected.type}
                  {selected.path ? ` · ${selected.path}` : selected.file ? ` · ${selected.file}` : ""}
                </div>
              </div>
              <Button variant="ghost" onClick={() => choose(null)} aria-label="Close detail">
                Close
              </Button>
            </div>
            {selected.type === "memory" ? (
              <div className="mt-2 flex flex-wrap gap-1">
                <Chip tone="info">{String(selected.kind ?? selected.group)}</Chip>
                <Chip>{selected.degree ?? 0} connections</Chip>
                {(selected.keywords ?? []).map((k) => (
                  <Chip key={k} tone="flow">
                    {k}
                  </Chip>
                ))}
                {(selected.keyword_count ?? 0) > (selected.keywords?.length ?? 0) ? (
                  <Chip>+{(selected.keyword_count ?? 0) - (selected.keywords?.length ?? 0)} keywords</Chip>
                ) : null}
              </div>
            ) : null}
            {selected.type === "more" ? (
              <p className="mt-2 text-xs leading-5 text-castle-mute">
                {selected.degree} more neighbours are not drawn (each expansion shows at most 20). Narrow with search or the
                kind legend to reach them.
              </p>
            ) : null}
            {detail?.ok && detail.content ? (
              <div className="mt-3 rounded-box border border-castle-line bg-black/20 p-pad-2">
                <pre className="max-h-[40vh] overflow-auto whitespace-pre-wrap break-words font-mono text-[11px] leading-5 text-slate-300">
                  {detail.content}
                </pre>
                <div className="mt-2 text-[10px] text-castle-mute">
                  source: {detail.source || "?"} · status: {detail.status || "?"} · updated: {detail.updated_at || "?"}
                </div>
                <Button
                  className="mt-2"
                  onClick={() => {
                    // Doctrine edit-flow: editing a memory IS re-capturing into
                    // its canonical file (append semantics, governed).
                    setCapHint(detail.path ?? "");
                    if (detail.kind && CAPTURE_KINDS.includes(detail.kind)) setCapKind(detail.kind);
                    setShowCapture(true);
                  }}
                >
                  Append to this memory
                </Button>
              </div>
            ) : detail && !detail.ok ? (
              <div className="mt-3 rounded-box border border-castle-deny/40 bg-castle-deny/10 px-3 py-2 text-xs text-castle-deny">
                {detail._detail || "memory body unavailable"}
              </div>
            ) : null}
            {neighbours.length ? (
              <div className="mt-3">
                <div className="text-[10px] font-black uppercase tracking-widest text-castle-allow">
                  Connected ({neighbours.length})
                </div>
                <ul className="mt-1">
                  {neighbours.map((n) => (
                    <li key={n.id}>
                      <button
                        type="button"
                        onClick={() => choose(n.id)}
                        className="flex min-h-touch w-full items-center gap-2 truncate px-1 text-left text-xs text-castle-mute hover:text-slate-200 md:min-h-row"
                      >
                        <span aria-hidden="true" className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: memoryColor(n) }} />
                        <span className="truncate">{n.label}</span>
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </div>
        ) : null}

        <div className="flex flex-col gap-2 p-pad-2">
          <Button variant={showCapture ? "outline" : "primary"} onClick={() => setShowCapture((v) => !v)}>
            {showCapture ? "Close capture" : "+ Capture memory"}
          </Button>
          {showCapture ? (
            <div className="flex flex-col gap-2">
              <div className="text-[11px] text-castle-mute">
                Governed write — durability rubric + sovereign guard enforced server-side.
              </div>
              <select value={capKind} onChange={(e) => setCapKind(e.target.value)} disabled={capBusy} className={inputCls}>
                {CAPTURE_KINDS.map((k) => (
                  <option key={k} value={k}>
                    {k}
                  </option>
                ))}
              </select>
              <textarea
                rows={5}
                placeholder="The durable fact (plans/logs/bug reports are rejected by doctrine)"
                value={capContent}
                onChange={(e) => setCapContent(e.target.value)}
                disabled={capBusy}
                className={cx(inputCls, "resize-y py-1.5")}
              />
              <input
                type="text"
                placeholder="Target hint (optional, e.g. rules/workflow.md)"
                value={capHint}
                onChange={(e) => setCapHint(e.target.value)}
                disabled={capBusy}
                className={inputCls}
              />
              <Button variant="primary" onClick={() => void submitCapture()} disabled={capBusy}>
                {capBusy ? "Capturing…" : "Capture"}
              </Button>
              {capMsg ? <div className="break-all text-[11px] text-castle-mute">{capMsg}</div> : null}
            </div>
          ) : null}
          {/* #237: the anchor-health stats live HERE (not under every page). */}
          <MemoryAnchorHealthPanel projectRoot={projectRoot} />
          <AnchorAdminPanel projectRoot={projectRoot} />
          <p className="text-xs leading-5 text-castle-mute">
            Click a memory to read it and grow its neighbourhood. Memories are linked when they share route keywords;
            line width is how many they share.
          </p>
        </div>
      </aside>
    </div>
  );
}

export default MemoryPage;
