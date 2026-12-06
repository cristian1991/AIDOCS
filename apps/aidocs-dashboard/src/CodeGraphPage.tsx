/**
 * CodeGraphPage — the code index as a graph you walk, never one you dump
 * (dashboard-graphs).
 *
 * The code index already is a graph (files, symbols, import edges, call sites
 * with their enclosing symbol); ai_find's modes are traversals over it. This
 * page starts from a SEARCH (a file or a symbol) or a MODULE and shows that
 * node with its direct neighbours: dependencies and dependents for a file,
 * callers and callees for a symbol. Clicking a node expands it (at most 20
 * neighbours + "+N more"), merged under the same on-screen cap as the Memory
 * page. Tests are hidden by default; a module filter narrows neighbours.
 *
 * Data: desktop -> Tauri code_graph -> the read-only dashboard-code-graph CLI;
 * web -> the gate's dashboard_code_graph read. Both call
 * dashboard_code_graph.code_graph, so one shape. The whole index never ships.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { codeGraph, type CodeGraphNode, type CodeGraphParams, type CodeGraphResult } from "./dashboardApi";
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

export type CodeGraphPageProps = { projectRoot: string | null };

const LEGEND = [
  { key: "file", label: "File" },
  { key: "symbol", label: "Symbol" },
  { key: "route", label: "Route" },
  { key: "test", label: "Test" },
] as const;

function codeColor(n: GNode): string {
  return kindColor(n.group);
}

function targetOf(n: GNode): { mode: CodeGraphParams["mode"]; target: string } | null {
  if (n.type === "file" && n.path) return { mode: "file", target: String(n.path) };
  if ((n.type === "symbol" || n.type === "route") && n.path && n.symbol) {
    return { mode: "symbol", target: `${n.path}#${n.symbol}` };
  }
  return null;
}

/** A count the server could not read is null: show "?", never 0. */
function num(v: number | null | undefined): string {
  return v === null || v === undefined ? "?" : String(v);
}

/** "12 dependencies", "? dependencies" (unreadable), "400+ dependents" (scan capped). */
export function neighbourCount(kind: string, value: number | null, lowerBound: string[]): string {
  if (value === null || value === undefined) return `? ${kind}`;
  return `${value}${lowerBound.includes(kind) ? "+" : ""} ${kind}`;
}

type Focus = { root: string | undefined; mode: CodeGraphParams["mode"]; target: string };

export function CodeGraphPage({ projectRoot }: CodeGraphPageProps) {
  const root = projectRoot ?? undefined;
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<CodeGraphNode[]>([]);
  const [searching, setSearching] = useState(false);
  const [modules, setModules] = useState<Array<{ name: string; files: number }>>([]);
  const [totals, setTotals] = useState<Record<string, number | null>>({});
  const [baseDegraded, setBaseDegraded] = useState<string[]>([]);
  const [searchDegraded, setSearchDegraded] = useState<string[]>([]);
  const [expandDegraded, setExpandDegraded] = useState<string[]>([]);
  const [showTests, setShowTests] = useState(false);
  const [moduleFilter, setModuleFilter] = useState("");
  const [focus, setFocus] = useState<Focus | null>(null);
  const [focusInfo, setFocusInfo] = useState<CodeGraphResult | null>(null);
  const [graph, setGraph] = useState<Graph>(EMPTY_GRAPH);
  const [anchorId, setAnchorId] = useState<string | null>(null);
  const [expandedHubs, setExpandedHubs] = useState<Set<string>>(new Set());
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [view, setView] = useState<ViewMode>("auto");
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const expandedRef = useRef<Set<string>>(new Set());
  // The label a picked result writes into the box must not search again.
  const pickedRef = useRef<string | null>(null);
  // Root generation (Argus G3): every answer is checked against the root it
  // was asked for; an answer for a previous project is dropped.
  const genRef = useRef(0);
  const rootRef = useRef(root);
  const ctxRef = useRef(0);

  const filters = useMemo(() => ({ tests: showTests, module: moduleFilter || undefined }), [showTests, moduleFilter]);

  // A project switch starts over: nothing root-bound survives it. Declared
  // first so it runs before the root's first-paint request below.
  useEffect(() => {
    genRef.current += 1;
    rootRef.current = root;
    expandedRef.current = new Set();
    pickedRef.current = null;
    setQuery("");
    setResults([]);
    setModules([]);
    setTotals({});
    setBaseDegraded([]);
    setSearchDegraded([]);
    setExpandDegraded([]);
    setModuleFilter("");
    setFocus(null);
    setFocusInfo(null);
    setGraph(EMPTY_GRAPH);
    setAnchorId(null);
    setExpandedHubs(new Set());
    setSelectedId(null);
    setError(null);
    // Busy flags belong to the root's generation too: a cancelled request's
    // finally never runs its reset, so the switch itself clears them.
    setLoading(false);
    setSearching(false);
  }, [root]);

  /** True while an answer asked at generation `gen` for `forRoot` is still current. */
  const current = useCallback((gen: number, forRoot: string | undefined) => gen === genRef.current && forRoot === rootRef.current, []);

  // Expansion context (Argus round 2): an expansion asked under other filters
  // or another focus is stale; this counter moves on any such change.
  useEffect(() => {
    ctxRef.current += 1;
    setExpandDegraded([]);
  }, [root, focus, filters]);

  // First paint: module list + index totals (an empty search returns them).
  useEffect(() => {
    const gen = genRef.current;
    codeGraph(root, { mode: "search" })
      .then((res) => {
        if (!current(gen, root)) return;
        setModules(res.modules ?? []);
        setTotals(res.counts ?? {});
        setBaseDegraded(res.degraded ?? []);
      })
      .catch((e) => current(gen, root) && setError(e instanceof Error ? e.message : String(e)));
  }, [root, current]);

  // Search (debounced): files + symbols, no graph yet. Its `degraded` belongs
  // to THIS query: cleared when the query changes, replaced by its answer.
  useEffect(() => {
    const q = query.trim();
    setSearchDegraded([]);
    if (q.length < 2 || q === pickedRef.current) {
      setResults([]);
      return;
    }
    let cancelled = false;
    const gen = genRef.current;
    const t = window.setTimeout(() => {
      setSearching(true);
      codeGraph(root, { mode: "search", q, ...filters })
        .then((res) => {
          if (cancelled || !current(gen, root)) return;
          setResults(res.results ?? []);
          setSearchDegraded(res.degraded ?? []);
        })
        .catch((e) => !cancelled && current(gen, root) && setError(e instanceof Error ? e.message : String(e)))
        .finally(() => !cancelled && setSearching(false));
    }, 300);
    return () => {
      cancelled = true;
      window.clearTimeout(t);
      setSearching(false); // a superseded search is no longer "searching"
    };
  }, [query, root, filters, current]);

  // A focus (file / symbol / module) replaces the graph; filters re-run it.
  useEffect(() => {
    // A focus picked under another root never runs against this one.
    if (!focus || focus.root !== root) return;
    let cancelled = false;
    const gen = genRef.current;
    setLoading(true);
    setError(null);
    codeGraph(root, { mode: focus.mode, target: focus.target, ...filters })
      .then((res) => {
        if (cancelled || !current(gen, root)) return;
        const g = capGraph({ nodes: (res.nodes ?? []) as GNode[], edges: res.edges ?? [] });
        expandedRef.current = new Set(res.focus ? [res.focus] : []);
        // The focus itself is never folded into a cluster.
        setExpandedHubs(new Set(res.focus ? [res.focus] : []));
        setAnchorId(null);
        setFocusInfo(res);
        setGraph(g);
        setSelectedId(res.focus || null);
        if (res.counts) setTotals(res.counts);
        if (res._detail) setError(res._detail);
      })
      .catch((e) => !cancelled && current(gen, root) && setError(e instanceof Error ? e.message : String(e)))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
      setLoading(false); // a superseded focus is no longer loading
    };
  }, [focus, root, filters, current]);

  const shown = useMemo(() => collapseHubLeaves(graph, HUB_THRESHOLD, expandedHubs), [graph, expandedHubs]);
  const byId = useMemo(() => new Map(shown.nodes.map((n) => [n.id, n])), [shown]);
  const selected = selectedId ? ((byId.get(selectedId) as CodeGraphNode | undefined) ?? null) : null;
  const degraded = useMemo(
    () => [...new Set([...baseDegraded, ...searchDegraded, ...(focusInfo?.degraded ?? []), ...expandDegraded])],
    [baseDegraded, searchDegraded, focusInfo, expandDegraded],
  );

  const expand = useCallback(
    async (node: GNode) => {
      const t = targetOf(node);
      if (!t || expandedRef.current.has(node.id)) return;
      expandedRef.current.add(node.id);
      const gen = genRef.current;
      const ctx = ctxRef.current;
      const forRoot = root;
      // Asked under these filters; dropped if root, focus or filters move on.
      const stale = () => !current(gen, forRoot) || ctx !== ctxRef.current;
      try {
        const res = await codeGraph(forRoot, { mode: t.mode, target: t.target, ...filters });
        if (stale()) return;
        const incoming: Graph = { nodes: (res.nodes ?? []) as GNode[], edges: res.edges ?? [] };
        setAnchorId(node.id);
        // A node the user expanded stays open (hub clustering is for the rest).
        setExpandedHubs((s) => new Set(s).add(node.id));
        setGraph((g) => mergeCapped(g, incoming, MAX_VISIBLE, [node.id, ...incoming.nodes.map((n) => n.id)]));
        if (res.degraded?.length) setExpandDegraded((d) => [...new Set([...d, ...(res.degraded ?? [])])]);
      } catch (e) {
        if (stale()) return;
        expandedRef.current.delete(node.id);
        setError(e instanceof Error ? e.message : String(e));
      }
    },
    [root, filters, current],
  );

  const choose = useCallback(
    (id: string | null) => {
      setSelectedId(id);
      if (!id) return;
      const node = byId.get(id);
      if (!node) return;
      if (node.type === "cluster" && node.parent) {
        setExpandedHubs((s) => new Set(s).add(String(node.parent)));
        return;
      }
      void expand(node);
    },
    [byId, expand],
  );

  const openResult = (r: CodeGraphNode) => {
    const t = targetOf(r as GNode);
    if (!t) return;
    setResults([]);
    pickedRef.current = r.label;
    setQuery(r.label);
    setFocus({ root, ...t });
  };

  const neighbours = useMemo(() => {
    if (!selectedId) return { incoming: [] as GNode[], outgoing: [] as GNode[] };
    const incoming: GNode[] = [];
    const outgoing: GNode[] = [];
    for (const e of shown.edges) {
      if (e.to === selectedId && byId.get(e.from)) incoming.push(byId.get(e.from) as GNode);
      if (e.from === selectedId && byId.get(e.to)) outgoing.push(byId.get(e.to) as GNode);
    }
    return { incoming, outgoing };
  }, [selectedId, shown, byId]);

  const panes = viewClasses(view);
  const inputCls =
    "w-full min-h-touch rounded-box border border-castle-line bg-black/30 px-2.5 text-sm text-slate-100 placeholder:text-castle-mute focus:border-castle-allow/50 focus:outline-none md:min-h-row";
  const isFocusFile = focusInfo?.mode === "file" && selectedId === focusInfo.focus;
  const nodeWord = (n: GNode) => (n.type === "file" ? "file" : n.type === "route" ? "route" : n.type === "more" ? "more" : "symbol");

  return (
    <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-y-auto md:flex-row md:overflow-hidden">
      <section aria-label="Code graph" className="flex min-w-0 shrink-0 flex-col md:min-h-0 md:flex-1 md:shrink">
        <div className="flex flex-col gap-2 border-b border-castle-line px-pad-2 py-pad-1">
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative min-w-0 flex-1 basis-48">
              <input
                type="search"
                aria-label="Search files and symbols"
                placeholder="Search a file or symbol…"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                className={inputCls}
              />
              {results.length ? (
                <ul
                  aria-label="Search results"
                  className="absolute left-0 right-0 top-full z-20 mt-1 max-h-[50vh] overflow-y-auto rounded-box border border-castle-line bg-castle-panel shadow-lg"
                >
                  {results.map((r) => (
                    <li key={r.id}>
                      <button
                        type="button"
                        onClick={() => openResult(r)}
                        className="flex min-h-touch w-full min-w-0 items-center gap-2 px-pad-2 text-left hover:bg-white/[0.04] md:min-h-row"
                      >
                        <span aria-hidden="true" className="h-2 w-2 shrink-0 rounded-full" style={{ background: codeColor(r as GNode) }} />
                        <span className="min-w-0 flex-1">
                          <span className="block truncate text-xs font-bold text-slate-100">{r.label}</span>
                          <span className="block truncate font-mono text-[10px] text-castle-mute">{r.detail ?? r.path}</span>
                        </span>
                        <Chip>{nodeWord(r as GNode)}</Chip>
                      </button>
                    </li>
                  ))}
                </ul>
              ) : null}
            </div>
            <select
              aria-label="Module"
              value={moduleFilter}
              onChange={(e) => setModuleFilter(e.target.value)}
              className={cx(inputCls.replace("w-full ", ""), "w-auto max-w-[14rem] shrink-0")}
            >
              <option value="">All modules</option>
              {modules.map((m) => (
                <option key={m.name} value={m.name}>
                  {m.name} ({m.files})
                </option>
              ))}
            </select>
            <ViewToggle mode={view} onChange={setView} />
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <label className="inline-flex min-h-touch cursor-pointer items-center gap-2 text-xs text-castle-mute md:min-h-0">
              <input type="checkbox" checked={!showTests} onChange={(e) => setShowTests(!e.target.checked)} className="accent-emerald-500" />
              Hide tests
            </label>
            {moduleFilter ? (
              <Button onClick={() => setFocus({ root, mode: "module", target: moduleFilter })}>Map module {moduleFilter}</Button>
            ) : null}
            <div role="group" aria-label="Node kinds" className="flex flex-wrap gap-1">
              {LEGEND.map((l) => (
                <LegendChip key={l.key} label={l.label} color={kindColor(l.key)} active={l.key !== "test" || showTests} />
              ))}
            </div>
          </div>
          <div className="text-[11px] text-castle-mute" data-testid="code-graph-counts">
            {shown.nodes.length} shown · index: {num(totals.files)} files ({num(totals.test_files)} tests) · {num(totals.symbols)}{" "}
            symbols · {num(totals.import_edges)} imports · {num(totals.references)} call sites
            {searching ? " · searching…" : ""}
          </div>
          {degraded.length ? (
            <div
              role="status"
              aria-label="Partial data"
              className="rounded-box border border-castle-warn/40 bg-castle-warn/10 px-2 py-1 text-[11px] text-castle-warn"
            >
              Partial data — could not read: {degraded.join(", ")}. Counts shown as ? are unknown, not zero.
            </div>
          ) : null}
        </div>

        <div className={cx("relative h-[65vh] min-h-[320px] md:h-auto md:min-h-0 md:flex-1", panes.graph)}>
          <GraphCanvas
            name="code"
            graph={shown}
            anchorId={anchorId}
            selectedId={selectedId}
            onSelect={choose}
            colorFor={codeColor}
            className="absolute inset-0"
          />
          {!focus ? (
            <div className="absolute inset-0 grid place-items-center p-pad-3 text-center text-xs leading-5 text-castle-mute">
              Search a file or symbol to see what it imports and what uses it, or pick a module and map it.
            </div>
          ) : null}
          {loading ? <div className="absolute left-3 top-3 text-[11px] uppercase tracking-widest text-castle-mute">Loading…</div> : null}
        </div>

        <ul aria-label="Code list" className={cx("divide-y divide-castle-line md:flex-1 md:overflow-y-auto", panes.list)}>
          {shown.nodes.map((n) => (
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
                <span aria-hidden="true" className="h-2 w-2 shrink-0 rounded-full" style={{ background: codeColor(n) }} />
                <span className="min-w-0 flex-1">
                  <span className="block truncate text-xs font-bold text-slate-100">{n.label}</span>
                  <span className="block truncate font-mono text-[10px] text-castle-mute">{String(n.path ?? "")}</span>
                </span>
                <Chip>{nodeWord(n)}</Chip>
              </button>
            </li>
          ))}
          {!shown.nodes.length ? (
            <li className="px-pad-2 py-pad-2 text-xs text-castle-mute">Search a file or symbol, or map a module.</li>
          ) : null}
        </ul>

        {error ? (
          <div role="alert" className="m-pad-2 rounded-box border border-castle-deny/40 bg-castle-deny/10 px-3 py-2 text-xs text-castle-deny">
            {error}
          </div>
        ) : null}
      </section>

      <aside
        aria-label="Code panel"
        className="flex w-full shrink-0 flex-col border-t border-castle-line bg-black/15 md:w-[320px] md:overflow-y-auto md:border-l md:border-t-0"
      >
        {selected ? (
          <div
            role="dialog"
            aria-label="Code detail"
            className="fixed inset-x-0 bottom-0 z-30 max-h-[70vh] shrink-0 overflow-y-auto border-t border-castle-line bg-castle-panel p-pad-2 md:static md:z-auto md:max-h-none md:border-t-0 md:bg-transparent"
          >
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0">
                <div className="break-words text-sm font-black text-slate-100">{selected.label}</div>
                <div className="mt-0.5 break-all font-mono text-[10px] text-castle-mute">
                  {selected.path ?? ""}
                  {selected.line ? `:${selected.line}` : ""}
                </div>
              </div>
              <Button variant="ghost" onClick={() => setSelectedId(null)} aria-label="Close detail">
                Close
              </Button>
            </div>
            <div className="mt-2 flex flex-wrap gap-1">
              <Chip tone="info">{nodeWord(selected as GNode)}</Chip>
              {selected.kind && selected.type !== "file" ? <Chip>{selected.kind}</Chip> : null}
              {selected.module ? <Chip>{selected.module}</Chip> : null}
              {selected.test ? <Chip tone="warn">test</Chip> : null}
            </div>
            {selected.type === "more" ? (
              <p className="mt-2 text-xs leading-5 text-castle-mute">
                {selected.lower_bound ? `At least ${selected.degree}` : selected.degree} more neighbours are not drawn (each
                expansion shows at most 20{selected.lower_bound ? "; the server's scan stopped at its cap, so the real count is higher" : ""}).
                Use the module filter or hide tests to narrow them.
              </p>
            ) : null}
            {focusInfo?.focus === selected.id && focusInfo.neighbours ? (
              <div className="mt-2 text-[11px] text-castle-mute" data-testid="code-neighbour-counts">
                {Object.entries(focusInfo.neighbours)
                  .map(([k, v]) => neighbourCount(k, v, focusInfo.lower_bound ?? []))
                  .join(" · ")}
                {focusInfo.same_name_definitions && focusInfo.same_name_definitions > 1
                  ? ` · callers matched by name: ${focusInfo.same_name_definitions} definitions share it`
                  : ""}
              </div>
            ) : null}
            {[
              { title: selected.type === "file" ? "Imported by" : "Called by", list: neighbours.incoming },
              { title: selected.type === "file" ? "Imports" : "Calls", list: neighbours.outgoing },
            ].map((block) =>
              block.list.length ? (
                <div key={block.title} className="mt-3">
                  <div className="text-[10px] font-black uppercase tracking-widest text-castle-allow">
                    {block.title} ({block.list.length})
                  </div>
                  <ul className="mt-1">
                    {block.list.map((n) => (
                      <li key={n.id}>
                        <button
                          type="button"
                          onClick={() => choose(n.id)}
                          className="flex min-h-touch w-full items-center gap-2 truncate px-1 text-left text-xs text-castle-mute hover:text-slate-200 md:min-h-row"
                        >
                          <span aria-hidden="true" className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: codeColor(n) }} />
                          <span className="truncate">{n.label}</span>
                        </button>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null,
            )}
            {isFocusFile && focusInfo?.outline?.length ? (
              <div className="mt-3">
                <div className="text-[10px] font-black uppercase tracking-widest text-castle-allow">
                  Symbols in this file ({focusInfo.outline.length})
                </div>
                <ul className="mt-1">
                  {focusInfo.outline.map((o) => (
                    <li key={`${o.symbol}:${o.line}`}>
                      <button
                        type="button"
                        onClick={() => setFocus({ root, mode: "symbol", target: `${selected.path}#${o.symbol}` })}
                        className="flex min-h-touch w-full items-center gap-2 truncate px-1 text-left text-xs text-castle-mute hover:text-slate-200 md:min-h-row"
                      >
                        <span className="font-mono text-[10px] text-castle-mute">{o.line}</span>
                        <span className="truncate">{o.symbol}</span>
                        <span className="ml-auto text-[10px] uppercase text-castle-mute">{o.kind}</span>
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            ) : null}
          </div>
        ) : (
          <p className="p-pad-2 text-xs leading-5 text-castle-mute">
            Click a node to expand it: a file shows what it imports and what imports it, a symbol shows its callers and
            callees. At most {MAX_VISIBLE} nodes stay on screen.
          </p>
        )}
      </aside>
    </div>
  );
}

export default CodeGraphPage;
