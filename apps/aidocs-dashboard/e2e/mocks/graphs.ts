// MOCK-ONLY graph data for the Playwright harness (dashboard-graphs). A
// deterministic stand-in for the two bounded graph reads, sized like this
// repo's real data: 400 memories with keyword-folded links, and a code index
// with a module of 140 files. It honours the same caps the real reads do
// (overview <= 150, a focus <= 20 + "+N more"), so the page's own cap is
// exercised by EXPANSIONS that bring in memories the overview did not show.

type Node = Record<string, unknown> & { id: string };
type Edge = { from: string; to: string; type: string; weight?: number };

const KINDS = ["invariant", "workflow-rule", "domain", "caveat", "rule", "preference", "infrastructure"];
const MEMORIES = 400;

function rand(seed: number) {
  let s = seed;
  return () => (s = (s * 16807) % 2147483647) / 2147483647;
}

const memory = (i: number) => ({
  id: `mem:mem/${String(i).padStart(3, "0")}.md`,
  label: `Memory ${String(i).padStart(3, "0")} ${KINDS[i % KINDS.length]}`,
  group: KINDS[i % KINDS.length],
  type: "memory",
  kind: KINDS[i % KINDS.length],
  path: `mem/${String(i).padStart(3, "0")}.md`,
  degree: Math.max(0, 40 - (i % 41)),
  updated_at: "2026-11-01",
  keywords: [`k${i % 13}`, `k${i % 17}`],
  keyword_count: 2,
});

// Each memory links to 3 pseudo-random others (a small-world-ish graph).
const LINKS: Array<[number, number]> = (() => {
  const r = rand(11);
  const out: Array<[number, number]> = [];
  for (let i = 0; i < MEMORIES; i++) {
    for (let k = 0; k < 3; k++) {
      const j = Math.floor(r() * MEMORIES);
      if (j !== i) out.push([Math.min(i, j), Math.max(i, j)]);
    }
  }
  return out;
})();

export function memoryGraph(args: Record<string, unknown> = {}) {
  const kinds = (args.kinds as string[] | undefined) ?? [];
  const q = String(args.q ?? "").toLowerCase();
  const focus = String(args.focus ?? "");
  const counts = { memories: MEMORIES, units: 156, keywords: 2359, edges: 3716 };
  const kindCounts = Object.fromEntries(KINDS.map((k) => [k, Math.ceil(MEMORIES / KINDS.length)]));
  if (focus) {
    const fi = Number(focus.replace(/\D/g, ""));
    const fid = memory(fi).id;
    // 20 neighbours from the far end (indices the overview never shows) + a remainder.
    const nbs = Array.from({ length: 20 }, (_, k) => memory((MEMORIES - 1 - ((fi * 7 + k * 13) % 240)) % MEMORIES));
    const nodes: Node[] = [memory(fi), ...nbs, { id: `more:${fid}`, label: "+17 more", group: "more", type: "more", degree: 17, parent: fid }];
    const edges: Edge[] = [...nbs.map((n) => ({ from: fid, to: n.id, type: "shared", weight: 2 })), { from: fid, to: `more:${fid}`, type: "more" }];
    return { ok: true, focus, nodes, edges, counts: { ...counts, shown: nodes.length, matching: 38 }, kinds: kindCounts, more: 17, truncated: true };
  }
  const matching = Array.from({ length: MEMORIES }, (_, i) => memory(i)).filter(
    (m) => (!kinds.length || kinds.includes(m.kind)) && (!q || m.label.toLowerCase().includes(q) || m.path.includes(q)),
  );
  matching.sort((a, b) => b.degree - a.degree || a.path.localeCompare(b.path));
  const limit = Math.min(150, Number(args.limit ?? 150));
  const shown = matching.slice(0, limit);
  const ids = new Set(shown.map((m) => m.id));
  const edges: Edge[] = LINKS.map(([a, b]) => ({ from: memory(a).id, to: memory(b).id, type: "shared", weight: 1 })).filter(
    (e) => ids.has(e.from) && ids.has(e.to),
  );
  return {
    ok: true,
    nodes: shown,
    edges,
    counts: { ...counts, shown: shown.length, matching: matching.length },
    kinds: kindCounts,
    truncated: matching.length > shown.length,
    more: matching.length - shown.length,
  };
}

export function memoryDetail(args: Record<string, unknown> = {}) {
  return { ok: true, path: args.path, title: String(args.path), kind: "invariant", content: `Body of ${String(args.path)}`, source: "mock", status: "active", updated_at: "2026-11-01" };
}

// ── code ──

const FILES = Array.from({ length: 140 }, (_, i) => `pkg/mod${String(i).padStart(3, "0")}.py`);
const fileNode = (p: string) => ({ id: `file:${p}`, label: p.split("/").pop(), type: "file", group: "file", path: p, module: "pkg", test: false });
const symNode = (p: string, s: string) => ({ id: `sym:${p}#${s}`, label: s, type: "symbol", group: "symbol", path: p, symbol: s, kind: "function", line: 3, module: "pkg", test: false });

const CODE_COUNTS = { files: 4651, test_files: 2324, symbols: 76061, import_edges: 25446, references: 942128, routes: 127 };

function neighbourhood(focus: Node, nbs: Node[], type: string, more: number) {
  const nodes: Node[] = [focus, ...nbs];
  const edges: Edge[] = nbs.map((n, k) => (k % 2 ? { from: focus.id, to: n.id, type } : { from: n.id, to: focus.id, type }));
  if (more > 0) {
    nodes.push({ id: `more:${focus.id}`, label: `+${more} more`, type: "more", group: "more", degree: more, parent: focus.id });
    edges.push({ from: focus.id, to: `more:${focus.id}`, type: "more" });
  }
  return { nodes, edges };
}

export function codeGraph(args: Record<string, unknown> = {}) {
  const mode = String(args.mode ?? "search");
  const target = String(args.target ?? "");
  const base = { ok: true, mode, modules: [{ name: "pkg", files: 140 }, { name: "web", files: 12 }], counts: CODE_COUNTS, results: [] as Node[] };
  if (mode === "search") {
    const q = String(args.q ?? "").toLowerCase();
    if (!q) return { ...base, nodes: [], edges: [] };
    const files = FILES.filter((p) => p.includes(q)).slice(0, 10).map((p) => ({ ...fileNode(p), detail: p }));
    const syms = FILES.slice(0, 5).map((p, i) => ({ ...symNode(p, `${q}_fn${i}`), detail: `${p}:3` }));
    return { ...base, nodes: [], edges: [], results: [...files, ...syms] };
  }
  if (mode === "file" && target === "pkg/mod013.py") {
    // A hub whose importers overflow the server's scan, with a failed dependency read.
    const nbs = Array.from({ length: 20 }, (_, k) => fileNode(FILES[(20 + k) % FILES.length]));
    const hood = neighbourhood(fileNode(target), nbs, "import", 380);
    hood.nodes = hood.nodes.map((n) => (n.type === "more" ? { ...n, label: "+380+ more", lower_bound: true } : n));
    return { ...base, focus: `file:${target}`, ...hood, more: 380, truncated: true,
      neighbours: { dependencies: null, dependents: 400 }, lower_bound: ["dependents"], degraded: ["dependencies"],
      counts: { ...CODE_COUNTS, references: null } };
  }
  if (mode === "file") {
    const i = Math.max(0, FILES.indexOf(target));
    const nbs = Array.from({ length: 20 }, (_, k) => fileNode(FILES[(i + 1 + k * 3) % FILES.length]));
    return { ...base, focus: `file:${target}`, ...neighbourhood(fileNode(target), nbs, "import", 9), more: 9, truncated: true,
      neighbours: { dependencies: 12, dependents: 17 }, outline: [{ symbol: "run", kind: "function", line: 3 }] };
  }
  if (mode === "symbol") {
    const [p, s] = target.split("#");
    const nbs = Array.from({ length: 20 }, (_, k) => symNode(FILES[(k * 5) % FILES.length], `${s}_peer${k}`));
    return { ...base, focus: `sym:${target}`, ...neighbourhood(symNode(p, s), nbs, "call", 4), more: 4, truncated: true,
      neighbours: { callers: 14, callees: 10 }, same_name_definitions: 1 };
  }
  // module: 60 most-connected files and the imports between them
  const files = FILES.slice(0, 60);
  const r = rand(5);
  const edges: Edge[] = [];
  files.forEach((p, i) => {
    for (let k = 0; k < 2; k++) {
      const j = Math.floor(r() * files.length);
      if (j !== i) edges.push({ from: `file:${p}`, to: `file:${files[j]}`, type: "import" });
    }
  });
  return { ...base, focus: "", module: target, nodes: files.map(fileNode), edges, more: 80, truncated: true };
}
