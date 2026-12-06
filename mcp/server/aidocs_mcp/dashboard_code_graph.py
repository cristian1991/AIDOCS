"""Bounded code-index graph for the dashboard Code Graph page (dashboard-graphs).

The code index (``.MEMORY/.index/aidocs.sqlite3``) already IS a graph: files
(``code_files``), symbols (``code_outlines``), import edges (``code_edges``)
and call sites with their enclosing symbol (``code_references``). ai_find's
traversal modes read exactly these tables. This module serves the dashboard a
BOUNDED view of that graph -- never the whole index:

* ``search``  -- files whose path matches ``q`` and symbols from the index's
  own symbol search (``CodeIndexStore.search_symbols``, ai_find mode=symbols).
* ``file``    -- one file plus its direct dependencies (ai_find
  mode=dependencies: ``CodeIndexStore.get_dependencies`` resolved through
  ``_resolve_edge_to_paths``) and dependents (the reverse-dependency match the
  edit blast radius uses, ``semantic_enrichment._module_candidates``, then
  re-resolved forward so a leaf-name collision is not reported as a
  dependent). Carries the file's outline for the side panel.
* ``symbol``  -- one symbol plus its callers (``code_references`` rows whose
  token is its name, grouped by enclosing symbol) and callees (the call rows
  inside it, resolved to a definition in the same file, a file it imports,
  or a unique definition).
* ``module``  -- the most-connected files of one module and the imports
  between them.

Every neighbourhood is capped (``EXPAND_CAP``) with a ``more`` node carrying
the remainder; every response is capped at ``MAX_NODES``. Tests are hidden
unless ``tests`` is true; ``module`` narrows neighbours to one module.

DATA TRUTH (Argus G1). A read that FAILED is never reported as an empty one:
the part that failed is named in ``degraded`` and its count is ``None``
(unknown), never 0. A scan that hit its cap (``DEPENDENT_SCAN_CAP`` importer
rows, ``CALLER_SCAN_CAP`` call sites) is named in ``lower_bound``, and the
``more`` node carries ``lower_bound`` too, so the page says "400+", never 400.
A failure of the core tables (``code_files``, ``code_outlines``) refuses the
whole read (``ok: false``).

ONE implementation for both shells: the gate read
(outer_gate_dashboard_reads.code_graph) and the desktop CLI
(``dashboard-code-graph``, spawned by the Tauri ``code_graph`` command) both
call :func:`code_graph`, so the two responses cannot drift.

Read-only: SQL goes through a ``mode=ro`` connection; the store helpers it
reuses only read.
"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Any

MAX_NODES = 150
EXPAND_CAP = 20
SEARCH_LIMIT = 30
OUTLINE_LIMIT = 80
# Upstream scan caps. Hitting one makes the count a LOWER BOUND (reported).
DEPENDENT_SCAN_CAP = 400
CALLER_SCAN_CAP = 2000
SYMBOL_KINDS = ("function", "method", "class", "component", "route")
_EDGE_KINDS = ("import", "require", "dynamic_import", "using", "semantic_ref")


# ── params ───────────────────────────────────────────────────────────────────


def parse_params(args: dict | None) -> dict[str, Any]:
    a = args or {}
    mode = str(a.get("mode") or "search").strip().lower()
    if mode not in ("search", "file", "symbol", "module"):
        mode = "search"
    try:
        limit = int(a.get("limit") or (60 if mode == "module" else MAX_NODES))
    except (TypeError, ValueError):
        limit = MAX_NODES
    tests = a.get("tests")
    if isinstance(tests, str):
        tests = tests.strip().lower() in ("1", "true", "yes", "on")
    return {
        "mode": mode,
        "target": str(a.get("target") or "").strip(),
        "q": str(a.get("q") or "").strip(),
        "tests": bool(tests),
        "module": str(a.get("module") or "").strip(),
        "limit": max(1, min(MAX_NODES, limit)),
    }


# ── index access ─────────────────────────────────────────────────────────────


class _Index:
    """One read-only view of the index for the duration of a call."""

    def __init__(self, root: Path, conn) -> None:
        self.root = root
        self.conn = conn
        self.files: dict[str, dict[str, Any]] = {}
        # Parts of this answer that could not be read (never silently empty).
        self.degraded: list[str] = []
        # A test is the index's own role, or the shared test-path predicate
        # (the role is only stamped when the project's role pass ran).
        from .blast_envelope import _is_test_path

        for r in conn.execute("SELECT path, language, role, module, line_count FROM code_files"):
            path = str(r[0])
            self.files[path] = {
                "language": str(r[1] or ""),
                "test": str(r[2] or "") == "test" or _is_test_path(path),
                "module": str(r[3] or ""),
                "lines": int(r[4] or 0),
            }
        self._suffix: dict[str, list[str]] | None = None
        self._store = None

    def degrade(self, part: str) -> None:
        if part not in self.degraded:
            self.degraded.append(part)

    # The SAME store helpers ai_find dependencies uses. Constructed lazily so a
    # search never pays for them.
    @property
    def store(self):
        if self._store is None:
            from .code_index_store import CodeIndexStore

            self._store = CodeIndexStore()
        return self._store

    def is_test(self, path: str) -> bool:
        meta = self.files.get(path)
        return bool(meta and meta["test"])

    def module_of(self, path: str) -> str:
        meta = self.files.get(path)
        return meta["module"] if meta else ""

    # -- resolution -----------------------------------------------------------

    def _suffix_map(self) -> dict[str, list[str]]:
        if self._suffix is None:
            sm: dict[str, list[str]] = {}
            for path in self.files:
                if not path.endswith(".py"):
                    continue
                stem = path[:-3]
                if stem.endswith("/__init__"):
                    stem = stem[: -len("/__init__")]
                parts = stem.split("/")
                for i in range(len(parts)):
                    sm.setdefault("/".join(parts[i:]), []).append(path)
            self._suffix = sm
        return self._suffix

    def _closest(self, source: str, candidates: list[str]) -> list[str]:
        if len(candidates) <= 1:
            return candidates

        def shared(p: str) -> int:
            return len(os.path.commonprefix([source, p]))

        return [max(candidates, key=lambda p: (shared(p), -len(p)))]

    def _norm(self, parts: list[str]) -> str | None:
        out: list[str] = []
        for part in parts:
            if part in ("", "."):
                continue
            if part == "..":
                if not out:
                    return None
                out.pop()
            else:
                out.append(part)
        return "/".join(out)

    def resolve(self, source: str, target: str, kind: str) -> list[str]:
        """Index-first resolution (no filesystem), then the store's resolver."""
        found: list[str] = []
        if source.endswith(".py") and kind == "import":
            if target.startswith("."):
                dots = len(target) - len(target.lstrip("."))
                rest = target[dots:]
                if rest:
                    base = source.split("/")[:-1]
                    if dots > 1:
                        base = base[: len(base) - (dots - 1)] if len(base) >= dots - 1 else []
                    stem = "/".join(base + rest.split("."))
                    for cand in (stem + ".py", stem + "/__init__.py"):
                        if cand in self.files:
                            found.append(cand)
                            break
            elif "/" not in target:
                found = self._closest(source, self._suffix_map().get(target.replace(".", "/"), []))
        elif target.startswith("."):
            base = self._norm(source.split("/")[:-1] + target.split("/"))
            if base is not None:
                for ext in ("", ".ts", ".tsx", ".js", ".jsx", ".mjs", "/index.ts", "/index.tsx", "/index.js"):
                    if base + ext in self.files:
                        found.append(base + ext)
                        break
        if not found and (target.startswith(".") or kind == "using"):
            try:
                found = [
                    p
                    for p in self.store._resolve_edge_to_paths(self.root, source, target, kind, limit=5)
                    if p in self.files
                ]
            except Exception:  # noqa: BLE001 — named, not hidden: the answer is partial
                self.degrade("resolution")
                found = []
        return [p for p in found if p != source]

    def dependencies(self, path: str) -> list[tuple[str, str]] | None:
        """[(resolved_path, edge_kind)] via the ai_find dependencies read, or
        None when that read failed (reported in ``degraded``)."""
        try:
            raw = self.store.get_dependencies(self.root, path)
        except Exception:  # noqa: BLE001 — reported as degraded, never as "no deps"
            self.degrade("dependencies")
            return None
        out: dict[str, str] = {}
        for edge in raw:
            target, kind = str(edge.get("target") or ""), str(edge.get("kind") or "")
            if not target or target.strip(".") == "":
                continue
            for resolved in self.resolve(path, target, kind):
                out.setdefault(resolved, kind)
        return sorted(out.items())

    def dependents(self, path: str) -> tuple[list[tuple[str, str]] | None, bool]:
        """([(source_path, edge_kind)] that import ``path``, verified forward;
        truncated). None when the read failed. ``truncated`` means the
        candidate scan hit DEPENDENT_SCAN_CAP, so the list is a lower bound."""
        from .semantic_enrichment import _module_candidates

        candidates, leaf = _module_candidates(path)
        marks = ",".join("?" for _ in candidates)
        kinds = ",".join("?" for _ in _EDGE_KINDS)
        try:
            rows = self.conn.execute(
                f"SELECT DISTINCT source_path, target, kind FROM code_edges WHERE kind IN ({kinds}) "
                f"AND (target IN ({marks}) OR target LIKE ? OR target LIKE ?) LIMIT ?",
                (*_EDGE_KINDS, *candidates, f"%.{leaf}", f"%/{leaf}", DEPENDENT_SCAN_CAP + 1),
            ).fetchall()
        except sqlite3.Error:
            self.degrade("dependents")
            return None, False
        truncated = len(rows) > DEPENDENT_SCAN_CAP
        out: dict[str, str] = {}
        for r in rows[:DEPENDENT_SCAN_CAP]:
            src, target, kind = str(r[0]), str(r[1]), str(r[2])
            if src == path or src in out or src not in self.files:
                continue
            if path in self.resolve(src, target, kind):
                out[src] = kind
        return sorted(out.items()), truncated

    # -- symbols --------------------------------------------------------------

    def outline(self, path: str) -> list[dict[str, Any]]:
        kinds = ",".join("?" for _ in SYMBOL_KINDS)
        rows = self.conn.execute(
            f"SELECT symbol, kind, line_number, COALESCE(container,'') FROM code_outlines "
            f"WHERE path = ? AND kind IN ({kinds}) ORDER BY line_number LIMIT ?",
            (path, *SYMBOL_KINDS, OUTLINE_LIMIT),
        ).fetchall()
        return [
            {"symbol": _qual(str(r[3]), str(r[0])), "kind": str(r[1]), "line": int(r[2] or 0)}
            for r in rows
        ]

    def find_symbol(self, path: str, qual: str) -> dict[str, Any] | None:
        container, _, name = qual.rpartition(".")
        row = self.conn.execute(
            "SELECT symbol, kind, line_number, COALESCE(container,'') FROM code_outlines "
            "WHERE path = ? AND symbol = ? AND COALESCE(container,'') = ? ORDER BY line_number LIMIT 1",
            (path, name, container),
        ).fetchone()
        if row is None and container:
            row = self.conn.execute(
                "SELECT symbol, kind, line_number, COALESCE(container,'') FROM code_outlines "
                "WHERE path = ? AND symbol = ? ORDER BY line_number LIMIT 1",
                (path, name),
            ).fetchone()
        if row is None:
            return None
        return {"path": path, "qual": _qual(str(row[3]), str(row[0])), "kind": str(row[1]),
                "line": int(row[2] or 0)}

    def definitions(self, names: list[str]) -> dict[str, list[dict[str, Any]]]:
        out: dict[str, list[dict[str, Any]]] = {}
        if not names:
            return out
        kinds = ",".join("?" for _ in SYMBOL_KINDS)
        for i in range(0, len(names), 400):
            chunk = names[i : i + 400]
            marks = ",".join("?" for _ in chunk)
            for r in self.conn.execute(
                f"SELECT path, symbol, kind, line_number, COALESCE(container,'') FROM code_outlines "
                f"WHERE symbol IN ({marks}) AND kind IN ({kinds})",
                (*chunk, *SYMBOL_KINDS),
            ):
                out.setdefault(str(r[1]), []).append({
                    "path": str(r[0]), "qual": _qual(str(r[4]), str(r[1])), "kind": str(r[2]),
                    "line": int(r[3] or 0),
                })
        return out

    def callers(self, path: str, qual: str) -> tuple[list[tuple[str, str]] | None, bool]:
        """([(path, enclosing)] calling ``qual``'s name; truncated). None when
        the read failed. ``truncated`` = the scan hit CALLER_SCAN_CAP."""
        name = qual.rpartition(".")[2]
        try:
            rows = self.conn.execute(
                "SELECT DISTINCT path, COALESCE(enclosing,'') FROM code_references "
                "WHERE kind IN ('call','attr_call') AND token = ? LIMIT ?",
                (name, CALLER_SCAN_CAP + 1),
            ).fetchall()
        except sqlite3.Error:
            self.degrade("callers")
            return None, False
        truncated = len(rows) > CALLER_SCAN_CAP
        out = []
        for r in rows[:CALLER_SCAN_CAP]:
            src, enclosing = str(r[0]), str(r[1])
            if src not in self.files or (src == path and enclosing == qual):
                continue
            out.append((src, enclosing))
        return sorted(set(out)), truncated

    def callees(self, path: str, qual: str) -> list[dict[str, Any]] | None:
        try:
            rows = self.conn.execute(
                "SELECT token FROM code_references WHERE path = ? AND enclosing = ? AND kind = 'call' "
                "ORDER BY line_number",
                (path, qual),
            ).fetchall()
        except sqlite3.Error:
            self.degrade("callees")
            return None
        names: list[str] = []
        for r in rows:
            name = str(r[0]).rpartition(".")[2]
            if name and name not in names:
                names.append(name)
        defs = self.definitions(names)
        imported: set[str] | None = None
        out: list[dict[str, Any]] = []
        for name in names:
            options = [d for d in defs.get(name, []) if not (d["path"] == path and d["qual"] == qual)]
            if not options:
                continue
            same = [d for d in options if d["path"] == path]
            pick = same[0] if same else None
            if pick is None:
                if imported is None:
                    imported = {p for p, _ in (self.dependencies(path) or [])}
                via = [d for d in options if d["path"] in imported]
                if via:
                    pick = via[0]
                elif len(options) == 1:
                    pick = options[0]
            if pick is not None:
                out.append(pick)
        return out


def _qual(container: str, symbol: str) -> str:
    return f"{container}.{symbol}" if container else symbol


# ── node builders ────────────────────────────────────────────────────────────


def _file_node(ix: _Index, path: str) -> dict[str, Any]:
    test = ix.is_test(path)
    return {
        "id": f"file:{path}",
        "label": path.rsplit("/", 1)[-1],
        "type": "file",
        "group": "test" if test else "file",
        "path": path,
        "module": ix.module_of(path),
        "test": test,
    }


def _symbol_node(ix: _Index, path: str, qual: str, kind: str = "", line: int = 0) -> dict[str, Any]:
    test = ix.is_test(path)
    is_route = kind == "route"
    return {
        "id": f"sym:{path}#{qual}",
        "label": qual,
        "type": "route" if is_route else "symbol",
        "group": "test" if test else ("route" if is_route else "symbol"),
        "path": path,
        "symbol": qual,
        "kind": kind or "symbol",
        "line": line,
        "module": ix.module_of(path),
        "test": test,
    }


def _keep(ix: _Index, p: dict[str, Any], path: str) -> bool:
    if not p["tests"] and ix.is_test(path):
        return False
    if p["module"] and ix.module_of(path) != p["module"]:
        return False
    return True


def _fair_take(a: list, b: list, cap: int) -> tuple[list, list]:
    """Up to ``cap`` items, half from each list, the slack refilled from either."""
    half = cap // 2
    ta, tb = a[:half], b[:half]
    room = cap - len(ta) - len(tb)
    if room > 0:
        extra_a = a[len(ta) : len(ta) + room]
        ta = ta + extra_a
        room -= len(extra_a)
    if room > 0:
        tb = tb + b[len(tb) : len(tb) + room]
    return ta, tb


def _more(focus_id: str, count: int, lower_bound: bool) -> tuple[dict[str, Any], dict[str, Any]]:
    mid = f"more:{focus_id}"
    return (
        {"id": mid, "label": f"+{count}{'+' if lower_bound else ''} more", "type": "more", "group": "more",
         "degree": count, "parent": focus_id, "lower_bound": lower_bound},
        {"from": focus_id, "to": mid, "type": "more"},
    )


# ── totals (cached per index mtime) ──────────────────────────────────────────

_TOTALS_CACHE: dict[str, tuple[int, dict[str, int | None]]] = {}


def _totals(db: Path, conn, ix: _Index) -> dict[str, int | None]:
    """Index totals. A count that cannot be read is None (unknown) and named
    in ``degraded`` as ``count:<key>`` -- never a confident 0."""
    try:
        stamp = db.stat().st_mtime_ns
    except OSError:
        stamp = 0
    cached = _TOTALS_CACHE.get(str(db))
    if cached and cached[0] == stamp:
        totals = dict(cached[1])
    else:
        totals = {}
        for key, sql in (
            ("files", "SELECT count(*) FROM code_files"),
            ("test_files", "SELECT count(*) FROM code_files WHERE role = 'test'"),
            ("symbols", "SELECT count(*) FROM code_outlines"),
            ("import_edges", "SELECT count(*) FROM code_edges"),
            ("references", "SELECT count(*) FROM code_references"),
            ("routes", "SELECT count(*) FROM code_outlines WHERE kind = 'route'"),
        ):
            try:
                totals[key] = int(conn.execute(sql).fetchone()[0])
            except sqlite3.Error:
                totals[key] = None
        _TOTALS_CACHE[str(db)] = (stamp, dict(totals))
    for key, value in totals.items():
        if value is None:
            ix.degrade(f"count:{key}")
    return totals


def _modules(ix: _Index) -> list[dict[str, Any]]:
    counts: dict[str, int] = {}
    for meta in ix.files.values():
        if meta["module"]:
            counts[meta["module"]] = counts.get(meta["module"], 0) + 1
    return [{"name": n, "files": c} for n, c in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))]


# ── modes ────────────────────────────────────────────────────────────────────


def _search(ix: _Index, p: dict[str, Any]) -> dict[str, Any]:
    q = p["q"] or p["target"]
    results: list[dict[str, Any]] = []
    if q:
        ql = q.lower()
        files = [
            path
            for path in ix.files
            if ql in path.lower() and _keep(ix, p, path)
        ]
        files.sort(key=lambda s: (ql not in s.rsplit("/", 1)[-1].lower(), len(s), s))
        for path in files[:15]:
            results.append({**_file_node(ix, path), "detail": path})
        try:
            hits = ix.store.search_symbols(ix.root, q, limit=SEARCH_LIMIT * 2)
        except Exception:  # noqa: BLE001 — named: the file hits still answer
            ix.degrade("symbol_search")
            hits = []
        seen: set[str] = set()
        for h in hits:
            path = str(h.get("path") or "")
            kind = str(h.get("kind") or "")
            if path not in ix.files or kind not in SYMBOL_KINDS or not _keep(ix, p, path):
                continue
            qual = _qual(str(h.get("container") or ""), str(h.get("symbol") or ""))
            node = _symbol_node(ix, path, qual, kind, int(h.get("line_number") or 0))
            if node["id"] in seen:
                continue
            seen.add(node["id"])
            results.append({**node, "detail": f"{path}:{node['line']}"})
            if len(seen) >= SEARCH_LIMIT:
                break
    return {"ok": True, "mode": "search", "q": q, "results": results, "nodes": [], "edges": []}


def _file(ix: _Index, p: dict[str, Any]) -> dict[str, Any]:
    path = p["target"]
    if path not in ix.files:
        return {"ok": True, "mode": "file", "nodes": [], "edges": [], "_detail": "file not indexed"}
    focus = _file_node(ix, path)
    raw_deps = ix.dependencies(path)
    raw_users, users_truncated = ix.dependents(path)
    deps = [(d, k) for d, k in (raw_deps or []) if _keep(ix, p, d)]
    users = [(s, k) for s, k in (raw_users or []) if _keep(ix, p, s)]
    take_deps, take_users = _fair_take(deps, users, EXPAND_CAP)
    nodes = [focus]
    edges = []
    for dep, kind in take_deps:
        nodes.append(_file_node(ix, dep))
        edges.append({"from": focus["id"], "to": f"file:{dep}", "type": "import", "kind": kind})
    for src, kind in take_users:
        if any(n["id"] == f"file:{src}" for n in nodes):
            edges.append({"from": f"file:{src}", "to": focus["id"], "type": "import", "kind": kind})
            continue
        nodes.append(_file_node(ix, src))
        edges.append({"from": f"file:{src}", "to": focus["id"], "type": "import", "kind": kind})
    lower = ["dependents"] if users_truncated else []
    more = len(deps) + len(users) - len(take_deps) - len(take_users)
    if more > 0 or lower:
        n, e = _more(focus["id"], max(more, 0), bool(lower))
        nodes.append(n)
        edges.append(e)
    return {
        "ok": True, "mode": "file", "focus": focus["id"], "nodes": nodes, "edges": edges,
        "more": max(more, 0), "truncated": more > 0 or bool(lower), "lower_bound": lower,
        "neighbours": {
            "dependencies": None if raw_deps is None else len(deps),
            "dependents": None if raw_users is None else len(users),
        },
        "outline": ix.outline(path),
    }


def _symbol(ix: _Index, p: dict[str, Any]) -> dict[str, Any]:
    path, _, qual = p["target"].partition("#")
    sym = ix.find_symbol(path, qual) if path in ix.files and qual else None
    if sym is None:
        return {"ok": True, "mode": "symbol", "nodes": [], "edges": [], "_detail": "symbol not indexed"}
    focus = _symbol_node(ix, path, sym["qual"], sym["kind"], sym["line"])
    raw_callers, callers_truncated = ix.callers(path, sym["qual"])
    raw_callees = ix.callees(path, sym["qual"])
    callers = [(src, enc) for src, enc in (raw_callers or []) if _keep(ix, p, src)]
    callees = [d for d in (raw_callees or []) if _keep(ix, p, d["path"])]
    take_callers, take_callees = _fair_take(callers, callees, EXPAND_CAP)
    nodes = [focus]
    edges = []
    ids = {focus["id"]}
    for src, enclosing in take_callers:
        if enclosing:
            found = ix.find_symbol(src, enclosing)
            node = _symbol_node(ix, src, found["qual"] if found else enclosing,
                                found["kind"] if found else "function", found["line"] if found else 0)
        else:
            node = _file_node(ix, src)
        if node["id"] not in ids:
            ids.add(node["id"])
            nodes.append(node)
        edges.append({"from": node["id"], "to": focus["id"], "type": "call"})
    for d in take_callees:
        node = _symbol_node(ix, d["path"], d["qual"], d["kind"], d["line"])
        if node["id"] not in ids:
            ids.add(node["id"])
            nodes.append(node)
        edges.append({"from": focus["id"], "to": node["id"], "type": "call"})
    lower = ["callers"] if callers_truncated else []
    more = len(callers) + len(callees) - len(take_callers) - len(take_callees)
    if more > 0 or lower:
        n, e = _more(focus["id"], max(more, 0), bool(lower))
        nodes.append(n)
        edges.append(e)
    name = sym["qual"].rpartition(".")[2]
    same_name = len(ix.definitions([name]).get(name, []))
    return {
        "ok": True, "mode": "symbol", "focus": focus["id"], "nodes": nodes, "edges": edges,
        "more": max(more, 0), "truncated": more > 0 or bool(lower), "lower_bound": lower,
        "neighbours": {
            "callers": None if raw_callers is None else len(callers),
            "callees": None if raw_callees is None else len(callees),
        },
        # Callers are matched by NAME (the index records call tokens, not
        # resolved targets); this says how many definitions share it.
        "same_name_definitions": same_name,
    }


def _module(ix: _Index, p: dict[str, Any]) -> dict[str, Any]:
    name = p["target"] or p["module"]
    members = [
        path for path, meta in ix.files.items()
        if meta["module"] == name and (p["tests"] or not meta["test"])
    ]
    if not members:
        return {"ok": True, "mode": "module", "nodes": [], "edges": [], "_detail": "module not indexed"}
    member_set = set(members)
    counts: dict[str, int] = {}
    try:
        for r in ix.conn.execute("SELECT source_path, count(*) FROM code_edges GROUP BY source_path"):
            if str(r[0]) in member_set:
                counts[str(r[0])] = int(r[1])
    except sqlite3.Error:
        ix.degrade("module_ranking")
    ranked = sorted(members, key=lambda s: (-counts.get(s, 0), s))
    chosen = ranked[: p["limit"]]
    chosen_set = set(chosen)
    nodes = [_file_node(ix, path) for path in chosen]
    edges = []
    for path in chosen:
        for dep, kind in ix.dependencies(path) or []:
            if dep in chosen_set:
                edges.append({"from": f"file:{path}", "to": f"file:{dep}", "type": "import", "kind": kind})
    return {
        "ok": True, "mode": "module", "focus": "", "module": name, "nodes": nodes, "edges": edges,
        "more": len(ranked) - len(chosen), "truncated": len(ranked) > len(chosen), "lower_bound": [],
    }


def code_graph(project_root, params: dict | None = None) -> dict:
    """Bounded code graph for one call. Fails closed: no index -> empty with
    a reason; a core-table failure -> ``ok: false``; a partial failure ->
    ``degraded`` names it."""
    p = parse_params(params)
    root = Path(project_root)
    db = root / ".MEMORY" / ".index" / "aidocs.sqlite3"
    empty = {"ok": True, "mode": p["mode"], "nodes": [], "edges": [], "results": [],
             "modules": [], "counts": {}, "degraded": [], "lower_bound": []}
    if not db.is_file():
        return {**empty, "_detail": "no code index"}
    from .semantic_enrichment import _connect_ro

    conn = _connect_ro(root)
    if conn is None:
        return {**empty, "_detail": "no code index"}
    try:
        ix = _Index(root, conn)
        handler = {"search": _search, "file": _file, "symbol": _symbol, "module": _module}[p["mode"]]
        out = handler(ix, p)
        # Hard cap, whatever the mode produced.
        if len(out.get("nodes") or []) > MAX_NODES:
            keep = out["nodes"][:MAX_NODES]
            ids = {n["id"] for n in keep}
            out["nodes"] = keep
            out["edges"] = [e for e in out["edges"] if e["from"] in ids and e["to"] in ids]
            out["truncated"] = True
        out.setdefault("results", [])
        out.setdefault("lower_bound", [])
        out["modules"] = _modules(ix)
        out["counts"] = {**_totals(db, conn, ix), "shown": len(out.get("nodes") or [])}
        out["degraded"] = list(ix.degraded)
        out["filters"] = {"tests": p["tests"], "module": p["module"]}
        return out
    except Exception as e:  # noqa: BLE001 — a core-table failure refuses the read
        return {**empty, "ok": False, "_detail": str(e)[:200]}
    finally:
        conn.close()
