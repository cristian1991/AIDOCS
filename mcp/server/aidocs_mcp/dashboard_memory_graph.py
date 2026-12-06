"""Bounded memory graph for the dashboard Memory page (dashboard-graphs).

The old page pulled EVERY memory, code unit and route keyword (about 2.6k
nodes on this repo, 90% of them keywords) and handed them to vis-network,
which then turned physics off for being "heavy" and left every node on its
initial circle. This module answers the same ``memory_kg_graph`` command with
a BOUNDED graph instead:

* overview (no ``focus``): memories only, filtered by ``kinds`` and ``q``,
  ranked by degree then recency, at most ``MAX_NODES``. Keywords are folded:
  two memories that share route keywords get ONE ``shared`` edge weighted by
  how many they share, and each memory keeps only its ``TOP_K`` strongest
  edges, so a common keyword never becomes a clique.
* focus (``focus`` = a memory path): that memory plus at most ``EXPAND_CAP``
  neighbours (memories sharing keywords first, then its anchored code units),
  and a ``more`` node carrying the remainder.

Keywords travel on each memory node (``keywords``, ``keyword_count``) for the
detail panel and search; they are never graph nodes.

ONE AUTHORITY (Argus G2): this is the only implementation. The web gate
reads it through outer_gate_dashboard_reads.memory_kg_graph, and the
desktop's Tauri ``memory_kg_graph`` command spawns the read-only
``dashboard-memory-graph`` CLI, which calls that same function. There is no
Rust twin to keep in step.

Pure and read-only: the caller owns the (read-only) connection.
"""

from __future__ import annotations

from typing import Any

MAX_NODES = 150
TOP_K = 4
EXPAND_CAP = 20
KEYWORDS_ON_NODE = 12

_KG_CONFIG_ALLOW = (
    ".aidocs/coding-standards",
    ".aidocs/global-instructions",
    ".aidocs/memory-system",
)


def is_config_memory(path: str, kind: str) -> bool:
    """Config-file rows stay out of the graph (palace .aidocs allow-list)."""
    if kind in ("config", "aidocs"):
        return not any((path or "").startswith(a) for a in _KG_CONFIG_ALLOW)
    return (path or "").endswith(".toml")


def parse_params(args: dict | None) -> dict[str, Any]:
    """Normalise the caller's ``limit``/``kinds``/``q``/``focus``."""
    a = args or {}
    try:
        limit = int(a.get("limit") or MAX_NODES)
    except (TypeError, ValueError):
        limit = MAX_NODES
    limit = max(1, min(MAX_NODES, limit))
    raw_kinds = a.get("kinds") or []
    if isinstance(raw_kinds, str):
        raw_kinds = [k for k in raw_kinds.split(",")]
    kinds = sorted({str(k).strip() for k in raw_kinds if str(k).strip()})
    return {
        "limit": limit,
        "kinds": kinds,
        "q": str(a.get("q") or "").strip().lower(),
        "focus": str(a.get("focus") or "").strip(),
    }


def _load(conn) -> tuple[list[dict], dict[str, set[str]], dict[str, list[tuple[str, str, str]]], int]:
    memories: list[dict] = []
    known: set[str] = set()
    for r in conn.execute(
        "SELECT path, kind, COALESCE(title,''), COALESCE(updated_at,'') FROM memory_index "
        "WHERE (superseded_by IS NULL OR superseded_by='') "
        "AND COALESCE(status,'active')='active'"
    ):
        path, kind = str(r[0]), str(r[1] or "other")
        if is_config_memory(path, kind) or path in known:
            continue
        known.add(path)
        memories.append({
            "path": path,
            "kind": kind,
            "title": str(r[2] or ""),
            "updated_at": str(r[3] or ""),
        })
    mem_kws: dict[str, set[str]] = {}
    for r in conn.execute(
        "SELECT r.target_path, k.keyword FROM memory_route_keywords k "
        "JOIN memory_routes r ON r.route_id = k.route_id"
    ):
        mem, kw = str(r[0] or ""), str(r[1] or "").strip().lower()
        if kw and mem in known:
            mem_kws.setdefault(mem, set()).add(kw)
    # units[mem] = [(uid, label, file)], one entry per distinct unit.
    units: dict[str, list[tuple[str, str, str]]] = {}
    raw_anchor_edges = 0
    seen_unit: set[tuple[str, str]] = set()
    for r in conn.execute(
        "SELECT COALESCE(drawer_id,''), COALESCE(symbol_name,''), COALESCE(file_path,'') "
        "FROM memory_symbol_anchors"
    ):
        did, sym, fp = str(r[0]), str(r[1]), str(r[2])
        if not did.startswith("memdrawer:"):
            continue
        mem = did[len("memdrawer:"):]
        if mem not in known:
            continue
        key = sym if sym and sym != "<file>" else fp
        if not key:
            continue
        raw_anchor_edges += 1
        uid = f"unit:{key}|{fp}"
        if (mem, uid) in seen_unit:
            continue
        seen_unit.add((mem, uid))
        label = sym if sym and sym != "<file>" else fp.rsplit("/", 1)[-1]
        units.setdefault(mem, []).append((uid, label, fp))
    return memories, mem_kws, units, raw_anchor_edges


def _weights(mem_kws: dict[str, set[str]]) -> dict[str, dict[str, int]]:
    members: dict[str, list[str]] = {}
    for mem, kws in mem_kws.items():
        for kw in kws:
            members.setdefault(kw, []).append(mem)
    w: dict[str, dict[str, int]] = {}
    for mems in members.values():
        if len(mems) < 2:
            continue
        ordered = sorted(mems)
        for i, a in enumerate(ordered):
            for b in ordered[i + 1:]:
                w.setdefault(a, {})[b] = w.setdefault(a, {}).get(b, 0) + 1
                w.setdefault(b, {})[a] = w.setdefault(b, {}).get(a, 0) + 1
    return w


def _ranked_neighbours(w: dict[str, dict[str, int]], mem: str) -> list[tuple[str, int]]:
    return sorted(w.get(mem, {}).items(), key=lambda item: (-item[1], item[0]))


def _memory_node(m: dict, degree: int, kws: set[str]) -> dict:
    title = m["title"] or m["path"].rsplit("/", 1)[-1]
    return {
        "id": f"mem:{m['path']}",
        "label": title,
        "group": m["kind"],
        "type": "memory",
        "path": m["path"],
        "kind": m["kind"],
        "degree": degree,
        "updated_at": m["updated_at"],
        "keywords": sorted(kws)[:KEYWORDS_ON_NODE],
        "keyword_count": len(kws),
    }


def shape_memory_graph(conn, params: dict | None = None) -> dict:
    """The bounded graph (see module docstring). ``conn`` is read-only."""
    p = parse_params(params)
    memories, mem_kws, units, raw_anchor_edges = _load(conn)
    w = _weights(mem_kws)
    degree = {m["path"]: len(w.get(m["path"], {})) + len(units.get(m["path"], [])) for m in memories}
    kinds_count: dict[str, int] = {}
    for m in memories:
        kinds_count[m["kind"]] = kinds_count.get(m["kind"], 0) + 1
    counts: dict[str, Any] = {
        "memories": len(memories),
        "units": len({u[0] for us in units.values() for u in us}),
        "keywords": len({k for ks in mem_kws.values() for k in ks}),
        "edges": sum(len(ks) for ks in mem_kws.values()) + raw_anchor_edges,
    }
    by_path = {m["path"]: m for m in memories}
    nodes: list[dict] = []
    edges: list[dict] = []
    out: dict[str, Any] = {"ok": True, "kinds": kinds_count, "truncated": False, "more": 0}

    if p["focus"]:
        focus = by_path.get(p["focus"])
        out["focus"] = p["focus"]
        if focus is None:
            counts.update({"shown": 0, "matching": 0})
            return {**out, "nodes": [], "edges": [], "counts": counts, "_detail": "memory not found"}
        fpath = focus["path"]
        fid = f"mem:{fpath}"
        nodes.append(_memory_node(focus, degree[fpath], mem_kws.get(fpath, set())))
        neighbours: list[tuple[str, Any]] = [("mem", nb) for nb in _ranked_neighbours(w, fpath)]
        neighbours += [("unit", u) for u in sorted(units.get(fpath, []), key=lambda u: (u[1], u[0]))]
        shown = neighbours[:EXPAND_CAP]
        for kind, item in shown:
            if kind == "mem":
                other, weight = item
                nodes.append(_memory_node(by_path[other], degree[other], mem_kws.get(other, set())))
                edges.append({"from": fid, "to": f"mem:{other}", "type": "shared", "weight": weight})
            else:
                uid, label, fp = item
                nodes.append({"id": uid, "label": label, "group": "unit", "type": "unit",
                              "file": fp, "degree": 1})
                edges.append({"from": fid, "to": uid, "type": "anchor", "weight": 1})
        more = len(neighbours) - len(shown)
        if more > 0:
            mid = f"more:{fid}"
            nodes.append({"id": mid, "label": f"+{more} more", "group": "more", "type": "more",
                          "degree": more, "parent": fid})
            edges.append({"from": fid, "to": mid, "type": "more", "weight": 1})
        out["more"] = more
        out["truncated"] = more > 0
        counts.update({"shown": len(nodes), "matching": len(neighbours) + 1})
        return {**out, "nodes": nodes, "edges": edges, "counts": counts}

    q = p["q"]
    kinds = set(p["kinds"])
    candidates = []
    for m in memories:
        if kinds and m["kind"] not in kinds:
            continue
        if q:
            hay = (m["path"] + " " + m["title"]).lower()
            if q not in hay and not any(q in kw for kw in mem_kws.get(m["path"], ())):
                continue
        candidates.append(m)
    # degree desc, then updated_at desc, then path asc (stable multi-pass).
    candidates.sort(key=lambda m: m["path"])
    candidates.sort(key=lambda m: m["updated_at"], reverse=True)
    candidates.sort(key=lambda m: degree[m["path"]], reverse=True)
    selected = candidates[: p["limit"]]
    chosen = {m["path"] for m in selected}
    for m in selected:
        nodes.append(_memory_node(m, degree[m["path"]], mem_kws.get(m["path"], set())))
    seen_pairs: set[tuple[str, str]] = set()
    for m in selected:
        kept = 0
        for other, weight in _ranked_neighbours(w, m["path"]):
            if kept >= TOP_K:
                break
            if other not in chosen:
                continue
            kept += 1
            pair = (m["path"], other) if m["path"] < other else (other, m["path"])
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            edges.append({"from": f"mem:{pair[0]}", "to": f"mem:{pair[1]}", "type": "shared",
                          "weight": weight})
    out["truncated"] = len(candidates) > len(selected)
    out["more"] = len(candidates) - len(selected)
    counts.update({"shown": len(nodes), "matching": len(candidates)})
    return {**out, "nodes": nodes, "edges": edges, "counts": counts}
