"""Read-only graph reads shared by the desktop CLI and the gate's dashboard seam.

The dashboard's Code Graph and Memory pages are served by two shells: the
desktop CLI (``dashboard-code-graph`` / ``dashboard-memory-graph``) and the
gate's dashboard read dispatch (``outer_gate_dashboard_reads``, which
re-exports these functions). Both must answer with ONE response shape, so the
implementation lives here, in a public module the CLI may import; the gate
module only delegates. Dependency direction: gate -> this module, never the
reverse.

Every function is side-effect free, scoped to the ``project_root`` the caller
resolved (or the canonical empire DB), and fails CLOSED: an internal error is
returned as an empty payload, never raised.
"""

from __future__ import annotations

from pathlib import Path


# ── Memory knowledge-graph (dashboard-war (d), #200) ─────────────────────────
# Web-side data for the Memory page -- the same bounded graph the desktop's Rust
# memory_kg_graph command answers (shaping: dashboard_memory_graph; the
# config-row allow-list lives there too). Read-only sqlite over the bound
# project's memory index; fails closed empty.

def _memory_db_conn(project_root):
    db = Path(project_root) / ".MEMORY" / ".index" / "aidocs.sqlite3"
    if not db.is_file():
        return None
    # #822: read_only=True is the canonical connect's `file:...?mode=ro`, which
    # percent-encodes `?`/`#` once instead of at each call site. project_root is
    # operator-chosen, so a hand-built URI here could silently open a different
    # db -- a read that targets the wrong file is worse than one that refuses.
    from ._sqlite_connect import connect as _canonical_connect

    return _canonical_connect(db, read_only=True)


def _empire_db_path():
    """Canonical empire DB (same resolution as global_law_store /
    skill_store: AIDOCS_EMPIRE_DB override, else ~/.aidocs/empire.sqlite3)."""
    import os

    override = os.environ.get("AIDOCS_EMPIRE_DB", "").strip()
    if override:
        return Path(override)
    return Path.home() / ".aidocs" / "empire.sqlite3"


# Mode-gated ROLE skill ids (public-door hide). Kept as a literal fallback in
# case skill_store import fails inside the fail-closed read.
_EMPIRE_ROLE_SKILL_IDS = ("co-conductor", "head-conductor", "worker")


def empire_tier_section() -> dict:
    """#375 Phase 2 (e): read-only empire-tier section for the memory
    KG/graph page — active global LAW + PUBLIC empire skills, straight from
    the canonical empire DB. Follows the memory_kg_graph pattern: read-only
    sqlite (mode=ro), fails closed to an empty section, NEVER creates the
    DB. Sovereign souls are excluded by query (read_access='public' only);
    mode-gated ROLE skills stay hidden (search/list are public surfaces).
    """
    import sqlite3

    empty = {"ok": True, "nodes": [], "counts": {"laws": 0, "skills": 0}}
    try:
        db = _empire_db_path()
        if not db.is_file():
            return empty
        # #822: canonical read-only connect. _empire_db_path() honours the
        # AIDOCS_EMPIRE_DB env override, so this path is OPERATOR-SUPPLIED —
        # not a code-owned constant, and a '?' or '#' in it would have been
        # parsed as URI syntax here.
        from ._sqlite_connect import connect as _canonical_connect

        conn = _canonical_connect(db, read_only=True)
        try:
            nodes: list[dict] = []
            laws = 0
            try:
                for r in conn.execute(
                    "SELECT law_id, kind, content FROM global_law "
                    "WHERE status='active' ORDER BY created_at",
                ):
                    content = str(r["content"] or "").strip()
                    label = (
                        content.splitlines()[0][:70]
                        if content
                        else str(r["kind"] or "law")
                    )
                    nodes.append({
                        "id": f"empire:law:{r['law_id']}",
                        "label": label,
                        "group": str(r["kind"] or "law"),
                        "type": "empire_law",
                        "tier": "empire",
                        "law_id": str(r["law_id"]),
                    })
                    laws += 1
            except sqlite3.Error:
                pass  # table absent — law section stays empty
            try:
                role_ids = _EMPIRE_ROLE_SKILL_IDS
                try:
                    from .skill_store import SkillStore

                    role_ids = tuple(sorted(SkillStore._MODE_GATED_ROLE_SKILLS))
                except Exception:
                    pass
                marks = ",".join("?" for _ in role_ids)
                skills = 0
                for r in conn.execute(
                    "SELECT skill_id, name, kind FROM empire_skills "
                    "WHERE COALESCE(read_access,'public')='public' "
                    f"AND skill_id NOT IN ({marks}) ORDER BY skill_id",
                    list(role_ids),
                ):
                    nodes.append({
                        "id": f"empire:skill:{r['skill_id']}",
                        "label": str(r["name"] or r["skill_id"]),
                        "group": str(r["kind"] or "skill"),
                        "type": "empire_skill",
                        "tier": "empire",
                        "skill_id": str(r["skill_id"]),
                    })
                    skills += 1
            except sqlite3.Error:
                skills = 0
            return {
                "ok": True,
                "nodes": nodes,
                "counts": {"laws": laws, "skills": skills},
            }
        finally:
            conn.close()
    except Exception:  # noqa: BLE001 — read fails closed, never leaks
        return empty


def memory_kg_graph(project_root, params=None) -> dict:
    """BOUNDED memory graph {ok, nodes, edges, counts, kinds, truncated, more}
    (dashboard-graphs): memories only, capped, keywords folded into weighted
    ``shared`` edges; ``params`` = {limit, kinds, q, focus}. The shaping lives
    in dashboard_memory_graph (the desktop Rust twin ports it line for line).
    Carries an ``empire`` section (read-only empire-tier view, #375 P2e).

    memory_links is RETIRED (no-scroll seal 2026-06) -- an inert schema shell
    with no runtime reader allowed (pinned by
    test_no_runtime_reader_of_retired_memory_links); routing reachability is
    memory_routes, folded into the shared edges."""
    try:
        conn = _memory_db_conn(project_root)
        if conn is None:
            return {"ok": True, "nodes": [], "edges": [], "counts": {},
                    "empire": empire_tier_section()}
        try:
            from .dashboard_memory_graph import shape_memory_graph

            out = shape_memory_graph(conn, params if isinstance(params, dict) else None)
            out["empire"] = empire_tier_section()
            return out
        finally:
            conn.close()
    except Exception as e:  # noqa: BLE001 — read fails closed, never leaks
        return {"ok": False, "nodes": [], "edges": [], "counts": {},
                "empire": empire_tier_section(),
                "_detail": str(e)[:200]}


def code_graph(project_root, params=None) -> dict:
    """BOUNDED code-index graph for the dashboard Code Graph page
    (dashboard-graphs). The SAME function the desktop CLI
    ``dashboard-code-graph`` serves, so both shells answer one shape.
    ``params`` = {mode: search|file|symbol|module, target, q, tests, module,
    limit}. Never ships the whole index; fails closed."""
    try:
        from .dashboard_code_graph import code_graph as _code_graph

        return _code_graph(project_root, params if isinstance(params, dict) else None)
    except Exception as e:  # noqa: BLE001 — read fails closed, never leaks
        return {"ok": False, "nodes": [], "edges": [], "results": [], "modules": [],
                "counts": {}, "_detail": str(e)[:200]}
