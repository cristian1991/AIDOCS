"""Where an AIDOCS write tool writes for THIS caller (#1316).

Every registered tool that writes repository files either passes each target
path through ``resolve_write_path`` before any gate keyed on the path and
before any disk access (``WRITE_TOOLS``), or refuses a leased subagent outright
(``LEASED_SUBAGENT_DENIED``, via ``leased_subagent_refusal``). The placement is
the one ai_git uses (``git_switch.caller_placement``, the #1303 ownership
record: the attributed agent id, the authenticated host session and the
worktree lease bound to both):

* a gate dispatch, the main thread, or an attributed subagent that has NEVER
  held a worktree lease: the path is returned unchanged and resolves against
  the project root, as before;
* an attributed subagent whose leased worktree is proven: a relative path
  resolves inside that worktree, an absolute path is accepted only when it is
  inside that worktree, and either is returned as the project-relative path
  THROUGH the worktree (``.claude/worktrees/<slug>/<rel>``) -- which is also
  the path that reads the worktree copy. Every gate keyed on the path and the
  file engine see that one path;
* a path outside the leased worktree -- the main checkout, another worktree,
  a ``..`` escape -- is refused, naming the worktree;
* an attributed subagent whose lease cannot be proven (another host session,
  several leases, a removed tree), whose lease was released, or whose
  repository or lease store cannot be resolved, is refused: its writes never
  fall back to the main checkout.

For the rest of the tool call the verified lease is held in a context variable
(``active_lease``). It supplies the repo-relative logical key of a placed path
(``lease_logical_path``: lease root, then the path relative to it) to the DNT
and anchored-memory gates, and re-checks at the moment of mutation that the
real target is still inside the leased root (``write_containment_error``), so
a link or junction swapped in after placement is refused.

The translation is idempotent: a path already expressed through the caller's
own worktree resolves to itself, so a tool that delegates to a sibling tool
may resolve twice.
"""

from __future__ import annotations

import contextvars
import os
import stat
from pathlib import Path, PureWindowsPath
from typing import Any

#: Rule id of a write refused by worktree placement.
WRITE_OUTSIDE_WORKTREE = "write_outside_leased_worktree"

#: Every registered MCP tool that writes, moves or deletes repository files by
#: path and resolves each path here. The DNT host hook (``dnt_edit_gate``)
#: checks the same set.
WRITE_TOOLS = frozenset(
    {"ai_replace", "ai_batch_edit", "ai_create_file", "ai_file", "ai_insert_lines", "ai_delete"}
)
#: Registered tools that write repository files without placement: refused to
#: any attributed subagent that holds (or held) a lease, before any mutation.
LEASED_SUBAGENT_DENIED = frozenset({"ai_deslop_apply"})

#: The lease verified by the current tool call's placement, or None.
_LEASE: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "aidocs_write_lease", default=None
)


class LeaseMappingError(RuntimeError):
    """A leased write's path has no logical key under the verified lease."""


def _key(p: str) -> str:
    return os.path.normcase(os.path.realpath(p))


def _inside(child: str, parent: str) -> bool:
    c, p = _key(child), _key(parent)
    try:
        return os.path.commonpath([c, p]) == p
    except ValueError:  # another drive
        return False


def _fold(posix: str) -> str:
    """Case-fold a POSIX-form relative path where the filesystem ignores case."""
    return posix.lower() if os.name == "nt" else posix


def _is_absolute(raw: str) -> bool:
    return os.path.isabs(raw) or bool(PureWindowsPath(raw).drive) or raw.startswith(("/", "\\"))


def _calling_agent() -> str:
    from .mcp_server_runtime_helpers import current_calling_agent_id

    return str(current_calling_agent_id() or "").strip()


def active_lease() -> dict[str, Any] | None:
    """The lease this call's placement verified, for the same calling agent."""
    lease = _LEASE.get()
    if lease is None:
        return None
    try:
        if _calling_agent() != lease["agent"]:
            return None
    except Exception:  # noqa: BLE001 - no identity, no lease
        return None
    return lease


def placed_read_paths() -> list[str]:
    """The project-relative paths this call placed in the leased worktree --
    the exact paths that read the worktree copies."""
    lease = active_lease()
    return list(lease.get("paths") or []) if lease is not None else []


def lease_logical_path(project_root: Path | str, rel: str) -> tuple[str, str] | None:
    """``(logical, worktree_rel)`` for a project-relative path under the
    active lease: the path relative to the leased root, and ``rel`` itself.

    None when no lease is active for this call (or it belongs to another
    project root). Raises ``LeaseMappingError`` when a lease is active and
    ``rel`` is not inside the leased worktree -- the caller fails closed."""
    lease = active_lease()
    if lease is None or _key(str(project_root)) != lease["root_key"]:
        return None
    norm = str(rel or "").replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    norm = norm.lstrip("/")
    own = lease["tree_rel"]
    if _fold(norm).startswith(_fold(own) + "/") and norm[len(own) + 1:]:
        return norm[len(own) + 1:], norm
    raise LeaseMappingError(
        f"{rel!r} has no logical path under the worktree leased to subagent "
        f"{lease['agent']} ({lease['tree']}); the write is refused rather than judged "
        "under a guessed path"
    )


#: Windows reparse-point attribute (junctions and symlinks both carry it).
_REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def _is_link(p: str) -> bool | None:
    """True for a symlink / junction / reparse point (``p`` itself, not its
    target), False for a plain entry, None when ``p`` does not exist. Any
    other lstat failure counts as a link (fail closed)."""
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        return None
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    return bool(getattr(st, "st_file_attributes", 0) & _REPARSE)


def _link_below(tree: str, rel: str) -> str:
    """The first existing component of ``tree/rel`` below ``tree`` that is a
    symlink, junction or reparse point, or ''. Components that do not exist
    yet end the walk (nothing below them exists either)."""
    current = tree
    for part in Path(rel).parts:
        if part in ("", "."):
            continue
        current = os.path.join(current, part)
        link = _is_link(current)
        if link is None:
            return ""
        if link:
            return current
    return ""


def link_below_anchor(anchor: Path | str, target: Path | str) -> str:
    """'' when ``target`` (as written) lies lexically inside ``anchor`` and no
    existing component strictly below ``anchor`` is a symlink, junction or
    reparse point; otherwise a description of the offence. For fixed
    destinations outside any lease (session artifacts, scratchpads)."""
    anchor_s, target_s = os.path.abspath(str(anchor)), os.path.abspath(str(target))
    if not _lex_inside(target_s, anchor_s):
        return f"{target_s} is not inside {anchor_s}"
    linked = _link_below(anchor_s, os.path.relpath(target_s, anchor_s))
    return f"{linked} is a symlink, junction or reparse point" if linked else ""


def _lex_inside(child: str, parent: str) -> bool:
    c, p = os.path.normcase(os.path.abspath(child)), os.path.normcase(os.path.abspath(parent))
    try:
        return os.path.commonpath([c, p]) == p
    except ValueError:
        return False


def write_containment_error(target: Path | str) -> str:
    """'' when no lease is active, or when ``target`` -- as written, about to
    be touched -- sits inside the leased root with NO component below the root
    that is a symlink, junction or reparse point, and its real path is inside
    the root. Otherwise the refusal. Called immediately before each mutation
    primitive; it is a check at use, not an atomic guarantee."""
    lease = active_lease()
    if lease is None:
        return ""
    tree = lease["tree"]
    lexical = os.path.abspath(str(target))
    rel = None
    for base in (lease.get("root_lexical"), lease.get("root_real")):
        if base and _lex_inside(lexical, os.path.join(base, lease["tree_rel"])):
            rel = os.path.relpath(lexical, os.path.join(base, lease["tree_rel"]))
            break
    if rel is None:
        real = os.path.realpath(lexical)
        if not _inside(real, tree):
            return _containment_refusal(lease, real, "resolves outside the leased worktree")
        rel = os.path.relpath(real, tree)
    if any(part == ".." for part in Path(rel).parts):
        return _containment_refusal(lease, lexical, "climbs out of the leased worktree")
    linked = _link_below(tree, rel)
    if linked:
        return _containment_refusal(lease, linked, "is a symlink, junction or reparse point inside the leased worktree")
    if not _inside(os.path.realpath(lexical), tree):
        return _containment_refusal(lease, os.path.realpath(lexical), "resolves outside the leased worktree")
    return ""


def _containment_refusal(lease: dict[str, Any], where: str, why: str) -> str:
    return (
        f"write refused [rule_id={WRITE_OUTSIDE_WORKTREE}]: at write time {where} {why} "
        f"(worktree leased to subagent {lease['agent']}: {lease['tree']}). Nothing further was written."
    )


def _refusal(tool: str, agent: str, tree: str, tree_rel: str, raw: str, why: str) -> dict[str, Any]:
    return {
        "ok": False,
        "path": raw,
        "placed": True,
        "tree": tree,
        "refusal": (
            f"{tool} refused [rule_id={WRITE_OUTSIDE_WORKTREE}]: subagent {agent} holds the "
            f"worktree lease for {tree}, and its writes resolve inside that worktree only. "
            f"{raw!r} {why}. Pass a path relative to the worktree, or an absolute path inside "
            f"it; the worktree copy of <path> is read and written as '{tree_rel}/<path>'. "
            "Nothing was written."
        ),
    }


def _unproven(tool: str, agent: str, reason: str) -> str:
    return (
        f"{tool} refused [rule_id={WRITE_OUTSIDE_WORKTREE}]: this call comes from subagent "
        f"{agent}, which holds or held a worktree lease that cannot be proven live: "
        f"{reason or 'unknown'}. A subagent's write never falls back to the main checkout. "
        "Nothing was written."
    )


def leased_subagent_refusal(project_root: Path | str, *, tool: str) -> str:
    """'' unless the caller is an attributed subagent that holds, held, or may
    hold a worktree lease; then the refusal for a tool with no placement.
    Only a tool declared in ``LEASED_SUBAGENT_DENIED`` may use it, so the
    capability guard sees every tool that relies on this denial."""
    if tool not in LEASED_SUBAGENT_DENIED:
        raise ValueError(f"{tool} is not declared in write_placement.LEASED_SUBAGENT_DENIED")
    from .git_switch import caller_placement

    placement = caller_placement(project_root)
    agent = str(placement.get("agent") or "")
    if not agent or (not placement.get("placed") and placement.get("lease_bound") is False):
        return ""
    return (
        f"{tool} refused [rule_id={WRITE_OUTSIDE_WORKTREE}]: subagent {agent} works under a "
        f"worktree lease, and {tool} writes repository files without worktree placement. "
        "Use ai_replace / ai_batch_edit / ai_create_file / ai_file instead. Nothing was written."
    )


def resolve_write_path(project_root: Path | str, path: str, *, tool: str) -> dict[str, Any]:
    """``{"ok", "path", "placed", "tree", "logical", "refusal"}`` for one target.

    ``ok`` True: ``path`` is what the tool uses from here on (relative to
    ``project_root``; for a placed write it is also the path that reads the
    worktree copy) and ``logical`` is its repo-relative key. ``ok`` False:
    ``refusal`` names why; the tool returns it without writing. An empty
    ``path`` is returned unchanged for the tool's own argument validation."""
    raw = str(path or "")
    unchanged = {"ok": True, "path": raw, "placed": False, "tree": "", "logical": raw, "refusal": ""}
    from .git_switch import caller_placement

    placement = caller_placement(project_root)
    agent = str(placement.get("agent") or "")
    if not placement.get("placed"):
        _LEASE.set(None)
    if not agent:
        return unchanged
    if not placement.get("placed"):
        if placement.get("lease_bound") is False:
            return unchanged
        return {**unchanged, "ok": False, "refusal": _unproven(tool, agent, str(placement.get("reason") or ""))}
    root = os.path.realpath(str(project_root))
    tree = os.path.realpath(str(placement["root"]))
    if not _inside(tree, root) or _key(tree) == _key(root):
        return _refusal(tool, agent, tree, tree, raw, "cannot be placed: the leased worktree is not inside the project root")
    tree_rel = Path(os.path.relpath(tree, root)).as_posix()
    held = _LEASE.get()
    if held is None or (held["agent"], held["root_key"], held["tree"]) != (agent, _key(root), tree):
        _LEASE.set(
            {
                "agent": agent,
                "root_key": _key(root),
                "root_real": root,
                "root_lexical": os.path.abspath(str(project_root)),
                "tree": tree,
                "tree_rel": tree_rel,
                "paths": [],
            }
        )
    if not raw.strip():
        return unchanged
    siblings = Path(tree_rel).parent.as_posix()
    norm = raw.strip().replace("\\", "/")
    if _is_absolute(raw.strip()):
        lexical = os.path.abspath(raw.strip())
    else:
        lowered, own = _fold(norm), _fold(tree_rel)
        if lowered == own or lowered.startswith(own + "/"):
            lexical = os.path.abspath(os.path.join(root, norm))
        elif siblings not in ("", ".") and lowered.startswith(_fold(siblings) + "/"):
            return _refusal(tool, agent, tree, tree_rel, raw, "names another worktree")
        else:
            lexical = os.path.abspath(os.path.join(tree, norm))
    if _lex_inside(lexical, tree):
        linked = _link_below(tree, os.path.relpath(lexical, tree))
        if linked:
            return _refusal(
                tool, agent, tree, tree_rel, raw,
                f"passes through {linked}, a symlink, junction or reparse point inside the leased worktree",
            )
    candidate = os.path.realpath(lexical)
    if not _inside(candidate, tree) or _key(candidate) == _key(tree):
        if siblings not in ("", ".") and _inside(candidate, os.path.join(root, siblings)) and not _inside(candidate, tree):
            where = "another worktree"
        elif _key(candidate) == _key(tree):
            where = "the worktree root itself, not a file in it"
        elif _inside(candidate, root):
            where = "the main checkout"
        else:
            where = "a location outside the project"
        return _refusal(tool, agent, tree, tree_rel, raw, f"resolves to {where}, outside the leased worktree")
    logical = Path(os.path.relpath(candidate, tree)).as_posix()
    lease = _LEASE.get()
    if lease is not None and f"{tree_rel}/{logical}" not in lease["paths"]:
        lease["paths"].append(f"{tree_rel}/{logical}")
    return {
        "ok": True,
        "path": f"{tree_rel}/{logical}",
        "placed": True,
        "tree": tree,
        "logical": logical,
        "refusal": "",
    }
