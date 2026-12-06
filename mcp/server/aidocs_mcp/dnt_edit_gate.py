"""DO NOT TOUCH sentinel = ATTENTION header + SUBAGENT ban (fix/dnt-every-actor).

The sentinel is an ATTENTION header plus a SUBAGENT ban -- not a "protected
file" lock. Subagents may not edit a sentinel file at all; main agents and
lanes may, a lane only with permission. The rationale: a subagent works from a
narrower brief than the agent that launched it, so a file flagged for
attention is left to an agent that holds the full context.

Measured (4b1a92745): a Claude Code subagent in a registered worktree under
``.claude/worktrees/`` edited ``claude_hook.py`` (sentinel on lines 1-6) and
nothing refused it. The old gate refused only a LANE worker
(``is_sub_agent_call``); a Claude Code subagent shares the conductor's MCP
process, so the MCP server cannot tell it from the main agent -- only the host
hook can, from the payload's ``agent_id`` (stamped by claude_hook into
``current_calling_agent_id``; the same signal the Stop / blast checks read).
PreToolUse fires for native Edit/Write/MultiEdit/NotebookEdit AND for the MCP
edit tools, so the hook-side check covers both.

Who touches a file whose header carries the sentinel (or an ABSENT path that
an ai_protect registry row names -- re-creating it is touching it):

* Claude Code SUBAGENT (host agent_id present): REFUSED, grants or not.
* LANE worker (``is_sub_agent_call`` / lane stamp): NOT a subagent (a lane is
  a full headless agent session); it needs a grant from its CONDUCTOR for the
  exact path, requested over XAACP (the conductor approves or escalates to the
  operator), enforced by the SAME
  predicate (``decide``) on the native gate and the MCP edit tools. That grant
  is #1292's work; the hook point ``lane_attention_grant`` answers False until
  then, so a lane's edit is refused with the XAACP route named.
* MAIN agent: ALLOWED, with the attention banner -- but only a POSITIVELY
  resolved main/conductor principal; an unknown or unresolved identity is
  refused (fail closed).
* No agent_id signal and no lane stamp: the MAIN agent only when the resolved
  principal is a main/conductor principal; a ``subagent`` principal, an
  unresolved principal, or a failed lookup is REFUSED (fail closed).
The subagent ban keys ONLY on the host payload's agent_id, never on the lane
latch.

A registered worktree of the bound repo inherits the main tree's status: its
path maps back to the repo-relative path (registration proven via
``test_runner._is_registered_worktree``; a forged nested checkout never maps).

Audit (attention trail): every subagent / unproven refusal
(``dnt_edit_refused``), every main-agent edit of a sentinel file
(``dnt_edit_main_agent``) and every lane verdict. A lost audit row never
changes who may touch (that would loosen or tighten the ruling); it is
reported as ``audit_degraded`` in the refusal or the banner.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .write_placement import WRITE_TOOLS

REFUSED_EVENT_KIND = "dnt_edit_refused"
MAIN_AGENT_EVENT_KIND = "dnt_edit_main_agent"
LANE_UNLOCK_EVENT_KIND = "dnt_edit_grant_unlocked"

#: Bytes read from the head of a file to find the sentinel (which must sit in
#: the first 20 lines, protected_file._SENTINEL_HEADER_LINES).
_HEAD_BYTES = 64 * 1024

_NATIVE_EDIT_TOOLS = frozenset({"edit", "write", "multiedit", "notebookedit"})
_NATIVE_PATH_KEYS = ("file_path", "notebook_path", "filePath", "notebookPath", "path")
#: MCP edit tools (bare names; the host prefixes mcp__<server>__): every
#: registered write tool, the same set write placement covers.
_MCP_EDIT_TOOLS = WRITE_TOOLS


@dataclass(frozen=True)
class DntTarget:
    source: str  # "sentinel" | "registry_absent" | "check_failed:<exc>"
    mapped_path: str
    worktree_path: str
    literal_path: str


@dataclass(frozen=True)
class DntVerdict:
    allowed: bool
    actor: str
    signal: str
    target: DntTarget
    reason: str = ""
    attention: str = ""


def _norm(path: str) -> str:
    p = str(path or "").replace("\\", "/").strip()
    while p.startswith("./"):
        p = p[2:]
    return p.lstrip("/")


def map_worktree_path(project_root: Path, rel: str) -> tuple[str, str]:
    """``(mapped_rel, worktree_rel)`` for a path relative to ``project_root``.

    Inside a nested checkout that is a worktree REGISTERED in the bound repo,
    ``mapped_rel`` is the path relative to that worktree (the repo-relative
    path registry rows are keyed by) and ``worktree_rel`` is ``rel``.
    Otherwise ``(rel, "")``. The nearest ``.git`` below the root decides.

    Under a lease verified by this call's write placement, the lease decides
    instead (lease root, then the path relative to it), and a path outside
    the leased worktree raises ``LeaseMappingError`` (fail closed); no marker
    inside the worktree can change the key.
    """
    norm = _norm(rel)
    from .write_placement import lease_logical_path

    leased = lease_logical_path(project_root, norm)
    if leased is not None:
        return leased
    try:
        from .test_runner import _git_common_dir, _is_registered_worktree

        root = Path(project_root).resolve()
        parts = [p for p in norm.split("/") if p]
        for depth in range(len(parts) - 1, 0, -1):
            tree = root.joinpath(*parts[:depth])
            if not (tree / ".git").exists():
                continue
            common = _git_common_dir(root)
            if common is not None and _is_registered_worktree(tree, common):
                return "/".join(parts[depth:]), norm
            return norm, ""
    except (OSError, ValueError):
        return norm, ""
    return norm, ""


def _sentinel_on_disk(abs_path: Path) -> bool:
    from .protected_file import has_protection_sentinel

    with open(abs_path, "rb") as fh:
        head = fh.read(_HEAD_BYTES)
    return has_protection_sentinel(head.decode("utf-8", errors="replace"))


def _registry_names(project_root: Path, paths: list[str]) -> bool:
    """A whole-file ai_protect row (no dnt-id family, no symbol scope) for any
    of ``paths``. Never CREATES a registry."""
    from .protected_file_registry_store import ProtectedFileRegistryStore

    store = ProtectedFileRegistryStore()
    if not store.db_path(Path(project_root)).is_file():
        return False
    for p in paths:
        rec = store.get_full(Path(project_root), p)
        if rec is None:
            continue
        if not str(getattr(rec, "dnt_id", "") or "") and not str(getattr(rec, "symbol", "") or ""):
            return True
    return False


def dnt_target(project_root: Path, abs_path: Path, rel: str) -> DntTarget | None:
    """The DNT status of an edit target, or None.

    An existing file is governed by its CURRENT header (sentinel or not --
    exactly the pre-existing semantics; a registry row alone does not make an
    existing file a sentinel file). An ABSENT path is governed by the registry
    (mapped + literal path), asked BEFORE existence: re-creating a protected
    registered path is touching it. A failed check is treated as a sentinel
    hit (fail closed for subagents; the main agent only sees the banner).
    """
    literal = _norm(rel)
    from .write_placement import LeaseMappingError

    try:
        mapped, wt = map_worktree_path(project_root, rel)
    except LeaseMappingError:
        return DntTarget("check_failed:lease_mapping", literal, "", literal)
    try:
        if abs_path.is_file():
            source = "sentinel" if _sentinel_on_disk(abs_path) else ""
        else:
            source = (
                "registry_absent"
                if _registry_names(project_root, list(dict.fromkeys([mapped, literal])))
                else ""
            )
    except Exception as exc:  # noqa: BLE001 - fail CLOSED
        source = f"check_failed:{type(exc).__name__}"
    if not source:
        return None
    return DntTarget(source, mapped, wt, literal)


#: Principal types that POSITIVELY name the main agent / conductor seat.
#: identity_resolver resolves "human" for an operator-bound seat; anything
#: else -- "unknown", "", a failed lookup -- is not proof of a main agent.
_MAIN_PRINCIPALS = frozenset({"human", "agent", "conductor"})


def classify_actor(project_root: Path) -> tuple[str, str]:
    """``(actor, signal)``: ``subagent`` | ``lane`` | ``main`` | ``unproven`` | ``unknown``.

    FAIL CLOSED: ``main`` only for a POSITIVELY resolved main/conductor
    principal. A failed identity lookup, an unresolved principal, or a
    ``subagent`` principal without a lane stamp is not the main agent."""
    try:
        from .mcp_server_runtime_helpers import current_calling_agent_id

        agent_id = str(current_calling_agent_id() or "").strip()
    except Exception as exc:  # noqa: BLE001 - fail closed
        return "unknown", f"agent_id lookup failed ({type(exc).__name__})"
    if agent_id:
        return "subagent", f"host_agent_id={agent_id}"
    from .protected_file_runtime import is_sub_agent_call

    if is_sub_agent_call():
        return "lane", "sub_agent_call"
    if os.environ.get("AIDOCS_EXPERT_LANE_ID", "").strip():
        return "lane", "lane_env_stamp"
    try:
        from .identity_resolver import current_principal_type

        principal = str(current_principal_type(Path(project_root)) or "").strip()
    except Exception as exc:  # noqa: BLE001 - fail closed
        return "unknown", f"principal lookup failed ({type(exc).__name__})"
    if principal == "subagent":
        return "unproven", "principal=subagent without host agent_id or lane stamp"
    if principal in _MAIN_PRINCIPALS:
        return "main", f"no host agent_id; seat principal={principal}"
    return "unknown", f"principal unresolved ({principal or 'empty'})"


def _host_session() -> str:
    try:
        from .mcp_server_runtime_helpers import current_calling_host_session_id

        return str(current_calling_host_session_id() or "")
    except Exception:  # noqa: BLE001
        return ""


def emit_audit(
    project_root: Path,
    target: DntTarget,
    *,
    event_kind: str,
    actor: str,
    signal: str,
    tool: str,
    status: str,
    grant: str = "",
) -> bool:
    """Write one DNT audit row; True iff written (the store creates itself)."""
    try:
        from .execution_index_store import ExecutionIndexStore

        ExecutionIndexStore().record_event(
            project_root,
            event_kind=event_kind,
            source_kind="mcp",
            action_kind=tool,
            target_entity=target.mapped_path,
            status=status,
            payload={
                "actor": actor,
                "signal": signal,
                "host_session": _host_session(),
                "tool": tool,
                "mapped_path": target.mapped_path,
                "worktree_path": target.worktree_path,
                "source": target.source,
                "grant": grant,
            },
        )
    except Exception:  # noqa: BLE001 - reported by the caller as audit_degraded
        return False
    return True


def subagent_refusal(target: DntTarget, actor: str, signal: str) -> str:
    where = f" (worktree copy of {target.mapped_path})" if target.worktree_path else ""
    return (
        f"🛑 DO NOT TOUCH: {target.literal_path}{where} carries the DO NOT TOUCH WITHOUT "
        f"EXPLICIT USER REQUEST header ({target.source}). Subagents may not edit it "
        f"({actor}: {signal}); no grant changes that. Report back to the main agent, which "
        "may edit it."
    )


def lane_attention_grant(project_root: Path, path: str) -> bool:
    """HOOK POINT: has the session's seated CONDUCTOR granted this lane an edit
    of exactly ``path`` (repo-relative)?

    A lane asks its conductor over XAACP; the conductor approves or escalates
    to the operator. The conductor-issued grant
    is #1292's bubble-up permission model -- separate work, NOT built here --
    so this answers False for every path and every lane edit of a sentinel /
    attention file is refused with the XAACP route named (lane_refusal). The
    operator's UserPromptSubmit phrase is deliberately not consulted: a lane's
    authority comes from its conductor."""
    del project_root, path
    return False


def lane_refusal(target: DntTarget, pairs: list[str]) -> str:
    where = f" (worktree copy of {target.mapped_path})" if target.worktree_path else ""
    pair_hint = ", ".join(pairs) if pairs else "(none declared)"
    return (
        f"🛑 DO NOT TOUCH (attention file): {target.literal_path}{where}. A lane worker "
        f"needs a grant from the conductor for this exact path ({target.mapped_path}); none "
        f"is held. Pair files that must be understood as a group: {pair_hint}. To proceed, "
        "ask the conductor via XAACP: ai_msg(mode='xaacp_send', target_actor_id='conductor', "
        "...) with the path and reason; the conductor approves or escalates to the operator."
    )


def unknown_refusal(target: DntTarget, actor: str, signal: str) -> str:
    where = f" (worktree copy of {target.mapped_path})" if target.worktree_path else ""
    return (
        f"🛑 DO NOT TOUCH: {target.literal_path}{where} carries the DO NOT TOUCH WITHOUT "
        f"EXPLICIT USER REQUEST header ({target.source}). The caller could not be proven to "
        f"be the main agent ({actor}: {signal}), so the edit is refused (fail closed). Bind "
        "the session to a resolved operator seat, or ask the main agent to make the edit."
    )


def attention_banner(target: DntTarget) -> str:
    where = f" (worktree copy of {target.mapped_path})" if target.worktree_path else ""
    return (
        f"⚠️ ATTENTION - DO NOT TOUCH header on {target.literal_path}{where} "
        f"({target.source}): edit only on the operator's explicit request, keep the "
        "header, and read its pair files first."
    )


def _pairs_of(abs_path: Path) -> list[str]:
    try:
        if not abs_path.is_file():
            return []
        from .protected_file import parse_pair_files

        return parse_pair_files(abs_path.read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return []


def _refused(
    project_root: Path, target: DntTarget, *, actor: str, signal: str, tool: str, reason: str
) -> DntVerdict:
    if not emit_audit(
        project_root,
        target,
        event_kind=REFUSED_EVENT_KIND,
        actor=actor,
        signal=signal,
        tool=tool,
        status="blocked",
    ):
        reason += " [audit_degraded: this refusal could not be audited]"
    return DntVerdict(False, actor, signal, target, reason=reason)


def decide(
    project_root: Path,
    abs_path: Path,
    rel: str,
    *,
    tool: str,
    audit_main: bool,
) -> DntVerdict | None:
    """THE one predicate for a DNT target (None when ``rel`` is not one), used
    by the native gate (AgentOrchestrator.check_tool) and the MCP edit tools
    (the hook for every MCP edit call; file_ops at the write site).

    * subagent (agent_id-bearing call): refused, grants or not.
    * unproven / unknown seat: refused (fail closed).
    * lane: refused unless the CONDUCTOR granted this exact path
      (lane_attention_grant, mapped or literal path); then banner.
    * main: banner.
    ``audit_main``: write the allowed-edit row here (the native hook and the
    MCP write site do; the MCP hook does not, so one edit is one row).
    Refusals are always audited where they happen."""
    target = dnt_target(project_root, abs_path, rel)
    if target is None:
        return None
    actor, signal = classify_actor(project_root)
    if actor == "subagent":
        reason = subagent_refusal(target, actor, signal)
        return _refused(project_root, target, actor=actor, signal=signal, tool=tool, reason=reason)
    if actor in ("unproven", "unknown"):
        reason = unknown_refusal(target, actor, signal)
        return _refused(project_root, target, actor=actor, signal=signal, tool=tool, reason=reason)
    banner = attention_banner(target)
    grant = ""
    if actor == "lane":
        grant = next(
            (
                p
                for p in dict.fromkeys((target.mapped_path, target.literal_path))
                if lane_attention_grant(project_root, p)
            ),
            "",
        )
        if not grant:
            reason = lane_refusal(target, _pairs_of(abs_path))
            return _refused(
                project_root, target, actor=actor, signal=signal, tool=tool, reason=reason
            )
    if audit_main:
        if grant:
            written = emit_audit(
                project_root,
                target,
                event_kind=LANE_UNLOCK_EVENT_KIND,
                actor=actor,
                signal=signal,
                tool=tool,
                status="ok",
                grant=grant,
            )
        else:
            written = emit_audit(
                project_root,
                target,
                event_kind=MAIN_AGENT_EVENT_KIND,
                actor=actor,
                signal=signal,
                tool=tool,
                status="ok",
            )
        if not written:
            banner += " [audit_degraded: this edit could not be audited]"
    return DntVerdict(True, actor, signal, target, attention=banner)


# ── host-hook face: native + MCP edit tools ───────────────────────────────


def _resolve(project_root: Path, raw: str) -> tuple[Path, str] | None:
    root = Path(project_root)
    cand = Path(raw).expanduser()
    if not cand.is_absolute():
        cand = root / cand
    try:
        abs_path = cand.resolve()
        root_abs = root.resolve()
    except OSError:
        return None
    try:
        rel = abs_path.relative_to(root_abs).as_posix()
    except ValueError:
        rel = abs_path.as_posix()  # outside the project: header check only
    return abs_path, rel


def _bare_tool(tool_name: str) -> str:
    name = str(tool_name or "").strip()
    if name.startswith("mcp__"):
        name = name.split("__")[-1]
    return name.lower()


def edit_targets(tool_name: str, tool_input: dict[str, Any] | None) -> list[str]:
    """Raw target paths of a native or MCP edit call ([] for any other tool)."""
    bare = _bare_tool(tool_name)
    data = tool_input or {}
    raws: list[str] = []
    if bare in _NATIVE_EDIT_TOOLS:
        for key in _NATIVE_PATH_KEYS:
            val = data.get(key)
            if isinstance(val, str) and val.strip():
                raws.append(val.strip())
                break
    elif bare in _MCP_EDIT_TOOLS:
        # ``to``: ai_file(mode='rename')'s destination is a target too.
        for key in ("path", "to"):
            val = data.get(key)
            if isinstance(val, str) and val.strip():
                raws.append(val.strip())
        for key in ("edits", "paths"):
            items = data.get(key)
            if isinstance(items, list):
                for it in items:
                    p = it.get("path") if isinstance(it, dict) else it
                    if isinstance(p, str) and p.strip():
                        raws.append(p.strip())
    return list(dict.fromkeys(raws))


def hook_edit_verdict(
    project_root: Path, tool_name: str, tool_input: dict[str, Any] | None
) -> tuple[str, str]:
    """``(refusal_reason, attention)`` for one PreToolUse edit call.

    Native tools audit the main agent's edit here (nothing else sees it); MCP
    edit tools leave that row to their write site, so one edit is one row."""
    native = _bare_tool(tool_name) in _NATIVE_EDIT_TOOLS
    attentions: list[str] = []
    for raw in edit_targets(tool_name, tool_input):
        resolved = _resolve(Path(project_root), raw)
        if resolved is None:
            continue
        verdict = decide(
            Path(project_root), resolved[0], resolved[1], tool=str(tool_name), audit_main=native
        )
        if verdict is None:
            continue
        if not verdict.allowed:
            return verdict.reason, ""
        if verdict.attention:
            attentions.append(verdict.attention)
    return "", "\n".join(attentions)
