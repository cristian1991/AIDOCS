"""A placed subagent's ``ai_git``: refused, for every op, run by ``ai_git`` only.

ONE DECISION, :func:`admit`, runs inside ``ai_git`` for every call from a
placed subagent -- one whose worktree is proven by its ownership record
(``git_switch.caller_placement`` -> ``worktree_lifecycle.resolve_agent_work_tree``),
never by cwd text -- before any argument is read and before any git, lease or
barrier is taken.

There is no automatic git for a subagent until #1313A ships a verified tier:
every op is a FINAL refusal (``GIT_DENIED_REASON``: the parent does git for
the child). A push additionally sends the parent an informational notice
naming the child and the lease's commissioned branch
(``subagent_capability.notify_parent_push``); it spawns no process, carries no
push command and asks the parent to verify branch, commit and destination
itself. Nothing here files a parent request. Every decision is audited.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger("aidocs.subagent_git_broker")

EVENT_KIND = "subagent_git_auto"
GIT_REFUSED = "subagent_git_refused"
PUSH_REFUSED = "subagent_push_refused"


def _audit(project_root: Path, placement: dict, *, op: str, status: str, payload: dict) -> None:
    try:
        from .execution_index_store import ExecutionIndexStore

        ExecutionIndexStore().record_event(
            project_root,
            event_kind=EVENT_KIND,
            source_kind="ai_git",
            capability_name="subagent_git",
            action_kind=f"ai_git.{op}",
            target_entity=str(placement.get("root") or ""),
            status=status,
            payload={"agent": str(placement.get("agent") or ""), "lease_id": str(placement.get("lease_id") or ""),
                     **payload},
        )
    except Exception:  # noqa: BLE001 - the verdict stands; the audit row is best effort
        logger.warning("subagent git audit write lost (%s/%s)", op, status)


def admit(project_root: Path, placement: dict, *, op: str) -> dict[str, Any]:
    """The FINAL refusal for a placed subagent's ai_git call, for any ``op``.
    A push also tells the verified parent which branch the child asks it to
    push (no process is spawned for that)."""
    from .subagent_capability import GIT_DENIED_REASON, PUSH_DENIED_REASON, notify_parent_push

    if op == "push":
        notice = notify_parent_push(project_root=project_root, agent_id=str(placement.get("agent") or ""),
                                    tree=str(placement.get("root") or ""),
                                    lease_branch=str(placement.get("lease_branch") or ""))
        _audit(project_root, placement, op=op, status="refused",
               payload={"refused": PUSH_REFUSED, "notice": notice.get("status", "")})
        return {"ok": False, "op": op, "refused_reason": PUSH_REFUSED,
                "error": (f"AIDOCS: denied for a subagent -- {PUSH_DENIED_REASON}; {GIT_DENIED_REASON}. "
                          "No git was run and nothing was pushed.")}
    _audit(project_root, placement, op=op, status="refused", payload={"refused": GIT_REFUSED})
    return {"ok": False, "op": op, "refused_reason": GIT_REFUSED,
            "error": (f"AIDOCS: denied for a subagent -- {GIT_DENIED_REASON}. A subagent runs no git "
                      "(no automatic git until #1313A); this is final. Nothing was run.")}
