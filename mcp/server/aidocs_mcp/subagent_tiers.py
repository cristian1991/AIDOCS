"""Subagent tiers and delegation records: who may decide a subagent's action.

OPERATOR-OWNED TIERS. Every action a subagent can ask for is decided by
exactly one of:

  * AUTO     -- EMPTY until #1313A: a subagent runs no git, native or through
                ``ai_git`` (``subagent_git_broker`` refuses every op; its
                parent does git for it). The ``subagent.tier_auto`` setting
                stays empty and the schema refuses every member;
  * PARENT   -- the verified parent may approve it once, and only while an
                operator-issued delegation record for it is live;
  * OPERATOR -- everything else, including anything the code cannot type.

Membership lives in dashboard-only settings (``subagent.tier_auto``,
``subagent.tier_parent``): the agent-facing ``config_set`` refuses both, the
same authority class as every other dashboard-only guardrail, and the schema
refuses members outside each tier's allowed set.

  * PARENT members must be ``PARENT_ELIGIBLE``. No git operation is, and a
    native shell command has no typed name at all, so today the set is empty.
    It is kept so a future typed operation can be delegated through the same
    mint/spend door.

DELEGATION RECORDS (``subagent.delegations``, dashboard-only, a JSON array).
A parent may approve an operation only while a record names it::

    {"id": "d1", "delegator": "actor:<parent actor id>" | "rank:<operator rank>",
     "operation": "<typed op>", "scope": "project" | "session:<session id>",
     "expires_at": "2026-11-22T00:00:00Z", "revoked": false}

A record missing any field, malformed, expired or revoked delegates nothing.
No records is the default, so nothing is delegable until the operator writes
one.
"""

from __future__ import annotations

import json
import time
from calendar import timegm
from pathlib import Path
from typing import Any

TIER_PARENT = "parent"

#: The ``ai_git`` operations a typed name can be formed for. Push has none:
#: a subagent never pushes.
AI_GIT_OPS = frozenset({
    "status", "diff", "diff_staged", "log", "add", "commit", "pull", "fetch",
    "branch", "switch", "stash", "stash_pop", "stash_list", "remote",
})
#: Typed operations a parent may ever be delegated. No git op, no shell.
PARENT_ELIGIBLE: frozenset[str] = frozenset()

_DELEGATION_FIELDS = ("id", "delegator", "operation", "scope", "expires_at", "revoked")
_ISO_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def typed_op_name(tool_name: str, tool_input: Any) -> str:
    """The typed operation name of this call, or '' when it has none (any
    native shell command, any unknown tool or op, any push)."""
    tool = str(tool_name or "").strip().lower().removeprefix("mcp__aidocs__")
    if tool != "ai_git" or not isinstance(tool_input, dict):
        return ""
    op = str(tool_input.get("op") or "status").strip().lower()
    return f"ai_git.{op}" if op in AI_GIT_OPS else ""


def _names(value: Any) -> frozenset[str]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            value = [v for v in value.replace(";", ",").split(",")]
    if not isinstance(value, (list, tuple, set, frozenset)):
        return frozenset()
    return frozenset(str(v).strip() for v in value if str(v).strip())

def parent_tier(project_root: Path | None) -> frozenset[str]:
    """The effective PARENT members: configured AND parent-eligible."""
    from .config import get_setting

    configured = get_setting("subagent.tier_parent", project_root=project_root, default=[])
    return _names(configured) & PARENT_ELIGIBLE


def _epoch(iso: Any) -> float | None:
    try:
        return float(timegm(time.strptime(str(iso), _ISO_FORMAT)))
    except (TypeError, ValueError):
        return None


def delegation_records(project_root: Path | None) -> list[dict]:
    """Every well-formed record (shape only; liveness is judged per use)."""
    from .config import get_setting

    raw = get_setting("subagent.delegations", project_root=project_root, default="[]")
    if isinstance(raw, str):
        try:
            raw = json.loads(raw or "[]")
        except ValueError:
            return []
    if not isinstance(raw, list):
        return []
    out = []
    for rec in raw:
        if not isinstance(rec, dict) or any(k not in rec for k in _DELEGATION_FIELDS):
            continue
        if not isinstance(rec["revoked"], bool) or _epoch(rec["expires_at"]) is None:
            continue
        out.append(rec)
    return out


def delegation_for(
    project_root: Path | None,
    *,
    op: str,
    parent_actor: str,
    parent_rank: str,
    session_id: str,
    now: float | None = None,
) -> dict | None:
    """The live record that lets this parent approve ``op`` now, or None.

    Live = names ``op`` exactly, names this parent (by actor id or by rank),
    covers this session (``project`` or ``session:<id>``), is unrevoked and
    unexpired at ``now``. When several match, the one expiring last wins."""
    if not op or not parent_actor:
        return None
    at = time.time() if now is None else float(now)
    who = {f"actor:{parent_actor}"}
    if parent_rank:
        who.add(f"rank:{parent_rank}")
    scopes = {"project", f"session:{session_id}"} if session_id else {"project"}
    best: dict | None = None
    for rec in delegation_records(project_root):
        if rec["revoked"] or str(rec["operation"]) != op or str(rec["delegator"]) not in who:
            continue
        if str(rec["scope"]) not in scopes:
            continue
        exp = _epoch(rec["expires_at"]) or 0.0
        if exp <= at:
            continue
        if best is None or exp > (_epoch(best["expires_at"]) or 0.0):
            best = rec
    return best


def delegation_expires_epoch(record: dict) -> float:
    return _epoch(record.get("expires_at")) or 0.0
