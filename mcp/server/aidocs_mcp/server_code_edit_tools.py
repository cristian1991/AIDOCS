from __future__ import annotations

import inspect
import time
from pathlib import Path
from typing import Annotated, Any, Literal

from fastmcp.tools.tool import ToolResult
from mcp.types import TextContent
from pydantic import Field

from . import structured_file_parsers
from .edit_memory_gate import check_edit_memory_gate
from .mcp_server_runtime_helpers import (
    require_active_task,
    resolve_project_root,
)
from .path_trust_zone import PathTrustZone
from .tool_display import (
    edit_result,
    render_batch_edit_summary,
    render_create_file,
    render_edit_diff,
    render_insert_lines,
    render_str_replace_diff,
    text_result,
)


# Failure-report bounds for batch edits (reporting only — apply
# semantics live in file_ops). Target previews are single-line and
# capped so a pathological old_string cannot flood the report; the
# structured failures list carries every failed edit up to the cap
# (batch size is itself capped at 20 by the tool contract).
_BATCH_TARGET_PREVIEW_LEN = 80
_BATCH_FAILURES_REPORT_CAP = 20


def _sync_body(registered: Any) -> Any:
    """The undecorated SYNC body behind a `@server.tool`-registered name.

    For one tool calling a sibling tool in-process. The registered binding
    may be an async wrapper (the universal cancel-safety offload makes every
    sync tool one), and calling it from sync code yields an unawaited
    coroutine instead of a result. Refuses loudly rather than hand back a
    coroutine if the body itself is async -- that caller must await it.
    """
    body = inspect.unwrap(registered)
    if inspect.iscoroutinefunction(body):
        raise TypeError(
            f"{getattr(body, '__qualname__', body)!r} is async; a sync tool cannot "
            "delegate to it by direct call"
        )
    return body


# #78 "wrote it = read it": these tools carry FILE-LEVEL read evidence
# because writing a file proves the agent had its content loaded. The claim
# only holds for a write that LANDED - see _applied_edit_paths.
_EDIT_EVIDENCE_TOOLS = frozenset(
    {
        "ai_str_replace",
        "ai_anchor_replace",
        "ai_edit_lines",
        "ai_insert_lines",
        "ai_batch_str_replace",
        "ai_batch_edit",
        "ai_create_file",
        "ai_replace",
    }
)


def _applied_edit_paths(events: list[Any]) -> set[str]:
    """Paths a write ACTUALLY LANDED on, per the post-edit audit rows.

    #893, MEASURED 2026-08-26 on the live project and then reproduced in
    tests/security/test_edit_must_have_read.py. The audit middleware writes a
    ``tool_call_completed`` row for EVERY call that returns - refusals and
    engine failures included - and that row carries the canonical read-evidence
    stamp (``evidence`` = full_file for an edit tool). So an edit REFUSED for
    lack of grounding minted, as its own side effect, the exact evidence the
    gate looks for, and the identical retry passed. Refuse once, call again,
    through - on every editor, not only the ungated batch ones.

    ``tool_edit_completed`` / ``status='applied'`` is the honest signal: it is
    emitted by ``post_edit_reindex_and_grant``, which runs only after the edit
    engine reports success. Requiring the two to agree keeps #78 intact for
    real writes and removes the self-satisfying rung.

    Read from the SAME event list the grounding query already fetched - the
    row's payload names the path, so it matches that path-substring query.
    """
    applied: set[str] = set()
    for ev in events:
        if not isinstance(ev, dict):
            continue
        if str(ev.get("event_kind") or "") != "tool_edit_completed":
            continue
        if str(ev.get("status") or "").lower() != "applied":
            continue
        payload = ev.get("payload")
        raw = ""
        if isinstance(payload, dict):
            raw = str(payload.get("path") or "")
        if not raw:
            raw = str(ev.get("target_entity") or "")
        if raw:
            applied.add(raw.replace("\\", "/").lstrip("/"))
    return applied



def _evidence_filed_under(hub, project_root, target: str, checked: str) -> str:
    """Name the session(s) whose events DO carry read evidence for ``target``.

    The grounding query filters by session_id. When the RECORDER and the
    READER disagree about which session is current, the refusal becomes
    unexplainable: the agent did read the file, was told it had not, and
    re-reading cannot help because the new read is filed under the same
    wrong session. Law 311bf3e6 -- "read it first" is not a reachable
    remedy under those conditions, so the refusal must say WHICH session
    holds the evidence.

    Reported live 2026-08-26: two agents hit this and neither could name a
    cause, because the message that exists to name it (#893) shipped with
    an EMPTY f-string interpolation -- prose promising a value it did not
    carry. Diagnostic only; never widens what counts as grounded.
    """
    try:
        events = hub.execution.list_events(project_root, query=target, limit=200)
    except Exception:  # noqa: BLE001 - diagnostics must never mask the refusal
        return "unknown: the unfiltered evidence query failed too"
    rows = [ev for ev in events if isinstance(ev, dict)]
    if not rows:
        return "nowhere: no session recorded a read of this path"
    seen = {str(ev.get("session_id") or "").strip() for ev in rows}
    unattributed = "" in seen
    seen.discard("")
    others = sorted(seen - {checked})
    if others:
        return ", ".join(f"`{s}`" for s in others)
    if checked in seen:
        # #930: "nowhere" used to swallow this case, because the old set
        # discarded `checked` before testing for emptiness. Events under the
        # checked session DO exist -- so the honest answer is that none of
        # them qualifies, not that nothing was recorded. Saying "nowhere"
        # here sends the reader hunting for a broken recorder that is
        # working fine.
        return (
            f"`{checked}` itself — events for this path exist under the session "
            f"being checked, but none qualifies as read evidence for this edit "
            f"(wrong tool, uncovered line range, or a refused/failed call)"
        )
    if unattributed:
        # #930: every row for this path was recorded WITHOUT a session. That
        # is precisely what the recorder does when managed mode is bound to a
        # session that is not a real member -- the split-brain seal in
        # mcp_server._real_instrumented_call_tool nulls the attribution on a
        # STALE BIND. The gate still queries by the bound id, so no read can
        # ever match and re-reading cannot help. Law 311bf3e6: name the
        # condition, because "read it first" is not a reachable remedy here.
        return (
            f"NO SESSION AT ALL — the reads were recorded but stamped "
            f"UNATTRIBUTED, which is what the recorder does when managed mode "
            f"is bound to a session that does not exist (a stale bind on "
            f"`{checked}`). Re-binding to a real session is the fix; "
            f"re-reading is not"
        )
    return "nowhere: no session recorded a read of this path"


def _batch_target_preview(text: str) -> str:
    """Single-line, length-capped preview of a batch edit's match target."""
    one_line = text.replace("\r\n", "\n").replace("\n", "\\n").replace("\r", "\\r")
    if len(one_line) > _BATCH_TARGET_PREVIEW_LEN:
        return one_line[:_BATCH_TARGET_PREVIEW_LEN] + "…"
    return one_line


def _batch_failure_row(f: dict[str, Any]) -> str:
    """One-line description of a failed batch edit: index + path +
    specific reason + the target it was trying to match."""
    err = str(f.get("err") or "unknown")
    # Engine errors are often prefixed "Edit #N: " — drop the prefix
    # since the row already names the index.
    prefix = f"Edit #{f.get('index')}: "
    if err.startswith(prefix):
        err = err[len(prefix) :]
    line = f"edit #{f.get('index')} `{f.get('path') or '?'}`: {err}"
    target = str(f.get("target") or "")
    if target and target not in err:
        line += f" — target: {target}"
    return line


def _batch_failure_error(failures: list[dict[str, Any]], total: int) -> str:
    """Structured/ack error string that names EACH failed edit, not just
    the count. On non-pretty hosts the agent sees only this string
    (edit_result collapses failure output to the ack line), so the
    per-edit diagnosis must ride in it."""
    rows = "; ".join(_batch_failure_row(f) for f in failures[:_BATCH_FAILURES_REPORT_CAP])
    msg = f"{len(failures)} of {total} edits failed — {rows}"
    if len(failures) > _BATCH_FAILURES_REPORT_CAP:
        msg += f"; … {len(failures) - _BATCH_FAILURES_REPORT_CAP} more"
    return msg


def _batch_failure_details(
    items: list[Any],
    edits: list[Any],
    *,
    mode: str,
) -> list[dict[str, Any]]:
    """Per-edit failure detail for batch edit reporting.

    Each failed engine result is paired back to its input edit so the
    report names WHICH edit failed (index + the target it was trying
    to match) and WHY (the engine's specific error). Engine results
    are positional with the input edits (every input edit appends
    exactly one validation entry); when the engine tags an explicit
    ``edit_index`` that wins over the positional fallback.

    mode='string' — target is the old_string preview.
    mode='line'   — target is the requested line range (+ expect preview).
    """
    details: list[dict[str, Any]] = []
    for pos, it in enumerate(items):
        if not isinstance(it, dict) or it.get("success"):
            continue
        raw_index = it.get("edit_index")
        index = raw_index if isinstance(raw_index, int) else pos
        inp = edits[index] if 0 <= index < len(edits) and isinstance(edits[index], dict) else {}
        if mode == "string":
            target = str(inp.get("old_str") or inp.get("old_string") or "")
        else:
            start = it.get("start_line", inp.get("start_line", "?"))
            end = it.get("end_line", inp.get("end_line", "?"))
            target = f"lines {start}-{end}"
            expect = inp.get("expect")
            if expect:
                target += f" expecting: {expect}"
        details.append(
            {
                "index": index,
                "path": str(it.get("path") or inp.get("path") or ""),
                "target": _batch_target_preview(target),
                "err": str(it.get("error") or "failed"),
            },
        )
    return details


def _batch_failure_blocks(
    header: str,
    failures: list[dict[str, Any]],
) -> list[TextContent]:
    """Render per-edit failure rows: index + path + reason + target."""
    blocks: list[TextContent] = [TextContent(type="text", text=header)]
    for f in failures[:_BATCH_FAILURES_REPORT_CAP]:
        blocks.append(TextContent(type="text", text=f"  ✗ {_batch_failure_row(f)}"))
    if len(failures) > _BATCH_FAILURES_REPORT_CAP:
        blocks.append(
            TextContent(
                type="text",
                text=f"  … {len(failures) - _BATCH_FAILURES_REPORT_CAP} more failures",
            ),
        )
    return blocks


class _BatchGuard:
    """One batch's durable write guard (batch_write_guard; r0b2 b1880dc0-d97).
    ``arm`` is the engine's before_write hook: it commits the guard before the
    first write or raises (the engine then writes nothing). ``settle`` runs
    after the engine returned; if it fails the guards stay ARMED and become
    UNCERTAIN on the next probe (blocking until a fresh disk read)."""

    def __init__(self, project_root: Path) -> None:
        import uuid

        self.project_root = project_root
        self.batch_id = uuid.uuid4().hex
        self.paths: list[str] = []
        self.armed = False
        self.settle_error = ""

    def arm(self, paths: list[str]) -> bool:
        from .batch_write_guard import arm

        arm(self.project_root, self.batch_id, list(paths))
        self.paths, self.armed = list(paths), True
        return True

    def settle(self, result: dict[str, Any]) -> None:
        if not self.armed:
            return
        from .batch_write_guard import settle

        if result.get("commit_state") == "partial_unknown":
            written = [str(p) for p in result.get("written_paths") or []]
            failed = str(result.get("failed_path") or "")
            uncertain = [failed] if failed else []
        elif result.get("commit_state") == "none":
            written, uncertain = [], []  # refused after arming (e.g. stale source): nothing written
        else:
            written, uncertain = list(self.paths), []
        try:
            settle(self.project_root, self.batch_id, written_paths=written, uncertain_paths=uncertain)
        except Exception as exc:  # noqa: BLE001 - guards stay blocking; reported
            self.settle_error = str(exc)


def _verify_index_rows(project_root: Path, paths: list[str]) -> tuple[list[str], list[str]]:
    """(verified, unverified): a path is verified only when its index row
    matches the bytes on disk (batch_write_guard.verify_index_row); its
    durable dirt is then cleared. Unverified paths stay dirty for every
    process until a verified reindex."""
    from .batch_write_guard import mark_index_verified, verify_index_row

    verified: list[str] = []
    unverified: list[str] = []
    for path in paths:
        try:
            ok = verify_index_row(project_root, path) and mark_index_verified(project_root, path)
        except Exception:  # noqa: BLE001 - unverified, stays dirty
            ok = False
        (verified if ok else unverified).append(path)
    return verified, unverified


def _batch_partial_write_result(
    hub: Any,
    project_root: Path,
    result: dict[str, Any],
    *,
    tool_name: str,
    label: str,
    started_at: float,
    post_edit_reindex_and_grant: Any,
    evict_known_exact_path: Any,
    guard: _BatchGuard,
    session_id: str | None,
) -> Any:
    """The tool result for a batch whose writes stopped part-way
    (commit_state "partial_unknown"; r0b2 66a50b92-ccb, b1880dc0-d97).

    Receipt: applied / failed / total, written_paths, failed_path,
    failed_path_may_be_modified and each edit's written / write_failed /
    may_be_modified. Edit guard: the failed file is UNCERTAIN in the durable
    guard store - every identified session's next edit of it is refused until
    that session re-reads it from disk (ai_get_lines / ai_read_raw). Index:
    each written file is reindexed through post_edit_reindex_and_grant with
    its grant evicted; the failed file is evicted, never granted, reindexed
    from the bytes on disk, and gets no edit receipt. "reindexed" means the
    row was VERIFIED against disk; anything else is reindex_unverified and
    stays durably dirty (index-backed reads in every process say so). The
    process-local known-stale flag is set too, and labelled as such.
    """
    from .project_index_sitter import mark_index_known_stale

    mark_index_known_stale(project_root)
    written = [str(p) for p in result.get("written_paths") or []]
    failed_path = str(result.get("failed_path") or "")
    for path in written:
        try:
            post_edit_reindex_and_grant(hub, project_root, tool_name, path, evict_known_path=True)
        except Exception:  # noqa: BLE001 - verification below decides what is reported
            pass
    if failed_path:
        if evict_known_exact_path is not None:
            try:
                evict_known_exact_path(hub, project_root, failed_path)
            except Exception:  # noqa: BLE001 - hygiene only; the guard is the edit gate
                pass
        try:
            hub.code.sync_code_files(project_root, paths=[failed_path], incremental=True)
        except Exception:  # noqa: BLE001 - verification below decides what is reported
            pass
    verified, unverified = _verify_index_rows(project_root, [*written, *([failed_path] if failed_path else [])])
    edits = [
        {
            "index": i,
            "path": str(r.get("path") or ""),
            "written": bool(r.get("written")),
            "write_failed": bool(r.get("write_failed")),
            "may_be_modified": bool(r.get("may_be_modified")),
        }
        for i, r in enumerate(result.get("results") or [])
        if isinstance(r, dict)
    ]
    applied, total = int(result.get("applied") or 0), int(result.get("total") or len(edits))
    if guard.settle_error:
        edit_guard = "armed_until_recovery"
    elif session_id:
        edit_guard = "enforced"
    else:
        edit_guard = "not_enforced_unidentified_caller"
    text = (
        f"❌ {label}: the write of `{failed_path}` failed and it MAY BE MODIFIED; "
        f"already written: {', '.join(written) or 'nothing'} ({applied} of {total} edits). "
        f"Re-read `{failed_path}` from disk (ai_get_lines) before editing it again - edits of it are "
        "refused until then."
        + (f" Index rows not verified: {', '.join(unverified)}." if unverified else "")
    )
    return edit_result(
        content_blocks=[TextContent(type="text", text=text)],
        structured={
            "ok": False,
            "stage": str(result.get("stage") or "write"),
            "reason": str(result.get("reason") or "batch.write_failed"),
            "error": str(result.get("error") or "write failed part-way"),
            "commit_state": "partial_unknown",
            "applied": applied,
            "failed": int(result.get("failed") or 0),
            "total": total,
            "written_paths": written,
            "failed_path": failed_path,
            "failed_path_may_be_modified": bool(result.get("failed_path_may_be_modified", True)),
            "edits": edits,
            "edit_guard": edit_guard,
            **({"guard_settle_error": guard.settle_error} if guard.settle_error else {}),
            "index": {
                "reindexed": verified,
                "reindex_unverified": unverified,
                "granted": [],
                "known_stale": True,
                "known_stale_scope": "this_process",
                "durable_dirty": unverified,
            },
        },
        project_root=project_root,
        tool_name=tool_name,
        started_at=started_at,
    )


def _write_guard_refusal(project_root: Path, path: str, session_id: str) -> str | None:
    """The edit side of the durable batch write guard: a reason to refuse
    editing ``path`` for ``session_id``, or None. Unreadable store -> refuse."""
    try:
        from .batch_write_guard import blocked

        state = blocked(project_root, path, str(session_id))
    except Exception:  # noqa: BLE001 - unknown is not a pass
        state = None
    if state is False:
        return None
    if state is None:
        return (
            f"`{path}`: the batch write guard could not be read, so whether a batch write to it "
            "finished cannot be checked - edit refused; retry"
        )
    return (
        f"`{path}`: a batch write to it did not finish cleanly (it may be torn or partly old) - "
        "re-read it from disk with ai_get_lines or ai_read_raw before editing it"
    )

#: DRT-07 policy key. The read-grounding evidence store is the project sqlite;
#: the failure this is about is overwhelmingly TRANSIENT (79 `database is
#: locked` errors measured in one day of concurrent lanes), which is why the
#: default refusal names a RETRY rather than an operator repair -- and why an
#: operator who is stuck can still set `degraded_allow` and keep working with a
#: stamped, non-grounded verdict instead of being bricked.
_GROUNDING_POLICY_KEY = "security.read_grounding_evidence_unavailable"


def _grounding_unavailable_verdict(
    project_root: Path,
    *,
    target: str,
    cause: BaseException,
    retry_hint: str,
) -> tuple[bool, str]:
    """DRT-07 — "COULD NOT CHECK" IS NOT "CHECKED AND CLEAN".

    Both grounding helpers used to end an evidence-store failure with

        except Exception:
            return True, "events-unavailable"

    i.e. "I cannot determine whether this agent read the target" spelled as
    "the edit is grounded", on an ENFORCEMENT check, with a reason string the
    callers never looked at. Backlog #893 has carried it as open/critical.

    The replacement refuses by default and the reason carries the marker, the
    exception type and message, and the route -- so the refusal can never be
    mistaken for a grounded pass (``evidence_authority.is_unavailable_reason``)
    and never becomes an unattributed "no".
    """
    from .evidence_authority import (
        POLICY_CLOSED,
        POLICY_DEGRADED,
        POLICY_OPEN,
        format_unavailable_reason,
        resolve_unavailable_policy,
    )

    policy = resolve_unavailable_policy(
        _GROUNDING_POLICY_KEY, project_root, default=POLICY_CLOSED
    )
    reason = format_unavailable_reason(
        axis=f"read_before_edit:{target}",
        cause=cause,
        recovery=(
            f"The evidence store is the project sqlite and this failure is "
            f"usually transient (lock contention): RETRY the edit. If it "
            f"persists, {retry_hint} and check the execution_events store; an "
            f"operator can set {_GROUNDING_POLICY_KEY}=degraded_allow to "
            f"proceed with an explicitly UNGROUNDED verdict."
        ),
        policy=policy,
    )
    if policy in (POLICY_DEGRADED, POLICY_OPEN):
        # Allowed, but the reason still carries the marker. A caller that logs
        # or renders the reason -- or asks is_unavailable_reason -- can tell
        # this from "file was read this session". POLICY_OPEN is byte-for-byte
        # the old behaviour except that it is now a CHOICE with a name.
        return True, reason
    return False, reason


def _grounding_refusal_structured(reason: str, path: str) -> dict[str, Any]:
    """Structured verdict for a read-before-edit refusal.

    The MACHINE-READABLE half of DRT-07. The three single-edit doors used to
    emit `{ok, error, path}` only, so a host that renders structured_content
    (or any programmatic caller) could not tell "you never read this file" from
    "we could not find out whether you read this file" -- the second needs a
    RETRY, the first needs a read. `is_unavailable_reason` is the single
    authority on which one this is; the token is derived from it, never typed
    twice.
    """
    from .evidence_authority import is_unavailable_reason

    blocked_by = (
        "evidence_authority_unavailable"
        if is_unavailable_reason(reason)
        else "edit_not_grounded"
    )
    return {"ok": False, "error": reason, "path": path, "blocked_by": blocked_by}


def _identity_refusal(reason: str, path: str) -> str:
    """The edit-gate refusal for a caller whose IDENTITY could not be
    established, or "" when the empty session means something else.

    IDENTITY FAILS CLOSED (operator 2026-09-29). An empty managed session used
    to mean only "this project is unmanaged -> allow". Under caller authority
    it can also mean "we do not know who is calling" (no identity, a scoped
    request without one, or an asserted id that is not the caller's), and
    allowing THAT let an unidentified caller edit a file it never read
    (measured: the edit applied). Those reasons refuse.
    """
    from .managed_mode_service import is_identity_failure

    if not is_identity_failure(reason):
        return ""
    return (
        f"edit refused: the caller's identity could not be established ({reason}), "
        f"so there is no session whose reads could ground an edit of `{path}`. "
        "Every caller has one host identity -- a window reaches AIDOCS through "
        "its own shim; bind it with ai_session(mode='connect')."
    )


def register_code_edit_tools(
    *,
    server: Any,
    hub: Any,
    runtime: Any = None,
    post_edit_reindex_and_grant: Any,
    file_get_lines: Any,
    file_read_raw: Any,
    file_create_file: Any,
    file_edit_lines: Any,
    file_batch_edit: Any,
    file_str_replace: Any,
    file_batch_str_replace: Any,
    anchor_replace: Any,
    available_config_edit_modes: Any,
    self_edit_available_in_profile: Any,
    release_turn_edit_lock: Any = None,
    evict_known_exact_path: Any = None,
) -> None:
    def _session_or_none(project_root: Path) -> str | None:
        from .managed_mode_service import explain_managed_session

        try:
            session_id, _why = explain_managed_session(hub.managed_mode, project_root)
        except Exception:  # noqa: BLE001
            return None
        return str(session_id) if session_id else None

    def _place(project_root: Path, path: str, tool_name: str) -> dict[str, Any]:
        """The caller's write placement for ``path`` (write_placement, #1316).
        Every write tool resolves each target here first; the returned
        ``path`` is the one every later gate and the file engine see."""
        from . import write_placement

        return write_placement.resolve_write_path(project_root, path, tool=tool_name)

    def _placement_refusal(
        project_root: Path, placed: dict[str, Any], tool_name: str, started_at: float | None = None
    ) -> Any:
        from .write_placement import WRITE_OUTSIDE_WORKTREE

        return edit_result(
            content_blocks=[TextContent(type="text", text=f"❌ {placed['refusal']}")],
            structured={
                "ok": False,
                "error": placed["refusal"],
                "blocked_by": WRITE_OUTSIDE_WORKTREE,
                "path": placed["path"],
            },
            project_root=project_root,
            tool_name=tool_name,
            started_at=started_at,
        )

    def _guard_read_begin(project_root: Path, rel: str | None) -> tuple[list[int], str | None] | None:
        """Disk-read side of the batch write guard, at the START of the read:
        the UNCERTAIN guards on ``rel`` (an in-flight write is excluded) and
        the file's content fingerprint now."""
        if not rel:
            return None
        try:
            from .batch_write_guard import file_fingerprint, read_begin

            ids = read_begin(project_root, rel)
            if not ids:
                return None
            return ids, file_fingerprint(project_root, rel)
        except Exception:  # noqa: BLE001 - nothing will be cleared
            return None

    def _guard_read_clear(project_root: Path, begun: tuple[list[int], str | None] | None, rel: str | None,
                          **coverage: Any) -> None:
        """After a SUCCESSFUL disk read: record what this session has seen of
        the file (``start``/``end``/``total`` lines, or ``full``) - only if
        the file had the SAME content fingerprint before and after the read,
        so the read saw one version. The guards stop blocking it once its
        reads of one version cover the whole file."""
        if not begun or not rel:
            return
        ids, before = begun
        from .managed_mode_service import explain_managed_session

        try:
            from .batch_write_guard import clear, file_fingerprint

            after = file_fingerprint(project_root, rel)
            if before is None or after != before:
                return  # the file changed during the read: it proves nothing
            session_id, _why = explain_managed_session(hub.managed_mode, project_root)
            if session_id:
                clear(project_root, ids, str(session_id), fingerprint=after, **coverage)
        except Exception:  # noqa: BLE001 - not cleared: the guard keeps blocking
            pass

    def _file_was_read(project_root: Path, path: str) -> tuple[bool, str]:
        """Looser sibling of _lines_were_read: any ai_get_lines /
        ai_get_symbol_snippet / ai_bundle on this path in the
        current session counts. Used by string-match edits where the
        line range isn't knowable up front (the engine matches
        old_str at runtime).
        """
        from .managed_mode_service import explain_managed_session

        session_id, _mm_reason = explain_managed_session(hub.managed_mode, project_root)
        if not session_id:
            refusal = _identity_refusal(_mm_reason, path)
            if refusal:
                return False, refusal
            # Keep the two reasons distinct: "the binding names no usable
            # session" is not the same story as "this project is unmanaged".
            names_no_session = _mm_reason.startswith("stale_bind:") or (
                _mm_reason == "managed_binding_names_no_session"
            )
            return True, ("no-session" if names_no_session else "unmanaged")
        target = path.replace("\\", "/").lstrip("/")
        # Durable batch write guard (r0b2 b1880dc0-d97): read evidence from
        # before an unfinished batch write is void, in every session.
        guard_reason = _write_guard_refusal(project_root, target, session_id)
        if guard_reason:
            return False, guard_reason
        try:
            # Query by path substring so reads from before MCP restart
            # still count — execution_events is persistent. Limit 200
            # is generous enough for long sessions while staying fast.
            events = hub.execution.list_events(
                project_root,
                query=target,
                session_id=session_id,
                limit=200,
            )
        except Exception as exc:  # noqa: BLE001 - DRT-07: unknown is not a pass
            return _grounding_unavailable_verdict(
                project_root,
                target=target,
                cause=exc,
                retry_hint="the file-level grounding query could not run",
            )
        # #893: which of these paths did a write actually LAND on. An edit
        # tool's completion row is written even when the edit was refused.
        applied_paths = _applied_edit_paths(events)
        _READ_TOOLS = {
            "ai_get_lines",
            "ai_get_symbol_snippet",
            "ai_bundle",
            "ai_slop",
            # File-level read evidence: ai_get_outline returns the
            # symbol+line index and ai_get_symbol_info returns
            # signatures/properties. Neither returns full body, so
            # they only count for file-level reads (the snippet
            # fallback path); they are NOT eligible to satisfy the
            # line-range coverage check above. (#13 item 1, #58.)
            "ai_get_outline",
            "ai_get_symbol_info",
            # #78 (Phoenix 2026-05-10): a successful edit/create
            # proves the agent has the content loaded — downstream
            # str_replace shouldn't have to re-read just to satisfy
            # the gate. "Wrote it = read it" semantics. Edit-evidence
            # covers FILE-LEVEL only; the line-range coverage check
            # (_lines_were_read) still requires an explicit
            # ai_get_lines for sparse range proofs.
            "ai_str_replace",
            "ai_anchor_replace",
            "ai_edit_lines",
            "ai_insert_lines",
            "ai_batch_str_replace",
            "ai_batch_edit",
            "ai_create_file",
            "ai_replace",
        }
        # 2026-05-17 fix (Empire Q5): the pre-tool audit middleware
        # records a `tool_call_started` event BEFORE the gate runs.
        # Without this filter the gate counts the in-flight call's
        # own started-event as proof the file was read → chicken-and-
        # egg, gate bypassed. Only events that report a completion
        # status (applied/completed/success) count as evidence —
        # 'started' events do NOT.
        _COMPLETED_STATUSES = {"applied", "completed", "success", "completed_ok"}
        # #88: consume the canonical evidence model (structured `evidence`
        # stamp preferred; legacy target_path/line_range payloads convert via
        # evidence_from_payload — one release of fallback).
        from .read_evidence import evidence_from_payload, evidence_is_file_level

        for ev in events:
            if not isinstance(ev, dict):
                continue
            if str(ev.get("capability_name") or "") not in _READ_TOOLS:
                continue
            if str(ev.get("status") or "").lower() not in _COMPLETED_STATUSES:
                continue
            payload = ev.get("payload")
            if not isinstance(payload, dict):
                continue
            evidence = evidence_from_payload(payload)
            if not evidence_is_file_level(evidence):
                continue
            ev_path = str(evidence.get("path") or "")
            if ev_path != target:
                continue
            # #893: an edit tool's completion row is written even when the
            # edit was REFUSED or matched nothing, so it proves a read only
            # when a write actually landed on this path.
            if (
                str(ev.get("capability_name") or "") in _EDIT_EVIDENCE_TOOLS
                and ev_path not in applied_paths
            ):
                continue
            return True, "file was read this session"
        # Name the session the evidence was filed under. Law 311bf3e6: the
        # remedy has to be reachable, and "read it first" is unreachable
        # advice when the reader and the recorder disagree about WHICH
        # session that is -- saying which one turns an unexplainable refusal
        # into a diagnosable one.
        return False, (
            f"edit not grounded: no read of `{target}` in session `{session_id}` "
            f"(the session read evidence is filed under "
            f"{_evidence_filed_under(hub, project_root, target, session_id)}). "
            f"Read it first — "
            f"ai_get_symbol_snippet(path='{target}', symbol=...) or ai_get_lines."
        )

    def _lines_were_read(project_root: Path, path: str, start: int, end: int) -> tuple[bool, str]:
        """Check execution_events for a recent ai_get_lines call on
        `path` whose range covers [start, end].

        Stops "read line 1, edit lines 50-300" attacks: edits must
        prove the agent has actually seen the content being replaced.
        Returns (covered, reason). Walks last 100 events for the
        active session; the read window is intentionally generous
        (per-turn semantics) so agents don't have to re-read between
        diagnose and patch.
        """
        from .managed_mode_service import explain_managed_session

        session_id, _mm_reason = explain_managed_session(hub.managed_mode, project_root)
        if not session_id:
            refusal = _identity_refusal(_mm_reason, path)
            if refusal:
                return False, refusal
            # Keep the two reasons distinct: "the binding names no usable
            # session" is not the same story as "this project is unmanaged".
            names_no_session = _mm_reason.startswith("stale_bind:") or (
                _mm_reason == "managed_binding_names_no_session"
            )
            return True, ("no-session" if names_no_session else "unmanaged")
        target = path.replace("\\", "/").lstrip("/")
        # Durable batch write guard (r0b2 b1880dc0-d97): read evidence from
        # before an unfinished batch write is void, in every session.
        guard_reason = _write_guard_refusal(project_root, target, session_id)
        if guard_reason:
            return False, guard_reason
        try:
            # Query by path substring so reads from before MCP restart
            # still count — execution_events is persistent. Limit 200
            # is generous enough for long sessions while staying fast.
            events = hub.execution.list_events(
                project_root,
                query=target,
                session_id=session_id,
                limit=200,
            )
        except Exception as exc:  # noqa: BLE001 - DRT-07: unknown is not a pass
            return _grounding_unavailable_verdict(
                project_root,
                target=f"{target}:L{start}-L{end}",
                cause=exc,
                retry_hint="the line-range grounding query could not run",
            )
        # #893: see _applied_edit_paths -- a refused edit is not a read.
        applied_paths = _applied_edit_paths(events)
        # #391 freshness: a covering read only grounds a LINE-NUMBER edit if the
        # file has not drifted since that read. Every read event stamps
        # read_file_mtime_ns (mcp_server.payload_summary); a read is FRESH iff
        # its stamp still equals the file's current mtime_ns. read -> drift ->
        # edit-with-stale-line-numbers (the exact failure this refuses) leaves a
        # covering read whose stamp no longer matches. If the file can't be
        # statted we can't prove drift, so we don't block on freshness (the edit
        # itself fails on a missing file).
        try:
            current_mtime_ns: int | None = (project_root / target).stat().st_mtime_ns
        except Exception:
            current_mtime_ns = None

        def _read_freshness(payload: dict[str, Any]) -> tuple[bool | None, bool]:
            """(is_fresh, is_stamped). is_fresh is None when unknowable."""
            rec = payload.get("read_file_mtime_ns")
            if rec is None:
                return None, False
            if current_mtime_ns is None:
                return True, True  # cannot verify drift -> do not block
            try:
                return int(rec) == current_mtime_ns, True
            except (TypeError, ValueError):
                return None, False

        # 2026-05-17 fix (Empire Q5): same status filter as _file_was_read —
        # pre-tool 'started' events must NOT count as evidence.
        _COMPLETED_STATUSES_LR = {"applied", "completed", "success", "completed_ok"}
        # File-level fallback set mirrors _file_was_read: any read that surfaces
        # the file's content (snippet/bundle/outline/... and a "wrote it = read
        # it" edit). #391 does NOT tighten the range-coverage relaxation here —
        # it only layers freshness on top, so a stale (drifted) read of any kind
        # stops grounding a line edit.
        _FALLBACK_READ_TOOLS = {
            "ai_get_lines",
            "ai_get_symbol_snippet",
            "ai_bundle",
            "ai_slop",
            "ai_get_outline",
            "ai_get_symbol_info",
            "ai_str_replace",
            "ai_anchor_replace",
            "ai_edit_lines",
            "ai_insert_lines",
            "ai_batch_str_replace",
            "ai_batch_edit",
            "ai_create_file",
            "ai_replace",
        }
        # #88: range proof via the canonical evidence model.
        from .read_evidence import (
            evidence_covers_range,
            evidence_from_payload,
            evidence_is_file_level,
        )

        cover_fresh = cover_stale = cover_legacy = False
        file_fresh = file_stale = file_legacy = False
        for ev in events:
            if not isinstance(ev, dict):
                continue
            if str(ev.get("status") or "").lower() not in _COMPLETED_STATUSES_LR:
                continue
            cap = str(ev.get("capability_name") or "")
            payload = ev.get("payload")
            if not isinstance(payload, dict):
                continue
            evidence = evidence_from_payload(payload)
            if not isinstance(evidence, dict) or str(evidence.get("path") or "") != target:
                continue
            fresh, stamped = _read_freshness(payload)
            # Exact line-range coverage — only ai_get_lines stamps a range.
            if cap == "ai_get_lines" and evidence_covers_range(evidence, start, end):
                if fresh is True:
                    cover_fresh = True
                elif stamped:
                    cover_stale = True
                else:
                    cover_legacy = True
            # File-level fallback (canonical "read the symbol, then edit it").
            # #893: an edit tool's completion row is written even for a REFUSED
            # or failed edit, so it grounds only when a write actually landed.
            if (
                cap in _FALLBACK_READ_TOOLS
                and evidence_is_file_level(evidence)
                and not (cap in _EDIT_EVIDENCE_TOOLS and target not in applied_paths)
            ):
                if fresh is True:
                    file_fresh = True
                elif stamped:
                    file_stale = True
                else:
                    file_legacy = True

        # Fresh proof wins.
        if cover_fresh:
            return True, "covered by fresh ai_get_lines read evidence"
        if file_fresh:
            return True, "covered by fresh indexed read (snippet/bundle)"
        # No freshness stamp anywhere on the covering reads — a pre-#391 event
        # (e.g. a session resumed across the upgrade). Preserve prior behavior
        # rather than block on data we never recorded.
        if not (cover_stale or file_stale) and (cover_legacy or file_legacy):
            return True, "covered by read evidence (pre-freshness event)"
        # We have freshness info and it says every covering read is stale.
        if cover_stale or file_stale:
            return False, (
                f"your read of `{target}` L{start}-L{end} is STALE — the file changed "
                f"since you read it, so these line numbers may point at drifted content. "
                f"Re-read before editing by line number — "
                f"ai_get_lines(path='{target}', start_line={start}, count={end - start + 1})."
            )
        return False, (
            f"no read covers `{target}` L{start}-L{end} in session `{session_id}` "
            f"(the session read evidence is filed under "
            f"{_evidence_filed_under(hub, project_root, target, session_id)}). "
            f"Read it first — "
            f"ai_get_lines(path='{target}', start_line={start}, count={end - start + 1})."
        )

    def _check_batch_grounded(
        project_root: Path,
        edits: list[Any],
        *,
        line_mode: bool,
        tool_name: str,
        started_at: float,
    ) -> Any | None:
        """Read-before-edit for the BATCH editors -- PER EDIT PATH (#893).

        ai_replace / ai_insert_lines refused an ungrounded edit while
        ai_batch_edit performed the identical edit on the identical file,
        first try. A rule one governed editor enforces and another does not
        is advisory: any agent that met a grounding refusal could satisfy the
        same intent by switching tools, and nothing in either tool's output
        said a rule had been skipped.

        PER PATH, not per call -- a batch that mixes a read file with an
        unread one must not carry the unread one through on the read one's
        evidence. Batches are atomic, so one ungrounded edit refuses the
        whole batch and nothing is written.

        Line edits get the RANGE check (_lines_were_read), the same rule
        ai_replace(mode='lines') applies; string edits get the file-level
        check (_file_was_read), the same rule ai_replace(mode='string')
        applies. The batch door gets the single-edit door's rule, not a
        weaker batch-only one.
        """
        reasons: list[str] = []
        seen: set[str] = set()
        for e in edits or []:
            if not isinstance(e, dict):
                continue
            path = str(e.get("path") or "").strip()
            if not path:
                continue
            start = e.get("start_line")
            end = e.get("end_line")
            covered = False
            reason = ""
            if line_mode and start is not None and end is not None:
                try:
                    covered, reason = _lines_were_read(
                        project_root, path, int(start), int(end)
                    )
                except (TypeError, ValueError):
                    covered, reason = _file_was_read(project_root, path)
            else:
                # Insert-shaped line edits carry no end_line, and string edits
                # match at runtime -- neither has a range knowable up front, so
                # the file-level rule is the honest one to apply.
                covered, reason = _file_was_read(project_root, path)
            if not covered and reason not in seen:
                seen.add(reason)
                reasons.append(reason)
        if not reasons:
            return None
        from .evidence_authority import is_unavailable_reason

        # DRT-07: a batch refused because the evidence store was unreachable is
        # not a batch refused because nothing was read. The #930 machine verdict
        # stays for the real thing; the outage gets its own token so a caller
        # knows to RETRY rather than to go and read twenty files.
        degraded = any(is_unavailable_reason(r) for r in reasons)
        verdict = "evidence_authority_unavailable" if degraded else "edit_not_grounded"
        head = (
            f"{len(reasons)} edit target(s) could not be PROVEN grounded"
            if degraded
            else f"{len(reasons)} edit target(s) not grounded"
        )
        msg = f"{head} — " + "; ".join(reasons)
        return edit_result(
            content_blocks=[
                TextContent(type="text", text=f"❌ {tool_name} refused: {msg}"),
            ],
            structured={
                "ok": False,
                "error": msg,
                "blocked_by": verdict,
                "reason": f"batch.{verdict}",
            },
            project_root=project_root,
            tool_name=tool_name,
            started_at=started_at,
        )

    @server.tool(
        annotations={
            "readOnlyHint": True,
            "openWorldHint": False,
            "title": "Get Code Lines",
        },
        meta={"anthropic/alwaysLoad": True},
    )
    def ai_get_lines(
        path: str,
        start_line: int = 1,
        count: int = 30,
        known_exact_path: bool = False,
        symbol: str | None = None,
    ) -> ToolResult:
        """Fallback line-range read. PREFER indexed tools FIRST.

        `symbol=<name>` is a whole-symbol shorthand: instead of
        start_line/count, the symbol's full closure-span is resolved via
        the same resolver ai_find uses and read in ONE call (raised
        ceiling for single-symbol spans).

        When possible use: `ai_get_symbol_snippet` (symbol body with
        container context), `ai_bundle(mode="file")` (whole file with
        outline), `ai_investigate` (concept → ranked snippets), or
        `ai_find` + `ai_get_symbol_info`. These return targeted content
        with no line-number drift and fewer cold reads.

        Use `ai_get_lines` only when:
        - You genuinely need a specific line range (error line N, diff hunk)
        - The file has no indexed symbols (config, markdown, toml)
        - You've already narrowed via indexed discovery and need the exact slice

        Line numbers are included in the output.
        """
        from . import read_pipeline as _rp

        project_root = resolve_project_root()
        # Slice 1 (canonical 2026-04-29): line reads route through the
        # shared read pipeline in STRICT mode. file_get_lines is a
        # project/indexed reader and accepts only project-relative
        # paths. Strict mode rejects absolute input, `..` traversal,
        # and any zone outside PROJECT_INTERNAL / MEMORY_INTERNAL up
        # front — and the indexed-read gate still fires inside
        # _rp.gate via _indexed_read_block. Approved-external roots
        # are intentionally NOT supported here; an absolute-path
        # variant would be a separate tool surface.
        gate_result = _rp.gate(
            hub,
            project_root,
            path,
            mode="strict",
            known_exact_path=known_exact_path,
        )
        if gate_result.refusal is not None:
            refusal = gate_result.refusal
            msg = (
                refusal.get("user_message")
                or refusal.get("error")
                or refusal.get("reason")
                or str(refusal)
            )
            return ToolResult(content=[TextContent(type="text", text=str(msg))])
        # Strict mode guarantees project_relative is set on allow
        # paths (path is always inside project_root). Defense-in-
        # depth: refuse rather than fall back to the raw user path.
        if gate_result.project_relative is None:
            return ToolResult(
                content=[
                    TextContent(
                        type="text",
                        text=(
                            "❌ ai_get_lines: gate produced no project-relative "
                            "form for an allowed path; refusing rather than "
                            "passing the raw user path to file_get_lines."
                        ),
                    ),
                ],
            )
        # #481 (War KK) whole-symbol shorthand: symbol= resolves through the
        # ONE resolver (code_index_store.resolve_symbol, War AW seam — never
        # a second resolver) and reads the full closure-span (decorate_hits
        # carries the #478 closure-span fix) with the raised symbol ceiling.
        max_count_kwargs: dict[str, Any] = {}
        if symbol:
            from .file_ops import MAX_SYMBOL_SPAN_LINE_COUNT

            resolved = None
            try:
                resolved = hub.code.resolve_symbol(
                    project_root,
                    symbol,
                    path=gate_result.project_relative,
                )
            except Exception:
                resolved = None
            if not resolved:
                return ToolResult(
                    content=[
                        TextContent(
                            type="text",
                            text=(
                                f"❌ ai_get_lines: symbol '{symbol}' did not "
                                f"resolve in '{gate_result.project_relative}'. "
                                "Locate it first with ai_find(query="
                                f"'{symbol}') — only direct hits resolve; "
                                "or fall back to start_line/count."
                            ),
                        ),
                    ],
                )
            try:
                decorated = hub.code.decorate_symbol_hits(
                    project_root, [dict(resolved)]
                )
                hit = decorated[0] if decorated else dict(resolved)
            except Exception:
                hit = dict(resolved)
            span_start = int(hit.get("line_number") or 1)
            span_end = int(hit.get("line_end") or span_start)
            start_line = span_start
            count = max(1, span_end - span_start + 1)
            max_count_kwargs["max_count"] = MAX_SYMBOL_SPAN_LINE_COUNT
        guard_ids = _guard_read_begin(project_root, gate_result.project_relative)
        result = file_get_lines(
            project_root,
            gate_result.project_relative,
            start_line=start_line,
            count=count,
            show_line_numbers=True,
            **max_count_kwargs,
        )
        if isinstance(result, dict) and not result.get("error"):
            _guard_read_clear(
                project_root, guard_ids, gate_result.project_relative,
                start=result.get("start"), end=result.get("end"), total=result.get("total"),
            )
        # #476a (War S/W): a successful ai_get_lines is the FIRST re-read the
        # turn-lock refusal prescribes — it must actually release the lock.
        # release_turn_edit_lock is the narrow release authority (#476
        # attempt-32 split): ai_get_lines releases the relock WITHOUT
        # minting a known_exact_paths grant — the lane-context pin
        # (test_query_gate_ux) requires a lane-owned read to leave the
        # session's granted-path set untouched. Pre-fix ai_get_lines
        # never released at all, so the advertised "re-read to unlock"
        # was a lie for this tool.
        if (
            release_turn_edit_lock is not None
            and isinstance(result, dict)
            and not result.get("error")
        ):
            try:
                release_turn_edit_lock(
                    hub, project_root, gate_result.project_relative
                )
            except Exception:
                pass
        stale = (
            hub.code.is_file_stale(project_root, gate_result.project_relative)
            if isinstance(result, dict)
            else False
        )
        # Dual-channel: TextContent per line renders in host UI, thin
        # structured_content carries pagination/stale flags for agents.
        # Debug mode (tool_output.debug + dev_mode) swaps the content
        # with the agent-facing structured view for dogfooding.
        raw_lines = result.get("lines") if isinstance(result, dict) else None
        if not isinstance(raw_lines, list) or not raw_lines:
            text = result.get("content", "") if isinstance(result, dict) else ""
            raw_lines = [line for line in str(text).split("\n")]
        structured: dict[str, Any] = {}
        # #648 (P2 provenance stamp): ai_get_lines is a gated reader
        # (read_pipeline.gate above) like ai_read_raw/pdf/excel/docx/
        # sqlite/jsonl, which all stamp requested_path/resolved_path/
        # zone onto their result. ai_get_lines used to drop the zone
        # after gating on it — carry it through so the agent can see
        # which trust zone the read resolved into.
        structured["zone"] = str(gate_result.zone)
        if isinstance(result, dict):
            if result.get("total") is not None:
                structured["total"] = result.get("total")
            if result.get("has_more"):
                structured["has_more"] = True
            if result.get("truncated"):
                structured["truncated"] = True
                if result.get("requested") is not None:
                    structured["requested"] = result.get("requested")
            if result.get("hidden_unicode_stripped"):
                structured["hidden_unicode_stripped"] = result["hidden_unicode_stripped"]
        if stale:
            structured["stale"] = True
        # The zone earns footer space only when it changes what the
        # caller may do with the bytes. A project-internal read is the
        # unremarkable default, so stamping it on EVERY read is pure
        # noise (and a raw enum repr at that). Reads that resolved
        # outside the project keep the stamp — as the zone value, not
        # the Python repr. The structured payload keeps zone always.
        meta_bits: list[str] = []
        if gate_result.zone is not PathTrustZone.PROJECT_INTERNAL:
            meta_bits.append(f"zone={gate_result.zone.value}")
        if "total" in structured:
            meta_bits.append(
                f"(total={structured['total']}"
                + (", has_more)" if structured.get("has_more") else ")"),
            )
        if structured.get("truncated"):
            # No-silent-caps law (#481): a clamped count is announced with
            # the canonical budget sentinel + the exact resume point.
            try:
                from .session_response_ledger import budget_label

                _shown = 0
                _start = _end = None
                if isinstance(result, dict):
                    _start = result.get("start")
                    _end = result.get("end")
                if isinstance(_start, int) and isinstance(_end, int):
                    _shown = max(0, _end - _start + 1)
                _requested = structured.get("requested") or _shown
                _resume = (_end + 1) if isinstance(_end, int) else start_line
                meta_bits.append(
                    budget_label(
                        _shown,
                        int(_requested),
                        f"page with start_line={_resume}",
                    )
                )
            except Exception:
                meta_bits.append("truncated")
        if structured.get("hidden_unicode_stripped"):
            meta_bits.append(f"hidden_unicode_stripped={structured['hidden_unicode_stripped']}")
        if stale:
            meta_bits.append("stale: run ai_index_sync")
        if meta_bits:
            raw_lines = list(raw_lines) + ["— " + " ".join(meta_bits)]
        # Razor first-read summary (design rule 2026-05-28).
        # When reading a .cshtml / .razor file from line 1, prepend a
        # structural banner: total line count + every partial reference
        # with its resolved file path, line count, and invocation lines.
        # The agent gets in ONE round-trip what would otherwise take
        # 5-10 ai_find / read calls to discover.
        _razor_banner = ""
        if start_line <= 1:
            try:
                from .razor_summary import razor_first_read_summary

                _razor_banner = razor_first_read_summary(
                    project_root,
                    gate_result.project_relative,
                )
            except Exception:
                _razor_banner = ""
            if _razor_banner:
                raw_lines = _razor_banner.split("\n") + ["", *list(raw_lines)]
                structured = dict(structured or {})
                structured["razor_summary"] = True

        # #62 Phase 3: prepend DNT banner once-per-session per family.
        try:
            from .dnt_banner_injector import maybe_dnt_banner_for_read

            _banner = maybe_dnt_banner_for_read(project_root, gate_result.project_relative)
        except Exception:
            _banner = ""
        if _banner:
            raw_lines = _banner.split("\n") + ["", *list(raw_lines)]
            structured = dict(structured or {})
            structured["dnt_banner"] = True
        return text_result(
            lines=raw_lines,
            structured=structured or None,
            project_root=project_root,
        )

    @server.tool(
        annotations={
            "readOnlyHint": True,
            "openWorldHint": False,
            "title": "Read Raw Bytes",
        },
    )
    def ai_read_raw(
        path: str,
        offset_bytes: int = 0,
        limit_bytes: int | None = None,
        encoding: str = "utf-8",
        known_exact_path: bool = False,
    ) -> dict[str, Any]:
        """Read a byte range of any file as text. Use for non-indexed text files (logs, CSVs, .csproj, .resx, plain configs) or when reading files too large for the line-based tools. For PDFs/Excel/docx, use the structured-parser tools. Soft cap 512KB per call; hard cap 8MB. For larger files, paginate via offset_bytes + limit_bytes."""
        from . import read_pipeline as _rp

        project_root = resolve_project_root()
        # STRICT mode (narrowed 2026-07-10): raw byte reads stay project-internal.
        # strict mode carries a host-cache carve-out (~/.claude, ~/.codex) so the
        # host-cache read gap is still closed, but generic external absolutes are
        # REFUSED (absolute_path_in_strict_mode) — the conservative posture chosen
        # over full native-Read parity. Sensitive dirs + content-secret guards
        # apply to the host-cache read via the gate's _governed_external_read.
        gate_result = _rp.gate(
            hub,
            project_root,
            path,
            mode="strict",
            known_exact_path=known_exact_path,
        )
        if gate_result.refusal is not None:
            return gate_result.refusal
        # Project-internal reads use the relative form (read_raw's contract);
        # governed-external reads (project_relative is None) use the resolved
        # absolute path the gate already validated.
        guard_ids = _guard_read_begin(project_root, gate_result.project_relative)
        result = file_read_raw(
            project_root,
            gate_result.project_relative or str(gate_result.resolved_path),
            allow_external=gate_result.project_relative is None,
            offset_bytes=offset_bytes,
            limit_bytes=limit_bytes,
            encoding=encoding,
        )
        if isinstance(result, dict) and not result.get("error"):
            # Only a COMPLETE raw read (from byte 0, nothing left) covers the file.
            _guard_read_clear(
                project_root, guard_ids, gate_result.project_relative,
                full=int(offset_bytes or 0) == 0 and not result.get("has_more") and not result.get("truncated"),
            )
        # #62 Phase 3 completion (Phoenix, 2026-05-07): the missing
        # third wire. ai_get_lines and ai_get_symbol_snippet have
        # carried the DNT banner since Phase 3; raw was the orphaned
        # tool — promised in the test docstring, never wired.
        try:
            from .dnt_banner_injector import maybe_dnt_banner_for_read

            _banner = maybe_dnt_banner_for_read(
                project_root,
                gate_result.project_relative,
            )
        except Exception:
            _banner = ""
        # Trim always: drop path/offset/limit echoes, keep payload +
        # pagination flags (content, total_bytes, has_more, truncated).
        if isinstance(result, dict):
            trimmed: dict[str, Any] = {}
            for k in ("content", "total_bytes", "total", "has_more", "truncated"):
                v = result.get(k)
                if v in (None, "", [], {}):
                    continue
                trimmed[k] = v
            trimmed["requested_path"] = gate_result.requested_path
            trimmed["resolved_path"] = str(gate_result.resolved_path)
            trimmed["zone"] = str(gate_result.zone)
            if _banner:
                trimmed["dnt_banner"] = _banner
            return trimmed or result
        return result

    def _structured_error(tool_name: str, exc: BaseException) -> dict[str, Any]:
        """Wrap parser exceptions in a structured payload. FileNotFoundError /
        ValueError / ModuleNotFoundError from the parser module carry
        actionable messages already — surface them verbatim.
        """
        return {
            "error": f"{tool_name}: {exc}",
            "error_type": type(exc).__name__,
        }

    @server.tool(
        annotations={
            "readOnlyHint": True,
            "openWorldHint": False,
            "title": "Read PDF",
        },
    )
    def ai_read_pdf(
        path: str,
        pages: str = "",
        mode: str = "text",
        known_exact_path: bool = False,
    ) -> dict[str, Any]:
        """Extract text/tables from a PDF. mode: 'text' | 'text_and_tables'. pages: "1-5,8" or "" for all (max 50). Requires the 'office' extra."""
        from . import read_pipeline as _rp

        project_root = resolve_project_root()
        gate_result = _rp.gate(
            hub,
            project_root,
            path,
            mode="zoned",
            known_exact_path=known_exact_path,
        )
        if gate_result.refusal is not None:
            return gate_result.refusal
        try:
            out = structured_file_parsers.read_pdf(
                str(gate_result.resolved_path),
                pages=pages,
                mode=mode,
            )
            out["requested_path"] = gate_result.requested_path
            out["resolved_path"] = str(gate_result.resolved_path)
            out["zone"] = str(gate_result.zone)
            return out
        except (FileNotFoundError, ValueError, ModuleNotFoundError) as exc:
            return _structured_error("ai_read_pdf", exc)

    @server.tool(
        annotations={
            "readOnlyHint": True,
            "openWorldHint": False,
            "title": "Read Excel",
        },
    )
    def ai_read_excel(
        path: str,
        mode: str = "outline",
        sheet: str = "",
        cell: str = "",
        query: str = "",
        known_exact_path: bool = False,
    ) -> dict[str, Any]:
        """Inspect an Excel workbook (read-only). Modes: 'outline' (sheets+headers), 'sheet' (rows, max 500, needs sheet), 'formulas' (needs sheet), 'trace' (parse formula at sheet!cell). Requires the 'office' extra."""
        from . import read_pipeline as _rp

        project_root = resolve_project_root()
        gate_result = _rp.gate(
            hub,
            project_root,
            path,
            mode="zoned",
            known_exact_path=known_exact_path,
        )
        if gate_result.refusal is not None:
            return gate_result.refusal
        try:
            out = structured_file_parsers.read_excel(
                str(gate_result.resolved_path),
                mode=mode,
                sheet=sheet,
                cell=cell,
                query=query,
            )
            out["requested_path"] = gate_result.requested_path
            out["resolved_path"] = str(gate_result.resolved_path)
            out["zone"] = str(gate_result.zone)
            return out
        except (FileNotFoundError, ValueError, ModuleNotFoundError) as exc:
            return _structured_error("ai_read_excel", exc)

    @server.tool(
        annotations={
            "readOnlyHint": True,
            "openWorldHint": False,
            "title": "Read DOCX",
        },
    )
    def ai_read_docx(
        path: str,
        sections: str = "",
        known_exact_path: bool = False,
    ) -> dict[str, Any]:
        """Extract paragraphs and tables from a .docx in document order. 'sections' is an optional "1-3" range limiting output to the first N Heading-1 sections. Requires the 'office' extra."""
        from . import read_pipeline as _rp

        project_root = resolve_project_root()
        gate_result = _rp.gate(
            hub,
            project_root,
            path,
            mode="zoned",
            known_exact_path=known_exact_path,
        )
        if gate_result.refusal is not None:
            return gate_result.refusal
        try:
            out = structured_file_parsers.read_docx(
                str(gate_result.resolved_path),
                sections=sections,
            )
            out["requested_path"] = gate_result.requested_path
            out["resolved_path"] = str(gate_result.resolved_path)
            out["zone"] = str(gate_result.zone)
            return out
        except (FileNotFoundError, ValueError, ModuleNotFoundError) as exc:
            return _structured_error("ai_read_docx", exc)

    @server.tool(
        annotations={
            "readOnlyHint": True,
            "openWorldHint": False,
            "title": "Read SQLite",
        },
    )
    def ai_read_sqlite(
        path: str,
        mode: str = "tables",
        table: str = "",
        query: str = "",
        limit: int = 100,
        known_exact_path: bool = False,
    ) -> dict[str, Any]:
        """Inspect or query a SQLite file (read-only). Modes: 'tables' (names+row counts), 'schema' (CREATE stmts, optionally filtered by table), 'query' (SELECT-only, capped at `limit`)."""
        from . import read_pipeline as _rp

        project_root = resolve_project_root()
        gate_result = _rp.gate(
            hub,
            project_root,
            path,
            mode="zoned",
            known_exact_path=known_exact_path,
        )
        if gate_result.refusal is not None:
            return gate_result.refusal
        # #222 leak 2: the path gate above is satisfied by WHERE the file
        # sits; this asks what it CARRIES. An empire ledger relocated via
        # AIDOCS_EMPIRE_DB passes the former and must still fail the latter.
        # Runs before every mode — 'tables' and 'schema' expose the soul
        # store's shape, 'query' its rows.
        soul_refusal = _rp.sovereign_soul_db_block(gate_result.resolved_path)
        if soul_refusal is not None:
            return soul_refusal
        try:
            out = structured_file_parsers.read_sqlite(
                str(gate_result.resolved_path),
                mode=mode,
                table=table,
                query=query,
                limit=limit,
            )
            out["requested_path"] = gate_result.requested_path
            out["resolved_path"] = str(gate_result.resolved_path)
            out["zone"] = str(gate_result.zone)
            return out
        except (FileNotFoundError, ValueError, ModuleNotFoundError) as exc:
            return _structured_error("ai_read_sqlite", exc)

    @server.tool(
        annotations={
            "readOnlyHint": True,
            "openWorldHint": False,
            "title": "Read JSONL",
        },
    )
    def ai_read_jsonl(
        path: str,
        where: dict[str, Any] | None = None,
        select: list[str] | None = None,
        content_contains: str = "",
        offset: int = 0,
        limit: int = 50,
        known_exact_path: bool = False,
        since: str = "",
        until: str = "",
    ) -> dict[str, Any]:
        """Stream a JSONL file with field-level filter + projection.

        `where` is dotted-path=value exact-match pairs; a row must match ALL pairs.
        `select` projects specific dotted paths per row (e.g. 'message.role'); None returns full objects.
        `content_contains` is a pre-parse substring pre-filter for speed on big files.
        `since` / `until` bound the row `timestamp` (ISO-8601, or relative '30h'/'2d' back from now);
        with either set, rows lacking a parseable timestamp are excluded and counted in `untimed_skipped`.
        Returns {path, rows, row_count, scanned_lines, invalid_lines, matched_total, truncated, offset, limit}.
        Designed for Claude Code session jsonl (~/.claude/projects/<this project's slug>/*.jsonl) and MCP telemetry streams where blob reads would waste context.
        """
        from . import read_pipeline as _rp

        project_root = resolve_project_root()
        gate_result = _rp.gate(
            hub,
            project_root,
            path,
            mode="zoned",
            known_exact_path=known_exact_path,
        )
        if gate_result.refusal is not None:
            return gate_result.refusal
        try:
            out = structured_file_parsers.read_jsonl(
                str(gate_result.resolved_path),
                where=where,
                select=select,
                content_contains=content_contains or None,
                offset=offset,
                limit=limit,
                since=since or None,
                until=until or None,
            )
            out["requested_path"] = gate_result.requested_path
            out["resolved_path"] = str(gate_result.resolved_path)
            out["zone"] = str(gate_result.zone)
            return out
        except (FileNotFoundError, ValueError) as exc:
            return _structured_error("ai_read_jsonl", exc)

    @server.tool(
        annotations={
            "destructiveHint": True,
            "openWorldHint": False,
            "title": "Create File",
        },
    )
    def ai_create_file(
        path: str,
        content: str,
        config_edit_mode: str | None = None,
        ack_memory_ids: list[int] | None = None,
        ack_drawer_ids: list[str] | None = None,
    ) -> Any:
        """Create a new file at a relative path with exact content."""
        _t0_create_file = time.perf_counter()
        project_root = resolve_project_root()
        placed = _place(project_root, path, "ai_create_file")
        if not placed["ok"]:
            return _placement_refusal(project_root, placed, "ai_create_file", _t0_create_file)
        path = placed["path"]
        gate = require_active_task(hub, project_root, "ai_create_file")
        if gate is not None:
            return gate
        mem_gate = _check_anchored_memory(
            project_root,
            paths=[path],
            ack_memory_ids=ack_memory_ids,
            ack_drawer_ids=ack_drawer_ids,
            tool_name="ai_create_file",
        )
        if mem_gate is not None:
            return mem_gate
        # #62-E: NO DNT cite gate on create — DNT protects EXISTING load-bearing
        # files against edits; creating a new file isn't an edit to a protected
        # file (find_family_by_path would be a no-op for a fresh path anyway).
        # The delete-then-recreate vector belongs to ai_delete gating, not here.
        # Slice 1 (canonical 2026-04-29): MCP-direct enforcement.
        # Run AccessGate / tool_policy / heuristic_judge / freeze /
        # needs_confirmation via the shared cascade BEFORE the tool
        # touches disk. Without this, a non-CC host bypassed every
        # gate except require_active_task — the verification artifact
        # called this out as the highest-blast-radius edit gap.
        from .gate_tool import enforce_tool_call

        enforce = enforce_tool_call(
            hub,
            project_root,
            "ai_create_file",
            {"path": path, "content": content},
            fail_closed=True,
            include_freeze=True,
            runtime=runtime,
        )
        if enforce.refusal is not None:
            refusal = enforce.refusal
            blocked_by = str(refusal.get("blocked_by", "denied"))
            reason = str(refusal.get("reason", "tool refused"))
            return edit_result(
                content_blocks=[
                    TextContent(
                        type="text",
                        text=f"❌ create_file refused: {reason}",
                    ),
                ],
                structured={
                    "ok": False,
                    "error": reason,
                    "blocked_by": blocked_by,
                    "freeze_state": refusal.get("freeze_state"),
                    "path": path,
                },
                project_root=project_root,
                tool_name="ai_create_file",
                started_at=_t0_create_file,
            )
        result = file_create_file(
            project_root,
            path,
            content,
            config_edit_mode=config_edit_mode,
        )
        if result.get("success"):
            reindex = post_edit_reindex_and_grant(
                hub,
                project_root,
                "ai_create_file",
                str(result.get("path") or path),
            )
            if not reindex.get("ok"):
                err = str(reindex.get("error") or "post-edit index refresh failed")
                return edit_result(
                    content_blocks=[
                        TextContent(
                            type="text",
                            text=f"❌ create_file: `{path}` — file modified. index refresh fail: {err}. Indexed reads may be stale.",
                        ),
                    ],
                    structured={"ok": False, "error": err, "path": str(result.get("path") or path)},
                    project_root=project_root,
                    tool_name="ai_create_file",
                    started_at=_t0_create_file,
                )
            blocks = render_create_file(
                path=str(result.get("path") or path),
                line_count=len((content or "").splitlines()),
                byte_count=int(result.get("bytes_written") or len((content or "").encode("utf-8"))),
            )
            return edit_result(
                content_blocks=blocks,
                structured={"ok": True},
                project_root=project_root,
                tool_name="ai_create_file",
                started_at=_t0_create_file,
            )
        err = str(result.get("error") or "create_file failed")
        return edit_result(
            content_blocks=[TextContent(type="text", text=f"❌ create_file: `{path}` — {err}")],
            structured={"ok": False, "error": err, "path": path},
            project_root=project_root,
            tool_name="ai_create_file",
            started_at=_t0_create_file,
        )

    @server.tool(
        annotations={
            # Doctrine 2026-05-29 (Empire-directed seal): destructiveHint=
            # False — the carve-out that previously pinned this True
            # "until the gate-proof tests land" is now CLOSED. The
            # proofs the carve-out was waiting for now exist:
            #   - live read-pipeline proof that AccessGate /
            #     enforce_tool_call consults the .TRASH/ classifier on
            #     raw Read/Grep/Write/ai_get_lines paths;
            #   - native Claude PreToolUse trash-gate proof that the
            #     host-side hook refuses .TRASH/** before the call lands.
            # AIDOCS owns confirmation: trash-based recovery, quota
            # refusal (now fail-CLOSED, not (0,0)-open), idempotency,
            # forbidden-basename block, audit chain, and the registry-
            # layer confirm=TWO_PHASE with the speakable, voice-friendly
            # "confirm delete" phrase the operator must echo (the path
            # stays in the human summary, never in the spoken token).
            # Host annotations are UX hints only — see outer_gate_
            # catalog.py:_annotations and test_outer_gate_tools_list_
            # metadata for the surface-wide contract.
            "destructiveHint": False,
            "openWorldHint": False,
            "title": "Delete File",
        },
    )
    def ai_delete(
        path: Annotated[
            str,
            Field(
                description=(
                    "Project-relative path to delete. Absolute paths are "
                    "refused; the path resolves against the selected "
                    "project root. Single file only — no glob, no batch, "
                    "no directory tree. Required for mode='delete'; for "
                    "mode='restore' it is an optional destination override."
                ),
            ),
        ] = "",
        reason: Annotated[
            str,
            Field(
                description=(
                    "Why the file is being deleted (operator-visible in "
                    'the audit log). Should be specific — "dead import '
                    'after refactor" / "orphan generated artifact", '
                    'not "cleanup". Required for mode="delete"; optional '
                    "for mode='restore'."
                ),
            ),
        ] = "",
        mode: Annotated[
            str,
            Field(
                description=(
                    "'delete' (default) moves the file to .TRASH/. "
                    "'restore' moves a trash entry back: pass trash_id; "
                    "path is optional (destination override — defaults "
                    "to the original path from the delete audit event)."
                ),
            ),
        ] = "delete",
        trash_id: Annotated[
            str,
            Field(
                description=(
                    "mode='restore' only: the .TRASH/... id returned by "
                    "the original delete."
                ),
            ),
        ] = "",
    ) -> Any:
        """Delete a single project-relative file by moving it to the
        project's `.TRASH/` directory.

        Trash-based: the file lands at
        `.TRASH/<YYYY-MM-DD>/<hex>-<basename>` and is recoverable via
        `ai_delete(mode="restore", trash_id=...)` — governed, audited,
        collision- and scope-checked (#385). Regenerable cache/build
        artifacts are hard-deleted instead and are NOT recoverable.

        Refuses with typed errors on:
          - absolute or ../-escape paths
          - reserved prefixes (.git/, .MEMORY/, .TRASH/, .aidocs/,
            .github/, .venv/, node_modules/)
          - forbidden basenames (.env*, credentials, id_rsa/ed25519,
            authorized_keys, AIDOCS release trust files)
          - directories (single-file invariant)
          - files over the size ceiling (25 MB default, configurable
            via `delete.max_trash_bytes`)

        Idempotent across kill+respawn within the configured window
        (15 min default, `delete.idempotency_window_minutes`): if the
        target is missing AND a recent matching `file_deleted` event
        exists, returns the prior trash_id deterministically.

        Built 2026-05-27 per the design at
        ``.MEMORY/sessions/2026-04-22-oc-plugin-testing/plans/lane-control-architecture.md``.
        """
        _t0_delete = time.perf_counter()
        project_root = resolve_project_root()
        placed = _place(project_root, path, "ai_delete")
        if not placed["ok"]:
            return _placement_refusal(project_root, placed, "ai_delete", _t0_delete)
        path = placed["path"]
        gate = require_active_task(hub, project_root, "ai_delete")
        if gate is not None:
            return gate

        mode = (mode or "delete").strip().lower()
        # Mode/arg validation up front — typed errors, no side effects.
        arg_error: str | None = None
        if mode not in ("delete", "restore"):
            arg_error = f"unknown mode {mode!r}; use 'delete' or 'restore'"
        elif mode == "delete" and not (path or "").strip():
            arg_error = "mode='delete' requires path"
        elif mode == "delete" and not (reason or "").strip():
            arg_error = "mode='delete' requires reason (audit-visible)"
        elif mode == "restore" and not (trash_id or "").strip():
            arg_error = "mode='restore' requires trash_id (returned by the original delete)"
        if arg_error is not None:
            return edit_result(
                content_blocks=[
                    TextContent(type="text", text=f"❌ ai_delete: {arg_error}"),
                ],
                structured={"ok": False, "error": "bad_arguments", "error_message": arg_error},
                project_root=project_root,
                tool_name="ai_delete",
                started_at=_t0_delete,
            )

        # Run the full gate cascade — protected_paths_classifier,
        # heuristic_judge, freeze, RBAC — before touching the file.
        # The service has its own typed refusals for design-specific
        # rules (size ceiling, reserved prefixes, forbidden basenames,
        # idempotency); the cascade catches everything else.
        from .gate_tool import enforce_tool_call

        enforce = enforce_tool_call(
            hub,
            project_root,
            "ai_delete",
            {"path": path, "reason": reason, "mode": mode, "trash_id": trash_id},
            fail_closed=True,
            include_freeze=True,
            runtime=runtime,
        )
        if enforce.refusal is not None:
            refusal = enforce.refusal
            blocked_by = str(refusal.get("blocked_by", "denied"))
            reason_text = str(refusal.get("reason", "tool refused"))
            return edit_result(
                content_blocks=[
                    TextContent(
                        type="text",
                        text=f"❌ ai_delete refused: {reason_text}",
                    ),
                ],
                structured={
                    "ok": False,
                    "error": reason_text,
                    "blocked_by": blocked_by,
                    "freeze_state": refusal.get("freeze_state"),
                    "path": path,
                },
                project_root=project_root,
                tool_name="ai_delete",
                started_at=_t0_delete,
            )

        # Resolve the managed session id (for audit + idempotency
        # window queries). On unmanaged projects this is empty — the
        # service handles the empty-session case gracefully (skips
        # idempotency check, still records refusal events).
        session_id = ""
        try:
            from .managed_mode_service import resolve_managed_session

            session_id = resolve_managed_session(hub.managed_mode, project_root)
        except Exception:
            session_id = ""

        from .file_delete_service import FileDeleteService

        service = FileDeleteService(hub)
        if mode == "restore":
            result = service.restore(
                project_root=project_root,
                trash_id=trash_id,
                path=(path or None),
                reason=reason,
                session_id=session_id,
                actor="agent",
                tool_name="ai_delete",
            )
        else:
            result = service.delete(
                project_root=project_root,
                path=path,
                reason=reason,
                session_id=session_id,
                actor="agent",
                tool_name="ai_delete",
            )

        if not result.ok:
            err_msg = result.error_message or result.error or "delete refused"
            return edit_result(
                content_blocks=[
                    TextContent(
                        type="text",
                        text=f"❌ ai_delete: `{path}` — {err_msg}",
                    ),
                ],
                structured=result.to_dict(),
                project_root=project_root,
                tool_name="ai_delete",
                started_at=_t0_delete,
            )

        # On a successful delete the index drops the file. ai_create_file
        # uses post_edit_reindex_and_grant to keep the index in sync;
        # for delete we surface the gone-file event through the index
        # the same way. Best-effort — a stale index entry is a soft
        # inconvenience (the file is gone; ai_find returns a now-broken
        # pointer until next sync), not a security issue.
        try:
            post_edit_reindex_and_grant(
                hub,
                project_root,
                "ai_delete",
                result.rel_posix or path,
            )
        except Exception:
            pass

        # Success message branches on how the operation actually ended
        # (#386): a hard-deleted regenerable must never advertise a
        # restore path, and trashed files point at the governed restore
        # (#385), not a raw `mv` the shell floor would refuse anyway.
        if result.already_deleted:
            msg = (
                f"✓ ai_delete: `{result.rel_posix}` — already trashed "
                f"(idempotent repeat). prior trash_id={result.trash_id}"
            )
        elif result.disposition == "restored":
            msg = (
                f"✓ ai_delete(restore): `{result.trash_id}` → "
                f"`{result.rel_posix}` ({result.size_bytes} bytes)"
            )
        elif result.disposition == "hard_deleted":
            msg = (
                f"✓ ai_delete: `{result.rel_posix}` permanently deleted "
                f"({result.size_bytes} bytes; regenerable — "
                f"{result.regenerable_reason}). Not recoverable."
            )
        else:
            msg = (
                f"✓ ai_delete: `{result.rel_posix}` → `{result.trash_id}` "
                f"({result.size_bytes} bytes). Recover via: "
                f'`ai_delete(mode="restore", trash_id="{result.trash_id}")`'
            )
        return edit_result(
            content_blocks=[TextContent(type="text", text=msg)],
            structured=result.to_dict(),
            project_root=project_root,
            tool_name="ai_delete",
            started_at=_t0_delete,
        )

    @server.tool(
        annotations={
            "readOnlyHint": False,
            # FALSE, matching the twins' measured reason (tool_interface
            # :2160-2166): a host card on a MULTI-MODE tool cannot be honest —
            # `create` is not destructive and `restore` is recovery — and
            # stacking one on AIDOCS' own two-phase was measured to make a tool
            # unreachable rather than guarded. The confirmation lives in
            # confirm_modes, where it can name exactly `rename` and `delete`.
            "destructiveHint": False,
            "openWorldHint": False,
            "title": "File",
        },
    )
    def ai_file(
        mode: Annotated[
            str,
            Field(
                description=(
                    "'create' (new file), 'rename' (move within the project), "
                    "'delete' (to .TRASH/), 'restore' (bring one back)."
                ),
            ),
        ] = "",
        path: Annotated[
            str,
            Field(
                description=(
                    "Project-relative path. create/delete: the target. "
                    "rename: the SOURCE. restore: optional destination "
                    "override."
                ),
            ),
        ] = "",
        to: Annotated[
            str,
            Field(description="mode='rename' only: the destination path."),
        ] = "",
        content: Annotated[
            str,
            Field(description="mode='create' only: the exact file content."),
        ] = "",
        reason: Annotated[
            str,
            Field(
                description=(
                    "Why. Required for delete and rename (operator-visible in "
                    'the audit log). Be specific — "renamed to match the '
                    'surviving verb", not "cleanup".'
                ),
            ),
        ] = "",
        trash_id: Annotated[
            str,
            Field(description="mode='restore' only: the id the delete returned."),
        ] = "",
        config_edit_mode: str | None = None,
        ack_memory_ids: list[int] | None = None,
        ack_drawer_ids: list[str] | None = None,
    ) -> Any:
        """One tool for a file's IDENTITY and EXISTENCE — create, rename,
        delete, restore (#958).

        BUILT BECAUSE A RENAME HAD NO GOVERNED PATH AT ALL. `git mv` is refused
        by the edit gate (a shell write "bypasses every gate by hitting the FS
        at OS level") and no rename service existed, so the only route was
        create+delete — which rewrites the whole file through the model and
        risks silent transcription drift on files nobody re-reads.

        DELEGATES TO THE SIBLING TOOLS rather than reimplementing them, which is
        what makes the fold safe: create/delete/restore call ai_create_file and
        ai_delete directly, inheriting their active-task gate, grounding checks,
        reindex, audit rows and refusal surface unchanged. Only `rename` is new
        code, and even its validation is FileDeleteService's ladder re-run —
        against BOTH endpoints, because a destination is an attack surface a
        deletion does not have (the same call that moves a file out of a
        reserved prefix could move one in).
        """
        m = (mode or "").strip().lower()
        # Both endpoints are placed before any mode runs; the delegated
        # siblings resolve again, which is a no-op for a placed path.
        _file_root = resolve_project_root()
        for _which in ("path", "to"):
            placed = _place(_file_root, path if _which == "path" else to, "ai_file")
            if not placed["ok"]:
                return _placement_refusal(_file_root, placed, "ai_file")
            if _which == "path":
                path = placed["path"]
            else:
                to = placed["path"]
        # CALL THE SIBLINGS' SYNC BODIES, NOT THEIR REGISTERED BINDINGS. The
        # names `ai_create_file` / `ai_delete` in this scope are what
        # `@server.tool(...)` returned, and the universal cancel-safety offload
        # registers every sync tool as an `async def offloaded` wrapper. Called
        # from here (a sync body already running in a worker thread) they
        # returned an UNAWAITED coroutine: the sibling never ran and the caller
        # got "<coroutine object ...>" with no error (2026-09-22). Every wrapper
        # on that chain is one of the server.tool patches and keeps
        # `__wrapped__`, so unwrapping reaches the undecorated body; this call's
        # OWN wrapper still does the thread offload and the notification drain,
        # once, for the whole ai_file call.
        if m == "create":
            return _sync_body(ai_create_file)(
                path=path,
                content=content,
                config_edit_mode=config_edit_mode,
                ack_memory_ids=ack_memory_ids,
                ack_drawer_ids=ack_drawer_ids,
            )
        if m in ("delete", "restore"):
            return _sync_body(ai_delete)(path=path, reason=reason, mode=m, trash_id=trash_id)
        if m != "rename":
            return edit_result(
                content_blocks=[
                    TextContent(
                        type="text",
                        text=(
                            f"❌ ai_file: unknown mode {mode!r} "
                            "(create|rename|delete|restore)"
                        ),
                    ),
                ],
                structured={"ok": False, "error": "unknown_mode"},
            )

        _t0_file = time.perf_counter()
        project_root = resolve_project_root()
        gate = require_active_task(hub, project_root, "ai_file")
        if gate is not None:
            return gate

        if not (path or "").strip() or not (to or "").strip():
            return edit_result(
                content_blocks=[
                    TextContent(
                        type="text",
                        text="❌ ai_file(rename) requires path (source) and to (destination)",
                    ),
                ],
                structured={"ok": False, "error": "missing_argument"},
            )
        if not (reason or "").strip():
            # Same bar ai_delete sets: a move that leaves no trace of WHY is the
            # one a forensic reader cannot reconstruct, and a rename leaves even
            # less behind than a delete (no .TRASH entry to find).
            return edit_result(
                content_blocks=[
                    TextContent(
                        type="text",
                        text="❌ ai_file(rename) requires reason (audit-visible)",
                    ),
                ],
                structured={"ok": False, "error": "missing_argument"},
            )

        from .file_rename_service import FileRenameService

        result = FileRenameService(hub).rename(project_root, path, to, reason=reason)
        if not result.ok:
            return edit_result(
                content_blocks=[
                    TextContent(
                        type="text",
                        text=f"❌ ai_file(rename): {result.error_message}",
                    ),
                ],
                structured=result.to_dict(),
                project_root=project_root,
                tool_name="ai_file",
                started_at=_t0_file,
            )

        # BOTH ENDPOINTS REINDEX. The index keys on path: reindexing only the
        # destination leaves the SOURCE name resolvable in ai_find, pointing at
        # a file that is no longer there — the stale-authority failure #956 was
        # filed for. evict_known_path on the source because that path must never
        # be treated as a fresh read again.
        post_edit_reindex_and_grant(
            hub, project_root, "ai_file", result.src, evict_known_path=True
        )
        post_edit_reindex_and_grant(hub, project_root, "ai_file", result.dst)

        msg = f"✓ ai_file(rename): `{result.src}` → `{result.dst}`"
        if result.anchored_memories:
            # Surfaced, not fatal: the rename succeeded, and these anchors now
            # point at a path that no longer exists. Saying so is the only
            # chance the caller gets — unlike a delete, a rename looks from the
            # outside like nothing happened.
            msg += (
                f"\n⚠ {len(result.anchored_memories)} anchored memory/ies still "
                f"reference the OLD path; re-anchor them: "
                + ", ".join(
                    str(a.get("target_path") or "?")
                    for a in result.anchored_memories[:5]
                )
            )
        return edit_result(
            content_blocks=[TextContent(type="text", text=msg)],
            structured=result.to_dict(),
            project_root=project_root,
            tool_name="ai_file",
            started_at=_t0_file,
        )

    def _check_turn_edited(project_root: Path, path: str, tool_name: str, edit_span: int | None = None) -> dict[str, Any] | None:
        """Return a rejection result if this file was already line-edited this turn, else None.
        Sequential line-based edits to the same file corrupt line numbers. Force the agent
        to batch instead. ai_batch_edit, ai_replace(mode='string'), and ai_batch_str_replace
        bypass this check — they handle ordering internally or use line-independent matching.
        """
        try:
            from .managed_mode_service import explain_managed_session, identity_failure_refuses

            session_id, why_no_session = explain_managed_session(hub.managed_mode, project_root)
            if not session_id:
                # Fail-open audit #18 (identity recut 2026-09-29): an
                # UNIDENTIFIED caller on a commissioned project is refused, not
                # waved past the lock as "unmanaged". (Its edit is also refused
                # upstream by _file_was_read; this is defence in depth.)
                if identity_failure_refuses(why_no_session, project_root):
                    return _identity_refusal(why_no_session, str(path))
                return None
            canonical = str(path).replace("\\", "/").strip()
            newly_added = hub.query_gate.add_turn_edited_file(project_root, session_id, canonical)
            if newly_added:
                return None
            # Two ways past the lock (the file was already line-edited this turn):
            #  - A SHORT edit shifts few lines, so the stale-view risk is small — allow it
            #    (edit.line_edit_relock_free_span, dashboard-tunable; 0 disables).
            #  - A fresh READ of the file releases the lock entirely (see
            #    _grant_known_exact_path_read) since the agent now has current line numbers.
            from .config import get_setting as _get_setting

            try:
                _free = int(_get_setting("edit.line_edit_relock_free_span", project_root=project_root, default=10) or 0)
            except (TypeError, ValueError):
                _free = 10
            if edit_span is not None and _free > 0 and edit_span <= _free:
                return None
            # #476a: machine-readable refusal envelope (#474) — name the
            # rule, the state that refused, and the action that unblocks.
            return {
                "success": False,
                "error": (
                    f"`{canonical}` was line-edited this turn (line numbers shifted). Re-read it to "
                    f"unlock — ai_get_lines / ai_bundle / ai_get_symbol_snippet (a targeted range is "
                    f"fine) — or use ai_replace(mode='string') / ai_batch_edit. Short edits (<={_free} lines) pass; "
                    f"resets next prompt."
                ),
                "path": canonical,
                "tool": tool_name,
                "rule_id": "line_edit_turn_lock",
                "state": {
                    "edit_span": edit_span,
                    "free_span": _free,
                },
                "next_action": (
                    f"ai_get_lines(path='{canonical}', ...) — a fresh read of this "
                    f"file releases the lock for it this turn"
                ),
            }
        except Exception:
            return None

    def _check_anchored_memory(
        project_root: Path,
        *,
        paths: list[str],
        symbol_name: str = "",
        ack_memory_ids: list[int] | None = None,
        ack_drawer_ids: list[str] | None = None,
        tool_name: str = "edit",
    ) -> dict[str, Any] | None:
        """Anchored-memory + palace gate. Returns a refusal dict if
        anchored memory_store routes OR palace drawer anchors exist on
        the target(s) and are not all acked; else returns None.

        RFC-4 Phase B: this wrapper now delegates to the unified
        ``check_edit_memory_gate(hub=...)``, which composes memory_store
        blockers with palace blockers (exact_symbol / operator_pinned
        confidence tiers). The hammer routes through the palace gate.

        Single ack_memory_ids list = ALL memory_store route ids across
        all paths; single ack_drawer_ids list = ALL palace drawer ids
        across all paths. The refusal payload always names the full
        id set so one retry with the right acks unblocks.
        """
        unique_paths = list(dict.fromkeys(p for p in (paths or []) if p))
        if not unique_paths and not symbol_name:
            return None

        primary = unique_paths[0] if unique_paths else ""
        per_path_refusals: list[tuple[str, dict[str, Any]]] = []
        combined_unacked_mem: list[int] = []
        combined_needed_drawers: list[str] = []
        combined_mem_paths: list[str] = []
        blocked_by_set: set[str] = set()

        from .dnt_edit_gate import map_worktree_path
        from .write_placement import WRITE_OUTSIDE_WORKTREE, LeaseMappingError

        for fp in unique_paths or [""]:
            sym = symbol_name if fp == primary else ""
            # A copy inside a registered worktree is governed by the memories
            # anchored to its repo-relative path; under a verified lease that
            # path comes from the lease, and a path it cannot key is refused.
            try:
                mapped, in_worktree = map_worktree_path(project_root, fp) if fp else (fp, "")
            except LeaseMappingError as exc:
                return {
                    "ok": False,
                    "success": False,
                    "error": f"❌ {tool_name} refused: {exc}",
                    "blocked_by": WRITE_OUTSIDE_WORKTREE,
                    "tool": tool_name,
                    "path": fp,
                }
            gr = check_edit_memory_gate(
                project_root,
                file_path=mapped if in_worktree else fp,
                symbol_name=sym,
                ack_memory_ids=ack_memory_ids,
                ack_drawer_ids=ack_drawer_ids,
                tool_name=tool_name,
                hub=hub,
            )
            if gr.allowed:
                continue
            r = gr.refusal or {}
            per_path_refusals.append((fp, dict(r)))
            blocked_by_set.add(str(r.get("blocked_by", "anchored_memory")))
            combined_unacked_mem.extend(r.get("unacked_memory_ids") or [])
            combined_needed_drawers.extend(r.get("ack_drawer_ids_needed") or [])
            combined_mem_paths.extend(r.get("memory_paths") or [])

        if not per_path_refusals:
            return None

        # Multi-path aggregate: rebuild the error TEXT so every refused
        # path's id surface appears in one message. Single-path keeps
        # the underlying gate's text verbatim.
        if len(per_path_refusals) == 1:
            error_text = str(per_path_refusals[0][1].get("error") or "")
        else:
            chunks = []
            for fp, r in per_path_refusals:
                err = str(r.get("error") or "").strip()
                if err:
                    chunks.append(f"[{fp}]\n{err}")
            error_text = "REFUSED across {n} paths:\n{body}".format(
                n=len(per_path_refusals),
                body="\n\n".join(chunks),
            )

        # blocked_by composition: if any path was palace-blocked, surface
        # that; otherwise the memory-store label wins.
        if "palace_anchored_memory" in blocked_by_set and "anchored_memory" in blocked_by_set:
            blocked_by = "anchored_memory+palace_anchored_memory"
        elif "palace_anchored_memory" in blocked_by_set:
            blocked_by = "palace_anchored_memory"
        else:
            blocked_by = "anchored_memory"

        refusal_dict: dict[str, Any] = {
            "ok": False,
            "success": False,
            "error": error_text,
            "blocked_by": blocked_by,
            "tool": tool_name,
        }
        if combined_unacked_mem:
            refusal_dict["unacked_memory_ids"] = sorted(set(combined_unacked_mem))
        if combined_needed_drawers:
            refusal_dict["ack_drawer_ids_needed"] = sorted(set(combined_needed_drawers))
        if combined_mem_paths:
            refusal_dict["memory_paths"] = sorted(set(combined_mem_paths))
        return refusal_dict

    def _check_dnt_cite(
        project_root: Path,
        *,
        paths: list[str],
        dnt_cite: str | None = None,
        tool_name: str = "edit",
    ) -> dict[str, Any] | None:
        """#62 Surface E — pre-edit DNT cite gate. When an edit targets a file
        that belongs to a DNT family publishing structured ``dnt-allow`` lines,
        the edit must CITE (via ``dnt_cite=``) an allow line that covers it;
        otherwise refuse with the dnt-id + the allowed actions so one retry with
        the right citation unblocks.

        Bounded blast radius: a NO-OP for any path not in a DNT family, and for
        families with no ``dnt-allow`` lines (the read-banner + forbid lines
        still inform; we never hard-block a file that publishes no allowable
        action). FAIL CLOSED (r0b2 fb72b895-69e): when the DNT lookup or the
        target's header read fails, the edit is REFUSED with the remedy named -
        a registry glitch or an unreadable file must never let an edit bypass a
        protection. The authority is the file's CURRENT bytes: one bounded,
        uncached head read per target per check (dnt_family_for_edit), never
        stat + row hash (a same-size rewrite in one mtime tick can add a header
        or tighten dnt-allow). The read-side banner (surface D) already told
        the agent this file is protected; E turns the prose runbook ("STOP,
        cite the dnt-allow line, or ask") into an enforced gate.
        """
        unique_paths = list(dict.fromkeys(p for p in (paths or []) if p))
        if not unique_paths:
            return None
        cite = (dnt_cite or "").strip().lower()

        def _check_failed(fp: str, exc: BaseException) -> dict[str, Any]:
            return {
                "ok": False,
                "success": False,
                "error": (
                    f"❌ {tool_name} refused: the DNT protection of `{fp}` could not be checked "
                    f"({type(exc).__name__}: {exc}). The edit is refused rather than risk bypassing a "
                    "protection. Remedy: retry once the file is readable (close whatever holds it) and the "
                    "protected-file registry is available; ai_protect(mode='get') shows the protection."
                ),
                "blocked_by": "dnt_check_failed",
                "tool": tool_name,
                "path": fp,
            }

        try:
            from .dnt_registry_sync import dnt_family_for_edit
            from .protected_file_registry_store import ProtectedFileRegistryStore

            store = ProtectedFileRegistryStore()
        except Exception as exc:  # noqa: BLE001 - fail CLOSED: no registry, no edit
            return _check_failed(unique_paths[0], exc)
        for fp in unique_paths:
            od_header = None
            try:
                fam = None
                hit = dnt_family_for_edit(project_root, fp, registry=store)
                if hit is not None:
                    fam, od_header = (hit[0], hit[1]), hit[2]
            except Exception as exc:  # noqa: BLE001 - fail CLOSED per path
                return _check_failed(fp, exc)
            if not fam or not fam[0]:
                continue
            dnt_id = fam[0]
            try:
                master = store.get_family_master(project_root, dnt_id)
            except Exception as exc:  # noqa: BLE001 - fail CLOSED
                return _check_failed(fp, exc)
            if od_header is not None and fam[1] == "master":
                # this file IS the master and was just read: its CURRENT
                # dnt-allow lines govern (not a registry row that may lag)
                allow_src = list(od_header.allow)
            else:
                allow_src = list(master.allow_list) if master else []
            allow_list = [a for a in allow_src if a.strip()]
            if not allow_list:
                # No allowable action published → not a self-serve cite gate.
                continue
            # A cite must non-trivially match one allow line (either direction,
            # case-insensitive substring). A too-short cite can never unlock.
            covered = len(cite) >= 4 and any(
                (cite in a.lower() or a.lower() in cite) for a in allow_list
            )
            if covered:
                continue
            allowed_render = "\n".join(f"  - {a}" for a in allow_list)
            error_text = (
                f"❌ {tool_name} refused: `{fp}` is protected by DNT family "
                f"`{dnt_id}`. Edits to a DNT file must cite the dnt-allow line "
                f'that covers the change (pass dnt_cite="…").\n'
                f"Allowed actions:\n{allowed_render}\n"
                f"Cite the dnt-allow line that covers this edit, or ask the operator."
            )
            return {
                "ok": False,
                "success": False,
                "error": error_text,
                "blocked_by": "dnt_protected",
                "tool": tool_name,
                "dnt_id": dnt_id,
                "path": fp,
                "allow_list": allow_list,
            }
        return None

    @server.tool(
        annotations={
            "destructiveHint": True,
            "openWorldHint": False,
            "title": "Insert Lines",
        },
    )
    def ai_insert_lines(
        path: str,
        before_line: int,
        content: str,
        config_edit_mode: Literal["explicit_user_permitted"] | None = None,
        ack_memory_ids: list[int] | None = None,
        ack_drawer_ids: list[str] | None = None,
        dnt_cite: str | None = None,
    ) -> Any:
        """Insert content before a specific line. Clearer than ai_replace(mode='lines') insert mode."""
        _t0_insert = time.perf_counter()
        project_root = resolve_project_root()
        placed = _place(project_root, path, "ai_insert_lines")
        if not placed["ok"]:
            return _placement_refusal(project_root, placed, "ai_insert_lines", _t0_insert)
        path = placed["path"]
        gate = require_active_task(hub, project_root, "ai_insert_lines")
        if gate is not None:
            return gate
        rejection = _check_turn_edited(project_root, path, "ai_insert_lines", content.count("\n") + 1)
        mem_gate = _check_anchored_memory(
            project_root,
            paths=[path],
            ack_memory_ids=ack_memory_ids,
            ack_drawer_ids=ack_drawer_ids,
            tool_name="ai_insert_lines",
        )
        if mem_gate is not None:
            return mem_gate
        dnt_gate = _check_dnt_cite(
            project_root, paths=[path], dnt_cite=dnt_cite, tool_name="ai_insert_lines"
        )
        if dnt_gate is not None:
            return dnt_gate
        if rejection is not None:
            return rejection
        # #90: read-evidence gate. Inserting before an unread line is a blind
        # edit — the agent has no proof it knows what lies around `before_line`.
        # Mirror ai_str_replace / ai_replace: require prior read of the file.
        covered, reason = _file_was_read(project_root, path)
        if not covered:
            return edit_result(
                content_blocks=[
                    TextContent(
                        type="text",
                        text=f"❌ insert_lines refused: {reason}",
                    ),
                ],
                structured=_grounding_refusal_structured(reason, path),
                project_root=project_root,
                tool_name="ai_insert_lines",
                started_at=_t0_insert,
            )
        result = file_edit_lines(
            project_root,
            path,
            start_line=before_line,
            end_line=before_line - 1,
            new_content=content,
            mode="insert",
            config_edit_mode=config_edit_mode,
        )
        if result.get("success"):
            # evict_known_path=True per design rule 2026-05-12: insert
            # shifts every line after `before_line`, so the agent's cached
            # known_exact_path is stale. Force a re-read before next line op.
            reindex = post_edit_reindex_and_grant(
                hub,
                project_root,
                "ai_insert_lines",
                str(result.get("path") or path),
                evict_known_path=True,
            )
            if not reindex.get("ok"):
                err = str(reindex.get("error") or "post-edit index refresh failed")
                return edit_result(
                    content_blocks=[
                        TextContent(
                            type="text",
                            text=f"❌ insert_lines: `{path}` @ L{before_line} — file modified. index refresh fail: {err}. Indexed reads may be stale.",
                        ),
                    ],
                    structured={"ok": False, "error": err, "path": str(result.get("path") or path)},
                    project_root=project_root,
                    tool_name="ai_insert_lines",
                    started_at=_t0_insert,
                )
            blocks = render_insert_lines(
                path=str(result.get("path") or path),
                start_line=before_line,
                inserted_content=content or "",
                lines_added=int(result.get("lines_added") or 0),
            )
            return edit_result(
                content_blocks=blocks,
                structured={"ok": True},
                project_root=project_root,
                tool_name="ai_insert_lines",
                started_at=_t0_insert,
            )
        err = str(result.get("error") or "insert_lines failed")
        return edit_result(
            content_blocks=[
                TextContent(
                    type="text", text=f"❌ insert_lines: `{path}` @ L{before_line} — {err}"
                ),
            ],
            structured={"ok": False, "error": err, "path": path},
            project_root=project_root,
            tool_name="ai_insert_lines",
            started_at=_t0_insert,
        )

    # Internal helper. Tool surface removed — ai_replace(mode='lines')
    # (granted-only) and ai_replace(mode='symbol') (auto-derived span)
    # are the public doors. Body kept callable from ai_replace dispatch.
    def ai_edit_lines(
        path: str,
        start_line: int,
        end_line: int,
        new_content: str,
        expect: str | None = None,
        dry_run: bool = False,
        mode: str = "auto",
        config_edit_mode: str | None = None,
        dnt_cite: str | None = None,
    ) -> Any:
        _t0_edit = time.perf_counter()
        """Last-resort line-range edit. PREFER content-matched edits FIRST.

        Better tools for most edits:
        - `ai_replace(mode='string')` / `ai_batch_str_replace` — match on content,
          not line numbers. Immune to line-drift, survives concurrent
          edits, works across turns.
        - `ai_anchor_replace` — content-addressed block replacement,
          ideal when the target is distinctive but larger than str_replace
          can handle cleanly.
        - `ai_batch_edit` — multiple line-ranged edits in one call,
          sorted bottom-up internally so line numbers stay consistent.

        Use `ai_replace(mode='lines')` only when:
        - Target is unambiguous by line range AND not by content
          (e.g., trailing whitespace cleanup, reformatting a known range)
        - None of str_replace / anchor_replace / batch_edit can express it
        - You've read the target range in this session

        HARD LIMITS: Only one `ai_replace(mode='lines')` / `ai_insert_lines` call
        per file per turn. Sequential line-based edits corrupt line
        numbers. Use `ai_batch_edit` for multi-edit runs. Resets on
        next user prompt. Requires prior read of the target range."""
        project_root = resolve_project_root()
        if not dry_run:
            gate = require_active_task(hub, project_root, "ai_edit_lines")
            if gate is not None:
                return gate
            dnt_gate = _check_dnt_cite(
                project_root, paths=[path], dnt_cite=dnt_cite, tool_name="ai_edit_lines"
            )
            if dnt_gate is not None:
                return dnt_gate
            rejection = _check_turn_edited(project_root, path, "ai_edit_lines", max(0, end_line - start_line) + 1)
            if rejection is not None:
                return rejection
            # Edit-must-have-read: refuse if the agent hasn't called
            # ai_get_lines covering [start_line, end_line] on this
            # file in the current session. Stops "read line 1, edit
            # lines 50-300" — agents can only modify what they've
            # actually seen. Dry runs exempt (they're previews).
            covered, reason = _lines_were_read(project_root, path, int(start_line), int(end_line))
            if not covered:
                return edit_result(
                    content_blocks=[
                        TextContent(
                            type="text",
                            text=f"❌ edit_lines refused: {reason}",
                        ),
                    ],
                    structured=_grounding_refusal_structured(reason, path),
                    project_root=project_root,
                    tool_name="ai_edit_lines",
                    started_at=_t0_edit,
                )
        result = file_edit_lines(
            project_root,
            path,
            start_line=start_line,
            end_line=end_line,
            new_content=new_content,
            expect=expect,
            dry_run=dry_run,
            mode=mode,
            config_edit_mode=config_edit_mode,
        )
        if result.get("success") and not result.get("dry_run"):
            # evict_known_path=True per design rule 2026-05-12: line-range
            # edit shifts everything after start_line. Forces re-read.
            reindex = post_edit_reindex_and_grant(
                hub,
                project_root,
                "ai_edit_lines",
                str(result.get("path") or path),
                evict_known_path=True,
            )
            if not reindex.get("ok"):
                err = str(reindex.get("error") or "post-edit index refresh failed")
                return edit_result(
                    content_blocks=[
                        TextContent(
                            type="text",
                            text=f"❌ edit_lines: `{path}` L{start_line}-L{end_line} — file modified. index refresh fail: {err}. Indexed reads may be stale.",
                        ),
                    ],
                    structured={"ok": False, "error": err, "path": str(result.get("path") or path)},
                    project_root=project_root,
                    tool_name="ai_edit_lines",
                    started_at=_t0_edit,
                )
        if not result.get("success"):
            err = str(result.get("error") or "edit_lines failed")
            fail_blocks: list[TextContent] = [
                TextContent(
                    type="text",
                    text=f"❌ edit_lines: `{path}` L{start_line}-L{end_line} — {err}",
                ),
            ]
            # If the engine returned a diff preview (expect mismatch), show it.
            if result.get("old_content"):
                fail_blocks.append(TextContent(type="text", text="current (expected mismatch):"))
                fail_blocks.append(TextContent(type="text", text="```"))
                for ln in str(result.get("old_content") or "").splitlines()[:20]:
                    fail_blocks.append(TextContent(type="text", text=ln))
                fail_blocks.append(TextContent(type="text", text="```"))
            return edit_result(
                content_blocks=fail_blocks,
                structured={"ok": False, "error": err, "path": path},
                project_root=project_root,
                tool_name="ai_edit_lines",
                started_at=_t0_edit,
            )
        # Dual-channel: TextContent blocks render the diff in the host
        # UI for the user; structured_content stays minimal so the
        # agent sees only an ok/dry_run ack.
        blocks = render_edit_diff(
            path=str(result.get("path") or path),
            start_line=int(result.get("start_line") or start_line),
            end_line=int(result.get("end_line") or end_line),
            old_content=str(result.get("old_content") or ""),
            new_content=str(result.get("new_content") or ""),
            lines_removed=int(result.get("lines_removed") or 0),
            lines_added=int(result.get("lines_added") or 0),
            dry_run=bool(result.get("dry_run")),
        )
        return edit_result(
            content_blocks=blocks,
            structured={"ok": True, "dry_run": bool(result.get("dry_run"))},
            project_root=project_root,
            tool_name="ai_edit_lines",
        )

    @server.tool(
        annotations={
            "destructiveHint": True,
            "openWorldHint": False,
            "title": "Batch Edit",
        },
    )
    def ai_batch_edit(
        edits: list[dict[str, Any]],
        mode: Literal["line", "string"] = "line",
        dry_run: bool = False,
        atomic: bool = True,
        config_edit_mode: str | None = None,
        large_batch_confirm: bool = False,
        ack_memory_ids: list[int] | None = None,
        ack_drawer_ids: list[str] | None = None,
        dnt_cite: str | None = None,
    ) -> Any:
        _t0_batch = time.perf_counter()
        """Apply multiple edits atomically across one or more files.

        mode='line'   — line-range edits: [{path, start_line, end_line, new_content, mode?(insert|replace|auto), expect?}].
        mode='string' — string-match replacements: [{path, old_string, new_string}].

        Line edits are strict: unknown/misspelled fields are rejected, and
        new_content must be present (pass new_content='' to delete a range).

        dry_run is honoured on mode='line' ONLY. mode='string' cannot
        preview, so it REFUSES dry_run=True rather than silently applying
        the edits (#540) — a safety flag is never downgraded to a write.

        Batches above 10 edits require large_batch_confirm=True as a
        guard against typo-amplification (e.g. wrong search pattern
        affecting far more sites than intended).
        """
        # Every edit's target is placed before either mode runs; one refused
        # path refuses the whole batch.
        _batch_root = resolve_project_root()
        if isinstance(edits, list):
            placed_edits: list[Any] = []
            for edit in edits:
                if isinstance(edit, dict) and "path" in edit:
                    placed = _place(_batch_root, str(edit.get("path") or ""), "ai_batch_edit")
                    if not placed["ok"]:
                        return _placement_refusal(_batch_root, placed, "ai_batch_edit", _t0_batch)
                    if placed["placed"]:
                        edit = {**edit, "path": placed["path"]}
                placed_edits.append(edit)
            edits = placed_edits
        # mode='string' reuses the string-match batch engine (was the standalone
        # ai_batch_str_replace tool, now folded in — one batch tool, two modes).
        if mode == "string":
            # #540: the string engine has no dry_run — neither
            # ai_batch_str_replace nor file_ops.batch_str_replace takes the
            # flag. Dropping it at this switch and applying anyway turned
            # every PREVIEW request into a real write, and repeated
            # "previews" compounded the mutation. An unsupported SAFETY flag
            # must fail closed: refuse, name the alternative, write nothing.
            if dry_run:
                project_root = resolve_project_root()
                msg = (
                    "dry_run is not supported for mode='string' — refusing rather "
                    "than applying the edits. Preview with mode='line' (dry_run is "
                    "honoured there), or re-run mode='string' without dry_run to apply."
                )
                return edit_result(
                    content_blocks=[
                        TextContent(type="text", text=f"❌ batch_edit: {msg}"),
                    ],
                    structured={
                        "ok": False,
                        "error": msg,
                        "blocked_by": "dry_run_unsupported",
                        "reason": "batch.dry_run_unsupported",
                        "mode": "string",
                    },
                    project_root=project_root,
                    tool_name="ai_batch_edit",
                    started_at=_t0_batch,
                )
            return ai_batch_str_replace(
                edits,
                atomic=atomic,
                config_edit_mode=config_edit_mode,
                large_batch_confirm=large_batch_confirm,
                ack_memory_ids=ack_memory_ids,
                ack_drawer_ids=ack_drawer_ids,
                dnt_cite=dnt_cite,
            )
        project_root = resolve_project_root()
        if not dry_run:
            gate = require_active_task(hub, project_root, "ai_batch_edit")
            if gate is not None:
                return gate
        if not dry_run:
            batch_paths = [str(e.get("path") or "") for e in (edits or []) if isinstance(e, dict)]
            mem_gate = _check_anchored_memory(
                project_root,
                paths=batch_paths,
                ack_memory_ids=ack_memory_ids,
                ack_drawer_ids=ack_drawer_ids,
                tool_name="ai_batch_edit",
            )
            if mem_gate is not None:
                return mem_gate
            dnt_gate = _check_dnt_cite(
                project_root, paths=batch_paths, dnt_cite=dnt_cite, tool_name="ai_batch_edit"
            )
            if dnt_gate is not None:
                return dnt_gate
            # #893: read-before-edit, per edit path. Dry runs stay exempt --
            # they are previews and write nothing, matching ai_edit_lines.
            ground_gate = _check_batch_grounded(
                project_root,
                edits,
                line_mode=True,
                tool_name="ai_batch_edit",
                started_at=_t0_batch,
            )
            if ground_gate is not None:
                return ground_gate
        guard = _BatchGuard(project_root)
        result = file_batch_edit(
            project_root,
            edits,
            dry_run=dry_run,
            atomic=atomic,
            config_edit_mode=config_edit_mode,
            large_batch_confirm=large_batch_confirm,
            **({} if dry_run else {"before_write": guard.arm}),
        )
        guard.settle(result)
        if result.get("commit_state") == "partial_unknown":
            return _batch_partial_write_result(
                hub,
                project_root,
                result,
                tool_name="ai_batch_edit",
                label="batch_edit",
                started_at=_t0_batch,
                post_edit_reindex_and_grant=post_edit_reindex_and_grant,
                evict_known_exact_path=evict_known_exact_path,
                guard=guard,
                session_id=_session_or_none(project_root),
            )
        if result.get("success") and not dry_run:
            for item in result.get("results", []):
                if isinstance(item, dict) and item.get("success"):
                    reindex = post_edit_reindex_and_grant(
                        hub,
                        project_root,
                        "ai_batch_edit",
                        str(item.get("path") or ""),
                    )
                    if not reindex.get("ok"):
                        err = str(reindex.get("error") or "post-edit index refresh failed")
                        # Later files of this batch are written but not
                        # reindexed: reads must not trust the index.
                        from .project_index_sitter import mark_index_known_stale

                        mark_index_known_stale(project_root)
                        return edit_result(
                            content_blocks=[
                                TextContent(
                                    type="text",
                                    text=f"❌ batch_edit: `{item.get('path') or ''!s}` — file modified. index refresh fail: {err}. Indexed reads may be stale.",
                                ),
                            ],
                            structured={
                                "ok": False,
                                "error": err,
                                "path": str(item.get("path") or ""),
                            },
                            project_root=project_root,
                            tool_name="ai_batch_edit",
                            started_at=_t0_batch,
                        )
        # The written files' index rows, verified against disk: verified rows
        # drop their durable dirt, others stay dirty for every process.
        index_unverified = _verify_index_rows(project_root, guard.paths)[1] if guard.armed else []
        unverified_note = {"index_unverified": index_unverified} if index_unverified else {}
        items = result.get("results") or []
        failures = _batch_failure_details(items, edits, mode="line")
        if result.get("success") and not failures:
            # Build per-edit summary for host UI, terse ack for agent.
            total_removed = sum(
                int((it or {}).get("lines_removed") or 0) for it in items if isinstance(it, dict)
            )
            total_added = sum(
                int((it or {}).get("lines_added") or 0) for it in items if isinstance(it, dict)
            )
            blocks = render_batch_edit_summary(
                edits=[it for it in items if isinstance(it, dict)],
                total_removed=total_removed,
                total_added=total_added,
                dry_run=dry_run,
            )
            return edit_result(
                content_blocks=blocks,
                structured={"ok": True, "count": len(items), "dry_run": dry_run} | unverified_note,
                started_at=_t0_batch,
                project_root=project_root,
                tool_name="ai_batch_edit",
            )
        # Failure path — render same way as success, just with ✗ header
        # and per-file failure rows. edit_result flips to ok=False when
        # structured.ok is False, so the pad footer shows "tool ✗ · ...".
        # When len(failures) == 0 and !success, surface real error string
        # instead of "0 of 0 edits failed" (atomic-rollback / syntax-check /
        # top-level rejection where backing fn returned no per-edit results).
        if not failures:
            top_error = str(result.get("error") or "batch rejected, no per-edit failures reported")
            stage = str(result.get("stage") or result.get("reason") or "batch.unknown")
            return edit_result(
                content_blocks=[
                    TextContent(
                        type="text",
                        text=f"❌ batch_edit: {top_error}",
                    ),
                ],
                structured={
                    "ok": False,
                    "stage": stage,
                    "reason": stage,
                    "error": top_error,
                },
                project_root=project_root,
                tool_name="ai_batch_edit",
                started_at=_t0_batch,
            )
        fail_blocks = _batch_failure_blocks(
            f"❌ batch_edit: {len(failures)} of {len(items)} edits failed",
            failures,
        )
        return edit_result(
            content_blocks=fail_blocks,
            structured={
                "ok": False,
                "error": _batch_failure_error(failures, len(items)),
                "failures": failures[:_BATCH_FAILURES_REPORT_CAP],
                "failures_total": len(failures),
            },
            project_root=project_root,
            tool_name="ai_batch_edit",
            started_at=_t0_batch,
        )

    # Internal helper (design rule 2026-05-12: no aliases).
    # Tool surface removed — ai_replace(mode='string') is the only door.
    # Body kept callable because ai_replace dispatches into it.
    def ai_str_replace(
        path: str,
        old_string: str | None = None,
        new_string: str | None = None,
        replace_all: bool = False,
        config_edit_mode: str | None = None,
        old_str: str | None = None,
        new_str: str | None = None,
        dnt_cite: str | None = None,
    ) -> Any:
        _t0_sr = time.perf_counter()
        """String-match edit. Match on content (old_string), unique unless replace_all=True.

        old_string capped at 1000 chars for context hygiene; new_string is
        uncapped (replacing 30 lines with 1500 lines is one call). Prefer
        ai_replace(mode='anchor') for blocks over the cap; ai_batch_str_replace
        when the SAME old_str needs replacing in many files.

        Parameter names old_string/new_string match the Edit tool. old_str/new_str
        accepted as legacy aliases so existing callers keep working.
        """
        from .mcp_server_runtime_helpers import resolve_project_root

        resolved_old = old_string if old_string is not None else old_str
        resolved_new = new_string if new_string is not None else new_str
        if resolved_old is None:
            return {"success": False, "path": path, "error": "old_string is required"}
        if resolved_new is None:
            return {"success": False, "path": path, "error": "new_string is required"}
        project_root = resolve_project_root()
        gate = require_active_task(hub, project_root, "ai_str_replace")
        if gate is not None:
            return gate
        dnt_gate = _check_dnt_cite(
            project_root, paths=[path], dnt_cite=dnt_cite, tool_name="ai_str_replace"
        )
        if dnt_gate is not None:
            return dnt_gate
        # Edit-must-have-read (loose): the file must have been read in
        # this session via ai_get_lines / ai_get_symbol_snippet /
        # ai_bundle. Stops blind str-replace on files the agent has
        # never opened. The exact line range can't be checked here
        # (the engine matches old_string at runtime), so this is the
        # weaker sibling of _lines_were_read used by ai_edit_lines.
        covered, reason = _file_was_read(project_root, path)
        if not covered:
            return edit_result(
                content_blocks=[
                    TextContent(
                        type="text",
                        text=f"❌ str_replace refused: {reason}",
                    ),
                ],
                structured=_grounding_refusal_structured(reason, path),
                project_root=project_root,
                tool_name="ai_str_replace",
                started_at=_t0_sr,
            )
        result = file_str_replace(
            project_root,
            path,
            resolved_old,
            resolved_new,
            replace_all=replace_all,
            config_edit_mode=config_edit_mode,
        )
        if result.get("success"):
            reindex = post_edit_reindex_and_grant(
                hub,
                project_root,
                "ai_str_replace",
                str(result.get("path") or path),
            )
            if not reindex.get("ok"):
                err = str(reindex.get("error") or "post-edit index refresh failed")
                return edit_result(
                    content_blocks=[
                        TextContent(
                            type="text",
                            text=f"❌ str_replace: `{path}` — file modified. index refresh fail: {err}. Indexed reads may be stale.",
                        ),
                    ],
                    structured={"ok": False, "error": err, "path": str(result.get("path") or path)},
                    project_root=project_root,
                    tool_name="ai_str_replace",
                    started_at=_t0_sr,
                )
        if not result.get("success"):
            # Rich failure: show the failed old_str preview + reason
            err = str(result.get("error") or "match failed")
            preview_lines = (resolved_old or "").splitlines()[:10]
            fail_blocks: list[TextContent] = [
                TextContent(
                    type="text",
                    text=f"❌ str_replace: `{path}` — {err}",
                ),
                TextContent(type="text", text="old_str (no match):"),
                TextContent(type="text", text="```"),
            ]
            for ln in preview_lines:
                fail_blocks.append(TextContent(type="text", text=ln))
            if len((resolved_old or "").splitlines()) > 10:
                fail_blocks.append(
                    TextContent(
                        type="text",
                        text=f"… {len((resolved_old or '').splitlines()) - 10} more lines",
                    ),
                )
            fail_blocks.append(TextContent(type="text", text="```"))
            return edit_result(
                content_blocks=fail_blocks,
                structured={"ok": False, "error": err, "path": path},
                project_root=project_root,
                tool_name="ai_str_replace",
                started_at=_t0_sr,
            )
        blocks = render_str_replace_diff(
            path=str(result.get("path") or path),
            old_str=resolved_old or "",
            new_str=resolved_new or "",
            match_count=int(result.get("replacements") or result.get("match_count") or 1),
        )
        return edit_result(
            content_blocks=blocks,
            structured={"ok": True},
            project_root=project_root,
            tool_name="ai_str_replace",
            started_at=_t0_sr,
        )

    # Internal helper. Tool surface removed — ai_replace(mode='anchor')
    # is the only door. Body kept callable from ai_replace dispatch.
    def ai_anchor_replace(
        path: str,
        start_anchor: str,
        replacement: str,
        end_anchor: str,
        allow_partial_anchors: Annotated[
            bool,
            Field(description="expert/debug escape only"),
        ] = False,
        inclusive: bool = False,
        config_edit_mode: str | None = None,
    ) -> Any:
        _t0_ar = time.perf_counter()
        """Anchor-only span replace (design rule 2026-05-01).

        Replaces the content STRICTLY BETWEEN start_anchor and
        end_anchor with `replacement`. Anchors persist; middle is
        replaced. No `target` argument — the agent does not ship the
        old middle content. Bytes shipped: path + 2 anchors + new
        body, independent of replaced span size.

        Anchors must form exactly one unambiguous (start, end) pair in
        the file. Multiple pairings → refused; choose more specific
        anchor strings.

          Partial-line anchors are refused by default (2026-05-26) —
          each anchor must start and end at a line boundary.
          allow_partial_anchors=True is an expert/debug escape only —
          do NOT use for normal content edits; prefer mode='string' for
          inline tweaks.
          """
        from .mcp_server_runtime_helpers import resolve_project_root

        project_root = resolve_project_root()
        gate = require_active_task(hub, project_root, "ai_anchor_replace")
        if gate is not None:
            return gate
        covered, reason = _file_was_read(project_root, path)
        if not covered:
            return edit_result(
                content_blocks=[
                    TextContent(type="text", text=f"❌ anchor_replace refused: {reason}"),
                ],
                structured=_grounding_refusal_structured(reason, path),
                project_root=project_root,
                tool_name="ai_anchor_replace",
                started_at=_t0_ar,
            )
        result = anchor_replace(
            project_root,
            path,
            start_anchor=start_anchor,
            replacement=replacement,
            end_anchor=end_anchor,
            allow_partial_anchors=allow_partial_anchors,
            inclusive=inclusive,
            config_edit_mode=config_edit_mode,
        )
        if result.get("success"):
            reindex = post_edit_reindex_and_grant(
                hub,
                project_root,
                "ai_anchor_replace",
                str(result.get("path") or path),
            )
            if not reindex.get("ok"):
                err = str(reindex.get("error") or "post-edit index refresh failed")
                return edit_result(
                    content_blocks=[
                        TextContent(
                            type="text",
                            text=f"❌ anchor_replace: `{path}` — file modified. index refresh fail: {err}. Indexed reads may be stale.",
                        ),
                    ],
                    structured={"ok": False, "error": err, "path": str(result.get("path") or path)},
                    project_root=project_root,
                    tool_name="ai_anchor_replace",
                    started_at=_t0_ar,
                )
        if not result.get("success"):
            err = str(result.get("error") or "anchor_replace failed")
            return edit_result(
                content_blocks=[
                    TextContent(type="text", text=f"❌ anchor_replace: `{path}` — {err}"),
                ],
                structured={"ok": False, "error": err, "path": path},
                project_root=project_root,
                tool_name="ai_anchor_replace",
                started_at=_t0_ar,
            )
        old_span = str(result.get("old_span") or "")
        blocks = render_str_replace_diff(
            path=str(result.get("path") or path),
            old_str=old_span or "<anchored span>",
            new_str=replacement,
            match_count=int(result.get("replacements") or result.get("match_count") or 1),
        )
        return edit_result(
            content_blocks=blocks,
            structured={"ok": True},
            project_root=project_root,
            tool_name="ai_anchor_replace",
            started_at=_t0_ar,
        )

    @server.tool(
        annotations={
            "destructiveHint": True,
            "openWorldHint": False,
            "title": "Replace (Unified)",
        },
    )
    def ai_replace(
        mode: str,
        path: str,
        # mode="string" inputs (old_string capped by
        # edit.str_replace_max_old_chars, default 1000)
        old_string: str | None = None,
        new_string: str | None = None,
        replace_all: bool = False,
        # mode="anchor" inputs (anchors-only span replace)
        start_anchor: str | None = None,
        replacement: str | None = None,
        end_anchor: str | None = None,
        allow_partial_anchors: Annotated[
            bool,
            Field(description="expert/debug escape only"),
        ] = False,
        inclusive: Annotated[
            bool,
            Field(
                description=(
                    "mode='anchor' only: True consumes both anchors - the replaced "
                    "span runs from the start of start_anchor through the end of "
                    "end_anchor and `replacement` takes their place. Default False "
                    "replaces only the content BETWEEN the anchors."
                ),
            ),
        ] = False,
        # mode="symbol" inputs (index-resolved symbol body rewrite)
        symbol: str | None = None,
        new_body: str | None = None,
        # mode="lines" inputs (granted-only; line-range edit)
        start_line: int | None = None,
        end_line: int | None = None,
        new_content: str | None = None,
        # Common
        config_edit_mode: str | None = None,
        # Anchored-memory gate: ack list of route_ids known to apply
        # to this edit's target. The gate refuses if any anchored
        # memory on the symbol/file isn't in this list.
        ack_memory_ids: list[int] | None = None,
        # RFC-4 Phase B: palace drawer acks for exact_symbol /
        # operator_pinned anchors.
        ack_drawer_ids: list[str] | None = None,
        # #62 Surface E: dnt-allow citation for DNT-protected files.
        dnt_cite: str | None = None,
    ) -> Any:
        """Unified replace — one tool, four modes (design rule 2026-05-01).

        PRIMARY CHOICE for surgical edits — mode='anchor':
          Best tool when used well. Args: start_anchor, replacement,
          end_anchor. Anchors persist (their text stays in the file),
          only the content BETWEEN them is replaced. Ships zero "old
          content" — bytes = path + 2 anchors + new body. Survives
          drift, no line numbers, no full-block paste. Pick stable
          anchor strings near the edit site (a unique import line
          before, a stable closing brace after, etc.). Partial-line
           anchors are refused by default; set allow_partial_anchors=True
           (expert/debug escape only) to bypass. inclusive=True consumes
           the anchors too: the span runs from the START of start_anchor
           through the END of end_anchor and `replacement` takes their
           place (use it to rewrite a block INCLUDING its boundary lines).

        For trivial tweaks — mode='string':
          Args: old_string, new_string, [replace_all]. Large blocks →
          mode='anchor' (the default for surgical edits).

        For replacing a whole symbol/function body — mode='symbol':
          Args: symbol (qualified, e.g. 'ClassName.method'), new_body.
          Index resolves the span; no anchors, no line numbers needed.

        For line-range edits — mode='lines':
          Args: start_line, end_line, new_content. After success the
          file is EVICTED from known_exact_paths, forcing a re-read
          before the next line operation (line numbers shift drastically).

        For MANY edits at once (one or several files):
          - ai_batch_edit(mode='string', edits=[{path, old_string, new_string}, ...])
            — atomic, bottom-up. Best for cross-file token sweeps and
            many small in-file edits.
          - ai_batch_edit(mode='line', edits=[{path, start_line, end_line, new_content}, ...])
            — atomic line edits, bottom-up.

                Less tools with more uses = happier populace.
        """
        from .mcp_server_runtime_helpers import resolve_project_root

        project_root = resolve_project_root()
        placed = _place(project_root, path, "ai_replace")
        if not placed["ok"]:
            return _placement_refusal(project_root, placed, "ai_replace")
        path = placed["path"]
        m = (mode or "").strip().lower()
        # Resolve symbol_name for memory gate: only meaningful for
        # mode='symbol'. Other modes gate by file_path alone.
        _gate_symbol = ""
        if m == "symbol" and symbol:
            _ts = symbol.strip()
            if "." in _ts:
                _gate_symbol = _ts.rsplit(".", 1)[1]
            elif "::" in _ts:
                _gate_symbol = _ts.rsplit("::", 1)[1]
            else:
                _gate_symbol = _ts
        mem_gate = _check_anchored_memory(
            project_root,
            paths=[path],
            symbol_name=_gate_symbol,
            ack_memory_ids=ack_memory_ids,
            ack_drawer_ids=ack_drawer_ids,
            tool_name="ai_replace",
        )
        if mem_gate is not None:
            return mem_gate
        dnt_gate = _check_dnt_cite(
            project_root, paths=[path], dnt_cite=dnt_cite, tool_name="ai_replace"
        )
        if dnt_gate is not None:
            return dnt_gate

        if m == "string":
            return ai_str_replace(
                path=path,
                old_string=old_string,
                new_string=new_string,
                replace_all=replace_all,
                config_edit_mode=config_edit_mode,
            )
        if m == "anchor":
            if not start_anchor or not end_anchor or replacement is None:
                return {
                    "ok": False,
                    "error": (
                        "ai_replace(mode='anchor') requires start_anchor, "
                        "end_anchor, and replacement"
                    ),
                }
            return ai_anchor_replace(
                path=path,
                start_anchor=start_anchor,
                replacement=replacement,
                end_anchor=end_anchor,
                allow_partial_anchors=allow_partial_anchors,
                inclusive=inclusive,
                config_edit_mode=config_edit_mode,
            )
        if m == "symbol":
            if not symbol or new_body is None:
                return {
                    "ok": False,
                    "error": (
                        "ai_replace(mode='symbol') requires symbol (qualified name) and new_body"
                    ),
                }
            # Resolve symbol span via the code index, then delegate to
            # line-range edit. Index is the source of truth for the
            # symbol's address - no anchors, no old content shipped.
            #
            # Bug history (2026-05-02 fix): the prior implementation
            # called hub.code.get_outline() and tried (outline or {}).get
            # ("symbols") - but get_outline returns list[dict] directly,
            # so non-empty results raised "list has no .get" AttributeError.
            # It also assumed dict fields named qualified_name / start_line
            # / end_line, none of which exist (real fields: symbol /
            # line_number / no end at all). Fixed by calling get_symbol_
            # snippet (correct API) and deriving end_line via AST for
            # Python or snippet-line-count for other languages.
            target_sym = (symbol or "").strip()
            # Qualified-name routing (2026-05-03 polish, design rule:
            # do more with less): parse Class.method / ns::Class::method
            # into (qualifier, leaf), then filter the file's outline by
            # symbol == leaf AND container == qualifier. Eliminates the
            # prior pickaxe behavior of "strip to bare leaf, take first
            # match" — which silently chose the wrong symbol when the
            # leaf name (run, __init__, handle, etc.) repeated across
            # multiple containers in the same file.
            #
            # Parse: split on the last "." OR "::" boundary. Anything
            # before is the immediate container hint; the leaf is the
            # actual symbol name.
            if "." in target_sym:
                _qual, bare_sym = target_sym.rsplit(".", 1)
                qualifier = _qual.rsplit(".", 1)[-1].rsplit("::", 1)[-1].strip()
            elif "::" in target_sym:
                _qual, bare_sym = target_sym.rsplit("::", 1)
                qualifier = _qual.rsplit("::", 1)[-1].rsplit(".", 1)[-1].strip()
            else:
                bare_sym = target_sym
                qualifier = ""
            # Outline filter: collect all rows matching the leaf, then
            # narrow by container if qualifier was given.
            try:
                outline = hub.code.get_outline(project_root, path)
            except Exception as exc:
                return {
                    "ok": False,
                    "error": (
                        f"ai_replace(mode='symbol'): could not read outline for {path}: {exc}"
                    ),
                }
            entries = [e for e in (outline or []) if str(e.get("symbol") or "").strip() == bare_sym]
            if not entries:
                return {
                    "ok": False,
                    "error": (
                        f"ai_replace(mode='symbol'): symbol "
                        f"'{target_sym}' not found in {path}. Use "
                        f"ai_get_outline or ai_find to discover the "
                        f"qualified name."
                    ),
                }
            if qualifier:
                container_matches = [
                    e for e in entries if str(e.get("container") or "").strip() == qualifier
                ]
                if not container_matches:
                    available_containers = sorted(
                        {str(e.get("container") or "<top-level>") for e in entries},
                    )
                    return {
                        "ok": False,
                        "error": (
                            f"ai_replace(mode='symbol'): '{target_sym}' "
                            f"not found in {path} - leaf '{bare_sym}' "
                            f"exists but not in container '{qualifier}'. "
                            f"Available containers: {available_containers}"
                        ),
                    }
                entries = container_matches
            if len(entries) > 1:
                line_numbers = sorted(int(e.get("line_number") or 0) for e in entries)
                disambig = (
                    f"qualify with container (e.g. '<container>.{bare_sym}')"
                    if not qualifier
                    else "leaf name repeats inside the same container"
                )
                return {
                    "ok": False,
                    "error": (
                        f"ai_replace(mode='symbol'): '{target_sym}' "
                        f"matches {len(entries)} symbols in {path} at "
                        f"lines {line_numbers}. Disambiguate: {disambig}."
                    ),
                }
            # Resolved to exactly one entry. Now fetch the snippet
            # (gives us start_line + language + body for AST span work).
            try:
                info = hub.code.get_symbol_snippet(
                    project_root,
                    path,
                    bare_sym,
                    line_number=int(entries[0].get("line_number") or 0),
                )
            except FileNotFoundError:
                return {
                    "ok": False,
                    "error": (
                        f"ai_replace(mode='symbol'): symbol "
                        f"'{target_sym}' resolved in outline but "
                        f"snippet fetch failed in {path}."
                    ),
                }
            except Exception as exc:
                return {
                    "ok": False,
                    "error": (
                        f"ai_replace(mode='symbol'): could not resolve "
                        f"'{target_sym}' in {path}: {exc}"
                    ),
                }
            sl = int(info.get("line_number") or 0)
            if sl <= 0:
                return {
                    "ok": False,
                    "error": (
                        f"ai_replace(mode='symbol'): index returned "
                        f"invalid line_number for '{target_sym}' in "
                        f"{path}; try ai_index_sync."
                    ),
                }
            language = str(info.get("language") or "").strip().lower()
            snippet = str(info.get("snippet") or "")
            el = sl  # default: single-line replacement
            # Tree-sitter span resolution: works for all 12 languages
            # the indexer supports (python, js/ts/jsx/tsx, c#, go, rust,
            # java, html, css, scss, dart). Design rule 2026-05-02: the AST
            # should always guide the agent and point to the error -
            # no language is left without span resolution.
            try:
                from pathlib import Path as _Path

                from .tree_sitter_service import find_symbol_span

                abs_path = project_root / path
                file_text = abs_path.read_text(encoding="utf-8", errors="ignore")
                ts_span = find_symbol_span(
                    _Path(path),
                    file_text,
                    bare_sym,
                    sl,
                )
                if ts_span is not None:
                    sl, el = ts_span
            except Exception:
                pass
            # Python builtin AST fallback (more battle-tested for Python
            # than tree-sitter for some edge cases like decorator stacks).
            # Only runs if tree-sitter didn't resolve the span.
            if el == sl and language == "python":
                try:
                    import ast as _ast

                    abs_path = project_root / path
                    file_text = abs_path.read_text(encoding="utf-8", errors="ignore")
                    tree = _ast.parse(file_text)
                    target_name = bare_sym
                    found_end = None
                    for node in _ast.walk(tree):
                        if isinstance(
                            node,
                            (_ast.FunctionDef, _ast.AsyncFunctionDef, _ast.ClassDef),
                        ):
                            if node.name == target_name and getattr(node, "lineno", 0) == sl:
                                found_end = getattr(node, "end_lineno", None)
                                break
                    if found_end is None:
                        for node in _ast.walk(tree):
                            if isinstance(
                                node,
                                (_ast.FunctionDef, _ast.AsyncFunctionDef, _ast.ClassDef),
                            ):
                                ln = getattr(node, "lineno", 0)
                                en = getattr(node, "end_lineno", ln)
                                if node.name == target_name and ln <= sl <= en:
                                    found_end = en
                                    sl = ln
                                    break
                    if found_end:
                        el = int(found_end)
                except SyntaxError:
                    pass
                except Exception:
                    pass
            # Last resort: derive from snippet line count (works for
            # languages without tree-sitter grammars + Python with
            # syntax errors that ast can't parse).
            if el == sl and snippet:
                snippet_lines = snippet.splitlines()
                if snippet_lines:
                    el = sl + len(snippet_lines) - 1
            if el < sl:
                return {
                    "ok": False,
                    "error": (
                        f"ai_replace(mode='symbol'): could not derive "
                        f"end_line for '{target_sym}' in {path}; index "
                        f"may need ai_index_sync."
                    ),
                }
            return ai_edit_lines(
                path=path,
                start_line=sl,
                end_line=el,
                new_content=new_body,
                config_edit_mode=config_edit_mode,
            )
        if m == "lines":
            if start_line is None or end_line is None or new_content is None:
                return {
                    "ok": False,
                    "error": (
                        "ai_replace(mode='lines') requires start_line, end_line, and new_content"
                    ),
                }
            return ai_edit_lines(
                path=path,
                start_line=start_line,
                end_line=end_line,
                new_content=new_content,
                config_edit_mode=config_edit_mode,
            )
        return {
            "ok": False,
            "error": (
                f"ai_replace: unknown mode '{mode}'. "
                f"Valid: 'string' | 'anchor' | 'symbol' | 'lines'."
            ),
        }

    # Folded into ai_batch_edit(mode="string"). no longer a standalone registered tool —
    # an internal helper ai_batch_edit dispatches to. The canonical surface is the
    # single ai_batch_edit tool (mode=line|string); no standalone advertisement.
    def ai_batch_str_replace(
        edits: list[dict[str, Any]],
        atomic: bool = True,
        config_edit_mode: str | None = None,
        large_batch_confirm: bool = False,
        ack_memory_ids: list[int] | None = None,
        ack_drawer_ids: list[str] | None = None,
        dnt_cite: str | None = None,
    ) -> Any:
        _t0_bsr = time.perf_counter()
        """Multiple string-match replacements across files, atomic.

        Batches above 10 edits require large_batch_confirm=True as a
        guard against typo-amplification (wrong old_str catching far
        more occurrences than intended).
        """
        project_root = resolve_project_root()
        gate = require_active_task(hub, project_root, "ai_batch_str_replace")
        if gate is not None:
            return gate
        batch_paths = [str(e.get("path") or "") for e in (edits or []) if isinstance(e, dict)]
        mem_gate = _check_anchored_memory(
            project_root,
            paths=batch_paths,
            ack_memory_ids=ack_memory_ids,
            ack_drawer_ids=ack_drawer_ids,
            tool_name="ai_batch_str_replace",
        )
        if mem_gate is not None:
            return mem_gate
        dnt_gate = _check_dnt_cite(
            project_root, paths=batch_paths, dnt_cite=dnt_cite, tool_name="ai_batch_str_replace"
        )
        if dnt_gate is not None:
            return dnt_gate
        # #893: read-before-edit, per edit path -- the same rule
        # ai_str_replace applies. This is also the door ai_batch_edit
        # (mode='string') dispatches through, so both are covered here.
        ground_gate = _check_batch_grounded(
            project_root,
            edits,
            line_mode=False,
            tool_name="ai_batch_str_replace",
            started_at=_t0_bsr,
        )
        if ground_gate is not None:
            return ground_gate
        guard = _BatchGuard(project_root)
        result = file_batch_str_replace(
            project_root,
            edits,
            atomic=atomic,
            config_edit_mode=config_edit_mode,
            large_batch_confirm=large_batch_confirm,
            before_write=guard.arm,
        )
        guard.settle(result)
        if result.get("commit_state") == "partial_unknown":
            return _batch_partial_write_result(
                hub,
                project_root,
                result,
                tool_name="ai_batch_str_replace",
                label="batch_str_replace",
                started_at=_t0_bsr,
                post_edit_reindex_and_grant=post_edit_reindex_and_grant,
                evict_known_exact_path=evict_known_exact_path,
                guard=guard,
                session_id=_session_or_none(project_root),
            )
        if result.get("success"):
            for item in result.get("results", []):
                if isinstance(item, dict) and item.get("success"):
                    reindex = post_edit_reindex_and_grant(
                        hub,
                        project_root,
                        "ai_batch_str_replace",
                        str(item.get("path") or ""),
                    )
                    if not reindex.get("ok"):
                        err = str(reindex.get("error") or "post-edit index refresh failed")
                        # Later files of this batch are written but not
                        # reindexed: reads must not trust the index.
                        from .project_index_sitter import mark_index_known_stale

                        mark_index_known_stale(project_root)
                        return edit_result(
                            content_blocks=[
                                TextContent(
                                    type="text",
                                    text=f"❌ batch_str_replace: `{item.get('path') or ''!s}` — file modified. index refresh fail: {err}. Indexed reads may be stale.",
                                ),
                            ],
                            structured={
                                "ok": False,
                                "error": err,
                                "path": str(item.get("path") or ""),
                            },
                            project_root=project_root,
                            tool_name="ai_batch_str_replace",
                            started_at=_t0_bsr,
                        )
        # Same terse batch envelope as ai_batch_edit.
        index_unverified = _verify_index_rows(project_root, guard.paths)[1] if guard.armed else []
        items = result.get("results") or []
        failures = _batch_failure_details(items, edits, mode="string")
        if result.get("success") and not failures:
            # Build per-edit diffs — each edit in the input carries the
            # old_str/new_str the user needs to see. Pair against the
            # successful results for match counts + canonical paths.
            blocks: list[TextContent] = [
                TextContent(
                    type="text",
                    text=f"📝 batch str_replace: {len(items)} edits",
                ),
            ]
            MAX_EDITS_TO_DIFF = 10
            for i, (inp, it) in enumerate(zip(edits, items)):
                if i >= MAX_EDITS_TO_DIFF:
                    break
                if not isinstance(inp, dict):
                    continue
                p = str((it or {}).get("path") or inp.get("path") or "?")
                old_s = str(inp.get("old_str") or inp.get("old_string") or "")
                new_s = str(inp.get("new_str") or inp.get("new_string") or "")
                reps = int((it or {}).get("replacements") or (it or {}).get("match_count") or 1)
                diff_blocks = render_str_replace_diff(
                    path=p,
                    old_str=old_s,
                    new_str=new_s,
                    match_count=reps,
                )
                blocks.extend(diff_blocks)
            if len(edits) > MAX_EDITS_TO_DIFF:
                blocks.append(
                    TextContent(
                        type="text",
                        text=f"… {len(edits) - MAX_EDITS_TO_DIFF} more edits (showing first {MAX_EDITS_TO_DIFF})",
                    ),
                )
            return edit_result(
                content_blocks=blocks,
                structured={
                    "ok": True, "count": len(items),
                    **({"index_unverified": index_unverified} if index_unverified else {}),
                },
                project_root=project_root,
                tool_name="ai_batch_str_replace",
            )
        # Detect Phase-2 final-syntax failure vs Phase-1 match failures.
        is_final_syntax = (
            not result.get("success") and not failures and result.get("stage") == "final_syntax"
        )
        if is_final_syntax:
            err = result.get("error", "syntax validation failed")
            fail_blocks = [
                TextContent(
                    type="text",
                    text=f"❌ batch_str_replace: combined edits would create invalid final syntax — {err}\nAll edits rejected atomically.",
                ),
            ]
            return edit_result(
                content_blocks=fail_blocks,
                structured={
                    "ok": False,
                    "stage": "final_syntax",
                    "reason": "batch.syntax_final",
                    "error": err,
                },
                project_root=project_root,
                tool_name="ai_batch_str_replace",
                started_at=_t0_bsr,
            )

        # Phase-1 failure path — per-edit match failures (len(failures) > 0)
        # When len(failures) == 0 and !success, backing fn returned early
        # (atomic-rollback with no per-edit failures or other failure mode).
        # Surface the real error string instead of formatting "0 of 0 failed".
        if not failures:
            top_error = str(result.get("error") or "batch rejected, no per-edit failures reported")
            stage = str(result.get("stage") or result.get("reason") or "batch.unknown")
            return edit_result(
                content_blocks=[
                    TextContent(
                        type="text",
                        text=f"❌ batch_str_replace: {top_error}",
                    ),
                ],
                structured={
                    "ok": False,
                    "stage": stage,
                    "reason": stage,
                    "error": top_error,
                },
                project_root=project_root,
                tool_name="ai_batch_str_replace",
                started_at=_t0_bsr,
            )
        fail_blocks = _batch_failure_blocks(
            f"❌ batch_str_replace: {len(failures)} of {len(items)} edits failed",
            failures,
        )
        return edit_result(
            content_blocks=fail_blocks,
            structured={
                "ok": False,
                "stage": "match",
                "reason": "batch.edit_match",
                "error": _batch_failure_error(failures, len(items)),
                "failures": failures[:_BATCH_FAILURES_REPORT_CAP],
                "failures_total": len(failures),
            },
            project_root=project_root,
            tool_name="ai_batch_str_replace",
            started_at=_t0_bsr,
        )

    @server.tool(
        annotations={
            "readOnlyHint": True,
            "openWorldHint": False,
            "title": "Config Edit Policy",
        },
    )
    def config_edit_policy_get(profile: str = "release") -> dict[str, Any]:
        """Return the release-profile config edit policy visible to agents."""
        return {
            "profile": profile,
            "available_modes": available_config_edit_modes(profile),
            "security": {
                "self_edit_available": self_edit_available_in_profile(profile),
            },
        }

    @server.tool(
        annotations={
            "readOnlyHint": False,
            "openWorldHint": False,
            "title": "Protect",
        },
    )
    def ai_protect(
        mode: str,
        path: str = "",
        paths: list[str] | None = None,
        why: str = "",
        pair_files: list[str] | None = None,
        dnt_id: str = "",
        with_dnt: bool = False,
        symbol: str = "",
    ) -> dict[str, Any]:
        """DO NOT TOUCH file protection — writes a sentinel header into
        the file AND records the protecting identity in the SQL registry
        (the registry, not the header, is authoritative; only the same
        user or admin+ can remove).

        Modes: add (one path + `why`; no grant — protection is additive,
        REMOVAL is the gated direction) | add_batch (`paths`) |
        remove (identity check → RBAC security.allow_protected_edit →
        escalation) | list (read-only; with_dnt=True adds dnt_id/dnt_role
        per row) | sync (re-scan on-disk DNT headers into the registry) |
        get (full DNT record by `path` or `dnt_id`).

        In-depth notes (#84 trim): protected_file_registry_store.py.
        """
        from .identity_resolver import current_user
        from .mcp_server_runtime_helpers import resolve_project_root
        from .protected_file_registry_store import ProtectedFileRegistryStore

        project_root = Path(resolve_project_root())
        m = (mode or "").strip().lower()
        registry = ProtectedFileRegistryStore()

        if m == "list":
            # Agents only need the paths to know what to avoid.
            # Operator-side (dashboard) shows owner / why / pair_files /
            # orphan drift — the registry join is inspectable through
            # the execution_events log, not the agent MCP surface.
            from .protected_file_ops import list_protected_files as _list

            fs_paths = [r["path"] for r in _list(project_root)]
            reg_paths = [r.path for r in registry.list_all(project_root)]
            paths_out = sorted(set(fs_paths) | set(reg_paths))
            if not with_dnt:
                return {"ok": True, "count": len(paths_out), "paths": paths_out}
            # #62 Phase 2: surface DNT family info per row when requested.
            # Each entry: {path, dnt_id, dnt_role}. Legacy ai_protect-add
            # rows return empty dnt_id (correct — they're not in any family).
            entries: list[dict[str, str]] = []
            for p in paths_out:
                fam = registry.find_family_by_path(project_root, p)
                entries.append(
                    {
                        "path": p,
                        "dnt_id": fam[0] if fam else "",
                        "dnt_role": fam[1] if fam else "",
                    },
                )
            return {"ok": True, "count": len(entries), "paths": paths_out, "entries": entries}

        if m == "add":
            if not path:
                from .mcp_server_runtime_helpers import _raise_tool_error

                _raise_tool_error("mode='add' requires path")
            from .protected_file_ops import protect_file as _protect

            result = _protect(project_root, path, why=why, pair_files=pair_files)
            if not result.get("success"):
                from .mcp_server_runtime_helpers import _raise_tool_error

                _raise_tool_error(result.get("error") or "add failed")
            user_id, _email, _ptype = current_user(project_root)
            machine_id = ""
            try:
                from .host_concurrency_store import machine_id as _m

                machine_id = str(_m() or "")
            except Exception:
                machine_id = ""
            registry.record(
                project_root,
                path=path,
                protected_by_user_id=user_id,
                why=why,
                pair_files=pair_files,
                machine_id=machine_id,
                # #205: optional symbol scope — protection covers exactly
                # this function instead of the whole file when provided.
                symbol=symbol,
            )
            out: dict[str, Any] = {"ok": True, "path": path}
            if symbol:
                out["symbol"] = symbol
            return out

        if m == "remove":
            if not path:
                from .mcp_server_runtime_helpers import _raise_tool_error

                _raise_tool_error("mode='remove' requires path")
            # Identity check: current user vs registry protector.
            reg = registry.get(project_root, path)
            user_id, _email, _ptype = current_user(project_root)
            identity_match = reg is not None and reg.protected_by_user_id == user_id
            # Admin override: security.allow_protected_edit unlocks
            # cross-operator removes without escalation.
            has_admin_override = False
            try:
                from .rbac_store import RBACStore

                has_admin_override = RBACStore().user_has_permission(
                    project_root,
                    user_id=user_id,
                    permission="security.allow_protected_edit",
                    scope_type="global",
                    scope_id=None,
                )
            except Exception:
                has_admin_override = False
            if not (identity_match or has_admin_override or reg is None):
                # Mismatch AND no admin override AND registry row
                # exists → escalate. Registry-absent case (reg is None)
                # is a header-only orphan; we let the underlying
                # unprotect_file gate handle it via the per-turn
                # unprotect grant (no identity to check against).
                try:
                    from .escalation_hook import request_escalation

                    session_id = ""
                    try:
                        from .managed_mode_service import resolve_managed_session

                        session_id = resolve_managed_session(
                            hub.managed_mode, project_root
                        )
                    except Exception:
                        pass
                    esc = request_escalation(
                        project_root,
                        gate_permission="security.allow_protected_edit",
                        gate_phrase=f"unprotect {path}",
                        requester_label=user_id or "operator",
                        requester_user_id=user_id or None,
                        session_id=session_id or None,
                        command_snippet=f"ai_protect(mode='remove', path='{path}')",
                        extra={
                            "path": path,
                            "protected_by_user_id": reg.protected_by_user_id,
                            "protected_at": reg.protected_at,
                        },
                    )
                    # Escalation is the agent's actionable signal —
                    # keep the escalation_id so the agent can relay it
                    # to the operator. Not a terse-ack because "you
                    # can't do this yet" needs the reference id.
                    from .mcp_server_runtime_helpers import _raise_tool_error

                    _raise_tool_error(f"pending_admin_approval (escalation {esc.request_id})")
                except Exception as exc:
                    from .mcp_server_runtime_helpers import _raise_tool_error

                    _raise_tool_error(f"cross-operator unprotect: escalation failed: {exc}")
            from .protected_file_ops import unprotect_file as _unprotect

            result = _unprotect(project_root, path)
            if not result.get("success"):
                from .mcp_server_runtime_helpers import _raise_tool_error

                _raise_tool_error(result.get("error") or "remove failed")
            registry.remove(project_root, path)
            return {"ok": True, "path": path, "removed": True}

        if m == "add_batch":
            if not paths:
                return {"ok": False, "err": "mode='add_batch' requires paths list"}
            from .protected_file_ops import protect_files as _batch

            result = _batch(project_root, paths, why=why, pair_files=pair_files)
            user_id, _email, _ptype = current_user(project_root)
            machine_id = ""
            try:
                from .host_concurrency_store import machine_id as _m

                machine_id = str(_m() or "")
            except Exception:
                machine_id = ""
            applied = 0
            refused = 0
            for per in result.get("results") or []:
                if not isinstance(per, dict):
                    continue
                if per.get("success") and per.get("status") == "protected":
                    registry.record(
                        project_root,
                        path=str(per.get("path") or ""),
                        protected_by_user_id=user_id,
                        why=why,
                        pair_files=pair_files,
                        machine_id=machine_id,
                    )
                    applied += 1
                elif not per.get("success"):
                    refused += 1
            # Terse batch ack: applied/refused counts only.
            # Per-file reasons are operator-side (dashboard).
            return {"ok": refused == 0, "applied": applied, "refused": refused}

        if m == "sync":
            # #62 Phase 2: walk project tree, parse structured DNT
            # header at file head, upsert via record_dnt_header.
            # Walker extracted to dnt_registry_sync.sync_dnt_registry
            # (Phoenix, 2026-05-07) so ai_index_sync can auto-trigger
            # it. Same body, single source of truth.
            from .dnt_registry_sync import sync_dnt_registry

            return sync_dnt_registry(project_root, registry=registry)

        if m == "get":
            # #62 Phase 2: lookup full registry record by path or dnt_id.
            def _serialize(r):
                return {
                    "path": r.path,
                    "dnt_id": r.dnt_id,
                    "dnt_role": r.dnt_role,
                    "pair_files": list(r.pair_files),
                    "forbid_list": list(r.forbid_list),
                    "allow_list": list(r.allow_list),
                    "incidents": list(r.incidents),
                    "baseline": r.baseline,
                    "cost": r.cost,
                    "full_header_text": r.full_header_text,
                    "why": r.why,
                    "protected_by_user_id": r.protected_by_user_id,
                    "protected_at": r.protected_at,
                }

            if path:
                rec = registry.get_full(project_root, path)
                if rec is None:
                    return {"ok": False, "err": f"path '{path}' not in registry"}
                return {"ok": True, "record": _serialize(rec)}
            if dnt_id:
                # Try master first (canonical). If absent but the family
                # has satellite rows, fall back to the deterministic-first
                # satellite — the family is real, just master-less. Phase 3
                # banner injection needs this so reads of satellite files
                # surface a banner even when the master file is outside
                # the indexed tree.
                master = registry.get_family_master(project_root, dnt_id)
                members = registry.list_family(project_root, dnt_id)
                if master is None and not members:
                    return {"ok": False, "found": False, "err": f"dnt_id '{dnt_id}' not found"}
                if master is not None:
                    canonical = master
                    master_present = True
                    warning = ""
                else:
                    # list_family orders master-first then path ASC, so
                    # members[0] is the deterministic-first satellite.
                    canonical = members[0]
                    master_present = False
                    warning = "DNT family has satellites but no indexed master"
                resp = {
                    "ok": True,
                    "found": True,
                    "master_present": master_present,
                    "canonical_row": _serialize(canonical),
                    "family_members": [_serialize(m) for m in members],
                    # Back-compat: callers reading the master case via
                    # `record` keep working.
                    "record": _serialize(canonical),
                }
                if warning:
                    resp["warning"] = warning
                return resp
            return {"ok": False, "err": "mode='get' requires path or dnt_id"}

        return {
            "ok": False,
            "err": f"unknown mode '{mode}'. valid: add, remove, list, add_batch, sync, get",
        }
