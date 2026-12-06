"""CLI bridge from non-Python host adapters to AIDOCS core services.

JavaScript / shell / future-language host adapters cannot import the
Python service modules directly. This CLI shim lets them invoke the
host-agnostic services via subprocess + JSON.

Invocation:

    python -m aidocs_mcp.host_adapter_cli <event_kind>

reads JSON from stdin, writes JSON result to stdout. Event kinds:

    pretool         → ToolGate full composition (kill-switch →
                      managed-mode → audit → orchestrator).
                      Input:  {tool_name, tool_input, host_session_id,
                              project_root, payload, agent_id?, lane_id?}
                      Output: {verdict, reason, additional_context_blocks,
                              why}
    posttool        → LifecycleService.on_post_tool_use_audit +
                      on_tool_end_output_guard combined.
                      Input:  {tool_name, tool_input, tool_response,
                              host_session_id, project_root, payload,
                              agent_id?, lane_id?}
                      Output: {audit_events, output_guard_findings, why}
      prompt_mutate   → PromptSubmitService.evaluate_submit rendered into
                        the adapter-neutral prompt result shape.
                        Input:  {prompt, payload, project_root,
                                host_session_id, managed_session_id?}
                        Output: {decision, rewritten_prompt,
                                additional_context_blocks, why}
      session_start   → hook_pipeline.on_session_start (the Claude Code
                      SessionStart rail): stamps THIS process's window,
                      records the window lease, builds the context (#1192).
                      Input:  {host_kind, host_session_id, project_root,
                              is_worker_proc?}
                      Output: {context, window: {window_key, reason}}
    compact         → LifecycleService.on_post_compact.
                      Input:  {host_kind, host_session_id, project_root}
                      Output: {side_effects, why}

Failure policy is event-kind-specific:

- ``pretool`` is a **security-relevant** event. Any failure (unknown
  event, invalid stdin, handler exception, serialization failure)
  returns ``{"verdict": "deny", "reason": "<error>", "error": "<error>"}``.
  Hosts that route through the CLI for pretool gating MUST treat
  ``verdict=="deny"`` as a hard refusal. CLI-unreachable on the host
  side (e.g. JS subprocess timeout) MUST also be treated as deny —
  not continue — by the calling adapter.

- Other event kinds (``posttool``, ``prompt_mutate``, ``session_start``,
  ``compact``) are informational/best-effort. Failures return
  ``{"verdict": "continue", "error": "<error>"}`` so the host can
  degrade gracefully.

This is the doctrine encoded in /goal: "fail closed where security
decisions are undecided."

This is the bridge that makes the cross-host parity contract REAL
for non-Python hosts. JS plugins that previously re-implemented
gates inline now subprocess one Python call per event.

Prompt-submit support (War 3 canonicalization)
----------------------------------------------
``prompt_mutate`` and ``oc_chat_message`` are thin renderers over the same
``PromptSubmitService`` used by Claude hooks and explicit WebMCP handling.
Authority-bearing operator intent runs in that one service and remains
origin-gated; adapters neither reimplement nor downgrade it. Host differences
are limited to envelope rendering and truthful hook capability labels. WebMCP
is explicit-only and never claims automatic UPS.
"""

from __future__ import annotations

import json
import sys
import traceback
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any

def _build_origin_context(
    event_kind: str,
    payload: dict,
    *,
    strict: bool = False,
) -> dict:
    """Build the prompt-origin context for the gate from a bridge payload.

    The canonical worker signal (AIDOCS_EXPERT_LANE_ID, set on lane-worker
    processes for both CC and OpenCode) is read here so a worker-spawned
    bridge process is recognized even when the payload omits markers.

    Principal attribution:
      - worker process (AIDOCS_EXPERT_LANE_ID) → 'subagent' (never human).
      - else the payload's explicit principal_type, if any.
      - else: ``strict=True`` (AUTHORITY-BEARING grant/mutation path) →
        'unknown' (fail closed — rule: do NOT default a missing bridge
        principal to human for authority). ``strict=False`` is retained only
    for legacy non-authority adapter callers.
    """
    import os

    worker_lane = os.environ.get("AIDOCS_EXPERT_LANE_ID", "").strip()
    payload_principal = str(payload.get("principal_type") or "").strip()
    if worker_lane:
        principal = "subagent"
    elif payload_principal:
        principal = payload_principal
    else:
        principal = "unknown" if strict else "human"
    return {
        "event_kind": event_kind,
        "principal_type": principal,
        "host_session_id": str(payload.get("host_session_id") or "").strip(),
        "project_root": str(payload.get("project_root") or "").strip(),
        "worker_lane_id": worker_lane,
        "is_worker": bool(payload.get("is_worker") or payload.get("is_worker_proc")),
        "source_surface": str(payload.get("source_surface") or ""),
        "delivery": str(payload.get("delivery") or ""),
    }


def _grant_eligible_for_payload(event_kind: str, payload: dict) -> bool:
    """Strict authority-bearing eligibility for a bridge prompt. Used to
    decide whether PromptMutator may run grant/mutation/confirmation
    pipelines. Missing principal → 'unknown' → ineligible (fail closed).
    """
    try:
        from .operator_intent_resolver import (
            is_authority_bearing_prompt_eligible,
        )
    except Exception:
        return False
    return bool(
        is_authority_bearing_prompt_eligible(
            _build_origin_context(event_kind, payload, strict=True),
        ),
    )

def _result_to_dict(result: Any) -> dict:
    """Convert a ToolGateResult / PromptMutationResult / LifecycleResult
    into a JSON-serializable dict. Tuples become lists; everything
    else passes through dataclass asdict().
    """
    if is_dataclass(result):
        out = asdict(result)
    elif isinstance(result, dict):
        out = dict(result)
    else:
        out = {"value": str(result)}

    # Normalize tuples → lists for JSON
    def _norm(v: Any) -> Any:
        if isinstance(v, tuple):
            return [_norm(x) for x in v]
        if isinstance(v, list):
            return [_norm(x) for x in v]
        if isinstance(v, dict):
            return {k: _norm(x) for k, x in v.items()}
        return v

    return _norm(out)


def _runtime_for_cli(project_root: Path) -> Any:
    """Build a minimal runtime that exposes hub services to the
    host-agnostic services. The CLI invocation runs in a fresh
    process; runtime construction must be cheap.
    """
    from .runtime_service import RuntimeService
    from .service_hub import AidocsServiceHub

    templates_root = Path(__file__).parent / "data"
    hub = AidocsServiceHub(templates_root=templates_root)
    runtime = RuntimeService(hub=hub)
    return runtime


# PRETOOL REQUIRED ARGUMENTS (r0b2 XAACP 26f91403-7d4). A tool whose gate
# decision keys on a named argument must arrive WITH it. An empty input for
# such a tool is a malformed call -- the OpenCode plugin once sent ``{}`` for
# every native tool -- and ToolGate reads it as "nothing to refuse" (a Read
# with no path is ``read_gate_no_path`` -> continue). So the bridge refuses it
# closed, by name, before the gate runs. Any ONE of the listed spellings
# (OpenCode camelCase, Claude-style snake_case) satisfies the tool.
#
# Bridge-only on purpose: Claude Code does not ride host_adapter_cli (its
# PreToolUse calls the ToolGate sub-gates from claude_hook) and always sends
# the real tool_input, so its behaviour is unchanged.
#
# COVERAGE = THE SHIPPED GUARDED SET (r0b2 a24a5322-366). The plugin calls this
# bridge ONLY for tools its GUARDED_TOOLS / GUARDED_TOOL_PREFIXES admit
# (opencode_plugin.js), so every one of those names must be classified here:
# REQUIRED (named argument spellings), ARGUMENT-FREE (explicit, with the reason
# an empty call is not a bypass), or an MCP PREFIX. A name in none of them is a
# guarded tool this validator does not know -- refused closed
# (pretool_tool_unknown), never waved through. test_host_adapter_cli_pretool_
# args_required executes the shipped plugin's set and fails on any drift.
_PATH_ARGS = ("filePath", "file_path")
_SHELL_ARGS = ("command",)
_PATCH_ARGS = ("patchText", "patch_text", "patch", "input")
_PRETOOL_REQUIRED_ARGS: dict[str, tuple[str, ...]] = {
    "read": _PATH_ARGS,
    "edit": _PATH_ARGS,
    "write": _PATH_ARGS,
    "multiedit": _PATH_ARGS,
    "notebookedit": ("notebook_path", "notebookPath", *_PATH_ARGS),
    "glob": ("pattern",),
    "grep": ("pattern",),
    "search": ("query", "pattern"),
    "listdir": ("path", "dir_path", "directory", "relative_workspace_path"),
    "bash": _SHELL_ARGS,
    "powershell": _SHELL_ARGS,
    "pwsh": _SHELL_ARGS,
    "cmd": _SHELL_ARGS,
    "wsl": _SHELL_ARGS,
    "monitor": _SHELL_ARGS,
    "task": ("prompt",),
    "agent": ("prompt",),
    "patch": _PATCH_ARGS,
    "apply_patch": _PATCH_ARGS,
    "skill": ("name", "skill"),
    "webfetch": ("url",),
}
# Guarded tools whose gate does NOT key on a required argument, each with why
# an empty input is not a way around it.
_PRETOOL_ARGUMENT_FREE: dict[str, str] = {
    "schedulewakeup": (
        "its only argument-keyed rule is the stop=True disarm exemption "
        "(operation_classes._DISARM_ONLY_TOOLS); an empty call earns no "
        "exemption, so {} is the strictest reading, not a bypass"
    ),
}
# Guarded by prefix: MCP tools. Their arguments are per-tool and validated by
# the MCP server's own schema and the daemon-side gates, not by a name table.
_PRETOOL_ARGUMENT_FREE_PREFIXES: dict[str, str] = {
    "mcp__": "MCP tool: per-tool arguments, schema-validated by the MCP server",
}
# Mirror of _TOOL_NAME_ALIASES in opencode_plugin.js (pinned by test).
_PRETOOL_TOOL_ALIASES = {
    "applypatch": "apply_patch",
    "apply-patch": "apply_patch",
    "multi_edit": "multiedit",
    "multi-edit": "multiedit",
    "list_dir": "listdir",
    "list-dir": "listdir",
}


def _canonical_pretool_tool(tool_name: str) -> str:
    bare = str(tool_name or "").strip().lower()
    return _PRETOOL_TOOL_ALIASES.get(bare, bare)


def _pretool_args_refusal(tool_name: str, tool_input: Any) -> tuple[str, str]:
    """``(reason, why_code)`` when the call must be refused before the gate:
    a required argument missing/empty/non-string, a non-object input, or a
    tool this validator does not classify. ``("", "")`` when well-formed."""
    bare = _canonical_pretool_tool(tool_name)
    if bare in _PRETOOL_ARGUMENT_FREE:
        return "", ""
    if any(bare.startswith(p) for p in _PRETOOL_ARGUMENT_FREE_PREFIXES):
        return "", ""
    required = _PRETOOL_REQUIRED_ARGS.get(bare)
    if not required:
        reason = (
            f"AIDOCS gate refused '{tool_name}': the bridge has no argument "
            "contract for this tool, so it cannot tell a well-formed call from "
            "an empty one. Unknown tools are refused closed [pretool_tool_unknown]."
        )
        return reason, "pretool_tool_unknown"
    if isinstance(tool_input, dict):
        for key in required:
            value = tool_input.get(key)
            if isinstance(value, str) and value.strip():
                return "", ""
        detail = "none of " + "/".join(required) + " is a non-empty string"
    else:
        detail = f"tool_input is {type(tool_input).__name__}, not an object"
    reason = (
        f"AIDOCS gate refused '{tool_name}': the call carries no usable argument "
        f"for this tool's gate ({detail}). A malformed call is refused closed "
        "[pretool_args_missing]."
    )
    return reason, "pretool_args_missing"


def _handle_pretool(payload: dict) -> dict:
    """Thin shim. The pretool pipeline composition lives in
    ToolGate.evaluate_tool; this handler only translates the CLI's
    JSON envelope into Python kwargs and back.
    """
    from .tool_gate_service import ToolGate

    project_root = Path(payload["project_root"])
    _args_reason, _args_why = _pretool_args_refusal(
        str(payload.get("tool_name") or ""),
        payload.get("tool_input") if "tool_input" in payload else {},
    )
    if _args_reason:
        from .tool_gate_service import ToolGateResult

        return _result_to_dict(ToolGateResult.deny(reason=_args_reason, why=(_args_why,)))
    runtime = _runtime_for_cli(project_root)
    result = ToolGate(runtime).evaluate_tool(
        tool_name=str(payload.get("tool_name") or ""),
        tool_input=payload.get("tool_input") or {},
        host_session_id=str(payload.get("host_session_id") or ""),
        project_root=project_root,
        host_kind=str(payload.get("host_kind") or "unknown"),
        payload=payload.get("payload") or {},
        lane_id=payload.get("lane_id"),
        # #1308: no explicit agent_id -- core reads the axis evaluate_event
        # stamped from this envelope (the stamp is authoritative).
    )

    # ShellPolicy shadow (Batch 1.6, observe-only). Side-effect-free:
    # consumes the already-computed live verdict, never re-runs the
    # cascade, never blocks. host_kind drives the capability matrix; an
    # unknown / unproven host fails closed to skipped_unguardable.
    try:
        from .shell_policy_shadow import run_pretool_shadow

        run_pretool_shadow(
            project_root=project_root,
            host=str(payload.get("host_kind") or "unknown"),
            tool_name=str(payload.get("tool_name") or ""),
            tool_input=payload.get("tool_input") or {},
            host_session_id=str(payload.get("host_session_id") or ""),
            live_verdict=str(result.verdict or ""),
            live_why=tuple(result.why or ()),
        )
    except Exception:
        pass

    # Host-agnostic native-tool lease (r0b 3e084f64): OpenCode executes its own
    # native tools, so the lease is registered here, BEFORE the allow is
    # returned, and released in _handle_posttool.
    # #1303: keyed on the host call id the plugin forwards. With NO call id
    # nothing is guessed: the core admits the call as the single in-flight
    # instance of (session, tool, args) and refuses an identical one while it
    # runs, so a completion always releases exactly its own lease.
    _why = _native_lease_pre(project_root, payload, denied=str(result.verdict or "") == "deny")
    if _why:
        from .tool_gate_service import ToolGateResult

        return _result_to_dict(
            ToolGateResult.deny(reason=_why, why=("branch_transition_barrier",))
        )

    return _result_to_dict(result)


def _native_lease_pre(project_root: Path, payload: dict, *, denied: bool) -> str:
    from . import hook_pipeline as _hp

    inner = payload.get("payload") or {}
    return _hp.native_tool_pre(
        project_root,
        host_kind=_host_kind(payload),
        host_session_id=str(payload.get("host_session_id") or ""),
        tool_use_id=str(inner.get("tool_use_id") or payload.get("tool_use_id") or ""),
        tool_name=str(payload.get("tool_name") or ""),
        tool_input=payload.get("tool_input") or {},
        denied=denied,
        # #1303 parity: the host's working directory, as the plugin forwards
        # it (opencode_plugin.js: the session directory). NO project_root
        # fallback: the core resolves relative paths and a shell's `workdir`
        # against it, and refuses what it cannot locate.
        cwd=str(payload.get("cwd") or inner.get("cwd") or ""),
    )


def _host_kind(payload: dict) -> str:
    """The host kind this CLI invocation PROVES. The caller passes host_kind
    explicitly; an absent one is UNKNOWN, never an attested host name."""
    from . import hook_pipeline as _hp

    marker = str(payload.get("host_kind") or "").strip()
    if not marker:
        return _hp.UNKNOWN_HOST_KIND
    from . import branch_transition_barrier as _btb

    return _btb.canonical_host_kind(marker) or _hp.UNKNOWN_HOST_KIND


def _native_lease_post(payload: dict) -> str:
    from . import hook_pipeline as _hp

    inner = payload.get("payload") or {}
    return _hp.native_tool_post(
        host_kind=_host_kind(payload),
        host_session_id=str(payload.get("host_session_id") or ""),
        tool_use_id=str(inner.get("tool_use_id") or payload.get("tool_use_id") or ""),
        tool_name=str(payload.get("tool_name") or ""),
        tool_input=payload.get("tool_input") or {},
    )


def _handle_posttool(payload: dict) -> dict:
    # FIRST: release the native-tool lease, whatever the rest of this handler
    # does (a failure downstream must not strand the lease). #1303: the outcome
    # is REPORTED on the result (native_lease_release); "unmatched" means the
    # completion matched no admission and released nothing.
    _native_release = _native_lease_post(payload)
    from .lifecycle_service import LifecycleService

    project_root = Path(payload["project_root"])
    runtime = _runtime_for_cli(project_root)
    lc = LifecycleService(runtime)

    tool_name = str(payload.get("tool_name") or "")
    tool_input = payload.get("tool_input") or {}
    tool_response = payload.get("tool_response") or ""
    host_session_id = str(payload.get("host_session_id") or "")
    inner_payload = payload.get("payload") or {}
    agent_id = str(payload.get("agent_id") or "")
    lane_id = payload.get("lane_id")

    # Output-guard scan
    result_text = (
        tool_response if isinstance(tool_response, str) else json.dumps(tool_response, default=str)
    )
    guard = lc.on_tool_end_output_guard(
        tool_name=tool_name,
        result_text=result_text,
        host_session_id=host_session_id,
        agent_id=agent_id,
        project_root=project_root,
    )

    # Host READ output secret policy (read-gate content layer). For hosts
    # that can replace output before context, returns redacted_text +
    # audits host_read_output_redacted; otherwise a forensic
    # host_read_output_guard_finding (status=degraded) — the PreToolUse
    # path block is the real defense there. host_kind drives capability.
    host_read_guard = None
    host_read_redacted_text = None
    if tool_name.strip().lower() == "read":
        host_read_guard = lc.on_host_read_output(
            tool_name=tool_name,
            path=str(_extract_read_path(tool_input)),
            result_text=result_text,
            host_session_id=host_session_id,
            host_kind=str(payload.get("host_kind") or ""),
            project_root=project_root,
            agent_id=agent_id,
        )
        host_read_redacted_text = host_read_guard.redacted_text

    # Universal post-tool audit
    audit = lc.on_post_tool_use_audit(
        tool_name=tool_name,
        tool_input=tool_input,
        tool_response=tool_response,
        host_session_id=host_session_id,
        project_root=project_root,
        payload=inner_payload,
        lane_id=lane_id,
    )

    # Edit-lifecycle follow-through nudge (2026-05-20). When a write/
    # edit tool just ran in a managed session, fold the task-lifecycle
    # nudge string into additional_context_blocks so hosts that
    # forward it (OpenCode session prompt context, CC additionalContext)
    # show the next-step hint without each host re-implementing the
    # decision tree. Pure derivation from runtime.host_state().
    nudge_blocks: list[str] = []
    try:
        normalized_tool = tool_name.lower()
        if normalized_tool in {
            "edit",
            "write",
            "multiedit",
            "ai_replace",
            "ai_edit_lines",
            "ai_str_replace",
            "ai_batch_edit",
            "ai_create_file",
            "ai_insert_lines",
        }:
            try:
                host_state = runtime.host_state(
                    project_root,
                    host_session_id=host_session_id,
                )
            except Exception:
                host_state = {}
            lifecycle = (
                host_state.get("lifecycle_state", {}) if isinstance(host_state, dict) else {}
            )
            nudge = lc.build_followthrough_nudge(lifecycle)
            if nudge:
                nudge_blocks.append(nudge)
    except Exception:
        # Nudge derivation is best-effort; never fails the posttool path.
        pass

    out = {
        "audit_events": (
            _result_to_dict(audit).get("audit_events", [])
            + _result_to_dict(guard).get("audit_events", [])
            + (_result_to_dict(host_read_guard).get("audit_events", []) if host_read_guard else [])
        ),
        "output_guard_findings": _result_to_dict(guard).get("side_effects", []),
        "additional_context_blocks": nudge_blocks,
        "why": list(audit.why)
        + list(guard.why)
        + (list(host_read_guard.why) if host_read_guard else []),
    }
    # Only present when the host can pre-context redact AND a secret was
    # found — the host substitutes the tool result with this text.
    if host_read_redacted_text is not None:
        out["redacted_tool_response"] = host_read_redacted_text
    out["native_lease_release"] = _native_release
    if _native_release == "unmatched":
        out["why"] = list(out.get("why") or []) + ["native_lease_unmatched"]
    return out


def _extract_read_path(tool_input: dict) -> str:
    if not isinstance(tool_input, dict):
        return ""
    for key in ("file_path", "filePath", "path", "target"):
        v = tool_input.get(key)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return ""


def _handle_prompt_mutate(payload: dict) -> dict:
    from .prompt_submit_service import PromptSubmitService

    project_root = Path(payload["project_root"])
    runtime = _runtime_for_cli(project_root)
    inner_payload = dict(payload.get("payload") or {})
    if "prompt" not in inner_payload and payload.get("prompt"):
        inner_payload["prompt"] = payload["prompt"]
    if "session_id" not in inner_payload and payload.get("host_session_id"):
        inner_payload["session_id"] = payload["host_session_id"]
    grant_eligible = _grant_eligible_for_payload("prompt_mutate", payload)
    result = PromptSubmitService(runtime).evaluate_submit(
        project_root,
        inner_payload,
        host_kind=str(payload.get("host_kind") or "unknown"),
        audit_source="host_adapter_cli.prompt_mutate",
        grant_eligible=grant_eligible,
    )
    host_kind = str(payload.get("host_kind") or "unknown").strip().lower()
    supports_additional_context = bool(payload.get("supports_additional_context"))
    return result.to_adapter_dict(
        rewrite_context_fallback=(
            host_kind != "claude_code" and not supports_additional_context
        )
    )


def _handle_session_start(payload: dict) -> dict:
    """The adapter's SessionStart: the SAME rail Claude Code's hook runs (#1192).

    It used to build the startup context and nothing else, so an OpenCode
    session never bound its window and every identity-scoped MCP tool refused
    ``no_caller_identity`` -- while the plugin's own gate was asking for a
    binding that only such a tool could make.

    THE WINDOW IS MEASURED HERE, IN THIS PROCESS, and nowhere else. This CLI is
    the process the host spawned (the OpenCode plugin ``spawnSync``s it
    directly), so its ancestry IS the host window's -- the same reason
    ``claude_hook`` stamps in the hook process. The payload is rebuilt from the
    host-stated session id rather than forwarded, so a window key arriving on
    stdin is never read: ``stamp_payload_window`` writes the measured one (or
    the honest empty with its reason) and ``on_session_start`` reads only that.

    The lease is then written by ``hook_pipeline.on_session_start`` exactly as
    for Claude Code -- incumbent-wins, one conversation per window, reap and
    heal -- and, for OpenCode, adds the session to the window's per-session
    member set, so several sessions in one instance each resolve to themselves
    (via the plugin's per-call claim). The lease stays the sole authority.
    """
    from . import hook_pipeline as _hp
    from .window_key import stamp_payload_window

    project_root = Path(payload["project_root"])
    runtime = _runtime_for_cli(project_root)
    host_payload: dict = {
        "session_id": str(payload.get("host_session_id") or "").strip(),
    }
    for key in ("model", "context_window", "model_context_window"):
        if payload.get(key):
            host_payload[key] = payload[key]
    window = stamp_payload_window(host_payload)
    out = _hp.on_session_start(
        runtime, project_root, host_payload, host_kind=_host_kind(payload)
    )
    hso = (out or {}).get("hookSpecificOutput") or {}
    # The adapter's explicit worker fence still holds (on_session_start fences
    # on the worker env var; a caller may also state it). It fences the
    # CONTEXT only: a worker is still its own window and still gets a lease.
    context = "" if payload.get("is_worker_proc") else hso.get("additionalContext")
    return {
        "context": context or "",
        "lease_written": _lease_written(
            project_root,
            str(window.get("window_key") or ""),
            host_payload["session_id"],
            _host_kind(payload),
        ),
        "window": {
            "window_key": str(window.get("window_key") or ""),
            "reason": str(window.get("reason") or ""),
        },
    }


def _lease_written(
    project_root: Path, window_key: str, session_id: str, host_kind: str
) -> bool:
    """Did THIS SessionStart leave a lease that resolves this session? (#1192)

    READ BACK from the persisted store, for exactly this window and session --
    not inferred from window discovery. ``on_session_start`` swallows every
    write failure by design (a session start is never refused), and the
    incumbent-wins rule may decline the claim, so the only honest "recorded"
    is the row that is actually there. The plugin confirms a session only on
    True, so a False here keeps it retrying.

    Never creates the store: a project without one has no lease (and opening
    the store would adopt the folder by side effect).
    """
    if not window_key or not session_id:
        return False
    try:
        from .window_binding_store import WindowBindingStore, is_per_session_host

        store = WindowBindingStore()
        if not store.db_path(project_root).exists():
            return False
        if is_per_session_host(host_kind):
            return bool(
                store.window_session_membership(project_root, window_key, session_id)[1]
            )
        row = store.window_conversation(project_root, window_key)
        return str(row.get("host_session_id") or "").strip() == session_id
    except Exception:  # noqa: BLE001 -- unreadable is "not confirmed", never True
        return False


def _build_compaction_blocks(project_root: Path, session_id: str) -> list[str]:
    """Assemble the structured continuation-summary blocks the host
    should prepend to its compaction prompt. Mirror of the JS
    buildCompactionContext, now canonical-Python so every host (OC /
    CC / Codex) gets the same compaction context with identical
    output shape.

    Reads:
      - canonical memory_index (top 10 active durable-memory paths) — SQLite-only
        doctrine (2026-06): no .MEMORY/INDEX.md markdown read
      - ROADMAP_2_0_0.md / ROADMAP.md / mcp/ROADMAP.md (first match)
      - .MEMORY/sessions/<sid>/SESSION.md
      - .MEMORY/sessions/<sid>/plans/PLAN.md
      - .MEMORY/sessions/<sid>/<sid>.handoff.md
      - the session's last 8 activity rows from execution_events (#1223:
        journal.md no longer exists)

    Best-effort: missing files / read errors are silently skipped.
    """

    def _read(p: Path) -> str:
        try:
            return p.read_text(encoding="utf-8")
        except Exception:
            return ""

    def _take_first_nonempty(text: str, n: int) -> list[str]:
        out: list[str] = []
        for line in text.splitlines():
            if line.strip():
                out.append(line)
                if len(out) >= n:
                    break
        return out

    blocks: list[str] = []
    # SQLite-only doctrine (2026-06): durable memory is canonical in memory_index;
    # the legacy .MEMORY/INDEX.md is retired and NOT read. Summarize the canonical
    # active rows instead.
    try:
        from . import memory_sqlite_store as _msq

        entries = _msq.list_entries(project_root)[:10]
        if entries:
            blocks.append(
                "Memory index (canonical):\n"
                + "\n".join(f"- {e.path}" for e in entries),
            )
    except Exception:
        pass

    for candidate in (
        project_root / "ROADMAP_2_0_0.md",
        project_root / "ROADMAP.md",
        project_root / "mcp" / "ROADMAP.md",
    ):
        text = _read(candidate)
        if text:
            blocks.append(
                "Roadmap:\n" + "\n".join(f"- {ln}" for ln in _take_first_nonempty(text, 10)),
            )
            break

    if session_id:
        sess_dir = project_root / ".MEMORY" / "sessions" / session_id
        session_text = _read(sess_dir / "SESSION.md")
        if session_text:
            blocks.append(
                "Session:\n"
                + "\n".join(f"- {ln}" for ln in _take_first_nonempty(session_text, 12)),
            )
        plan_text = _read(sess_dir / "plans" / "PLAN.md")
        if plan_text:
            blocks.append(
                "Plan:\n" + "\n".join(f"- {ln}" for ln in _take_first_nonempty(plan_text, 12)),
            )
        handoff_text = _read(sess_dir / f"{session_id}.handoff.md")
        if handoff_text:
            blocks.append(
                "Handoff:\n"
                + "\n".join(f"- {ln}" for ln in _take_first_nonempty(handoff_text, 12)),
            )
        from .execution_index_store import ExecutionIndexStore

        activity_lines = ExecutionIndexStore().session_activity_lines(
            project_root,
            session_id,
            last_n=8,
        )
        if activity_lines:
            blocks.append("Recent activity:\n" + "\n".join(activity_lines))
    return blocks


_COMPACTION_PREAMBLE: tuple[str, ...] = (
    "Ignore the default generic compaction style.",
    "Create a continuation summary that preserves AIDOCS structured state first.",
    ("Read and preserve the important information from project memory, "
    "roadmap, session plan, handoff, and recent session activity."),
    ("Prioritize current actionable work, blockers, what failed, and next "
    "steps over conversational filler."),
    "Do not duplicate long prose if the same information already exists in structured artifacts.",
    "Produce a concise but complete continuation summary for the next agent.",
)


def _handle_compact(payload: dict) -> dict:
    from .lifecycle_service import LifecycleService

    project_root = Path(payload["project_root"])
    runtime = _runtime_for_cli(project_root)
    lc = LifecycleService(runtime)

    host_session_id = str(payload.get("host_session_id") or "")
    # Side effects (token reset, epoch bump, grace stamp).
    result = lc.on_post_compact(
        host_kind=str(payload.get("host_kind") or "unknown"),
        host_session_id=host_session_id,
        project_root=project_root,
    )

    # Assemble the continuation prompt the host renders verbatim.
    # The session-specific blocks come ONLY from the caller's own bound
    # session (main() stamped the payload's window as the request identity).
    # An unbound or unresolvable window gets the project-level blocks and no
    # session blocks. The window id is never reinterpreted as an AIDOCS
    # session id: they are different axes, and a collision would hand an
    # unbound window a foreign session's plan and journal (r0b1 139a0fe9-0e7).
    managed_sid = ""
    try:
        from .managed_mode_service import resolve_managed_session

        managed_sid = resolve_managed_session(runtime.hub.managed_mode, project_root)
    except Exception:
        managed_sid = ""

    blocks = _build_compaction_blocks(project_root, managed_sid)
    prompt = "\n\n".join(list(_COMPACTION_PREAMBLE) + list(blocks))

    out = _result_to_dict(result)
    out["prompt"] = prompt
    out["compaction_blocks"] = blocks
    return out


def _handle_oc_chat_message(payload: dict) -> dict:
    """OpenCode chat.message event — Phase-3 thin-adapter migration.

    Computes the entire shape the JS chat.message hook needs to render:

      session_prompt_context — the composed system-prompt text (was
                               buildPromptContext in JS)
      session_classification — action_kind for messages.transform
                               directive injection (was classifyPromptAction)
      should_inject_startup  — whether the JS should fold session-start
                               blocks into the context this turn
      startup_blocks         — the structured session-start blocks
                               when should_inject_startup is true
      is_aidocs_command      — when True, the prompt was '/aidocs' or
                               the equivalent plain-text form; JS
                               should set the activeCommand marker
                               and use buildAidocsExecutionPrompt
                               (kept JS-side as a host-specific
                               command-routing concern, not law)

    The JS hook stops MAKING decisions and just RENDERS what the
    canonical service produces.
    """
    from .intent_guard import classify_action
    from .lifecycle_service import LifecycleService
    from .prompt_submit_service import PromptSubmitService

    project_root = Path(payload["project_root"])
    runtime = _runtime_for_cli(project_root)
    host_session_id = str(payload.get("host_session_id") or "")
    prompt_text = str(payload.get("prompt") or "")
    active_command = str(payload.get("active_command") or "")
    startup_already_injected = bool(payload.get("startup_already_injected"))

    out: dict = {
        "session_prompt_context": "",
        "session_classification": "",
        "should_inject_startup": False,
        "startup_blocks": [],
        "is_aidocs_command": False,
    }

    # /aidocs command detection — same canonical condition the JS used.
    stripped = prompt_text.strip().lstrip("/").lower()
    if active_command == "aidocs" or stripped.startswith("aidocs"):
        out["is_aidocs_command"] = True
        return out

    # Run one canonical prompt-submit transaction for the OpenCode host.
    # The service owns doctrine, rollback, and degradation semantics; this
    # adapter only renders its host-neutral result into OpenCode's shape.
    submit_result = PromptSubmitService(runtime).evaluate_submit(
        project_root,
        {
            "prompt": prompt_text,
            "session_id": host_session_id,
        },
        host_kind="opencode",
        audit_source="host_adapter_cli.oc_chat_message",
        grant_eligible=_grant_eligible_for_payload(
            "oc_chat_message",
            payload,
        ),
    )
    submit_out = submit_result.to_adapter_dict()
    ctx_blocks = list(submit_out.pop("additional_context_blocks", ()))
    out.update(submit_out)

    # Pull actor-scoped host_state for managed-mode/lifecycle/skills.
    try:
        host_state = runtime.host_state(
            project_root,
            host_session_id=host_session_id,
        )
    except Exception:
        host_state = {}

    session_state = (
        host_state.get("session_state", {})
        if isinstance(host_state, dict)
        else {}
    )
    managed = bool(session_state.get("managed", False))
    session_id_resolved = str(session_state.get("session_id") or "")
    startup_state = str(session_state.get("state") or "")

    should_inject_startup = bool(
        managed
        and startup_state == "ready"
        and session_id_resolved
        and not startup_already_injected,
    )
    out["should_inject_startup"] = should_inject_startup

    if should_inject_startup:
        try:
            lc = LifecycleService(runtime)
            ctx = lc.build_session_start_context(
                host_kind="opencode",
                host_session_id=host_session_id,
                project_root=project_root,
                is_worker_proc=False,
            )
            if ctx:
                out["startup_blocks"] = [ctx] if isinstance(ctx, str) else list(ctx)
        except Exception:
            out["startup_blocks"] = []

    # Compose the session prompt context the JS would have built
    # via buildPromptContext. PromptMutator-produced additional
    # context blocks come first (they carry the security/freeze
    # advisories), then a managed-mode summary block.
    composed: list[str] = []
    if ctx_blocks:
        composed.extend(ctx_blocks)
    if managed and session_id_resolved:
        composed.append(
            f"AIDOCS-managed mode is active for this project. "
            f"Bound session: `{session_id_resolved}`. "
            f"Stay in the bound AIDOCS session and call the canonical "
            f"AIDOCS tools for memory/task/session lifecycle.",
        )
    if should_inject_startup and out["startup_blocks"]:
        composed.append(
            "Session start context for this conversation:\n" + "\n\n".join(out["startup_blocks"]),
        )
    # Operator-intent resolution is already included in the canonical service result.
    out["session_prompt_context"] = "\n\n".join(composed)

    # Classification for downstream messages.transform directive
    # injection. classify_action is the canonical Python entry the
    # JS used to subprocess into.
    if managed:
        try:
            cls = classify_action(prompt_text)
            out["session_classification"] = (
                str(
                    cls.get("action_kind") or "",
                )
                if isinstance(cls, dict)
                else ""
            )
        except Exception:
            out["session_classification"] = ""

    return out


# Mirror of the JS plugin's ACTION_TOOL_DIRECTIVES table. The
# strings are canonical AIDOCS guidance for each action_kind; keeping
# them in Python lets the canonical service compose the full
# message-transform envelope without the JS needing to know the
# content. The JS plugin still exposes a JS copy for backwards-
# compat with existing tests, but the active rendering path goes
# through this Python table.
_ACTION_TOOL_DIRECTIVES: dict = {
    "edit": (
        "`task_begin` → `ai_get_lines` (read) → `ai_replace` (mode=string/anchor/symbol/lines) or "
        "`ai_batch_edit` (write) → `task_complete`. Do NOT mix edit "
        'methods. Before editing: `ai_get_symbol_info(kind="signature")` '
        'or `kind="constructor"` to confirm signatures. '
        'CSS: `ai_trace(class, mode="css_class")`. '
        'DB: `ai_schema(entity, mode="entity")`.'
    ),
    "trace": (
        '`ai_find(query, mode="references")` → '
        '`ai_trace(query, mode="field_flow"|"css_class"|"api_to_ui")`. '
        'DB: `ai_schema("Source→Target", mode="trace_path")`.'
    ),
    "understand": (
        "`session_resume_bundle` (project/session/skills/plan overview) → "
        "`action_surface_current_session_bundle` (likely next tools) → "
        '`ai_find(query, mode="symbols")` → `ai_get_symbol_snippet`. '
        'Precision: `ai_get_symbol_info(kind="signature"|'
        '"constructor"|"enum"|"api"|"properties")`. '
        'Broad: `ai_bundle(concept, mode="subsystem")`. '
        'DB: `ai_schema(name, mode="entity")`.'
    ),
    "read_error": (
        '`ai_find(symbol, mode="symbols")` → '
        '`ai_find(symbol, mode="references")` → '
        "`ai_get_symbol_snippet`. "
        'DB: `ai_schema(entity, mode="entity")`.'
    ),
    "investigate": (
        "`session_resume_bundle` (overview) → "
        "`action_surface_current_session_bundle` (common path) → "
        "`ai_investigate(concept)` for guided navigation. Or: "
        '`ai_bundle(concept, mode="subsystem")` → '
        '`ai_find(concept, mode="mutations"|"validation"|"policy")`.'
    ),
    "inspect": (
        "`session_resume_bundle` (overview) → "
        "`action_surface_current_session_bundle` (common path) → "
        '`ai_get_dependencies` / `ai_find(mode="references")` → '
        "`ai_get_modules`. Read only after narrowing."
    ),
}


def _get_action_directive(action_kind: str) -> str:
    return _ACTION_TOOL_DIRECTIVES.get(action_kind, "")


def _handle_oc_message_transform(payload: dict) -> dict:
    """OpenCode messages.transform — Phase-4 thin-adapter migration.

    Returns the parts the JS hook should APPEND to the last user
    message, and a flag indicating whether the entire last-message
    parts list should be REPLACED (the /aidocs command case).

      replace_parts        — when truthy, JS swaps last.parts entirely
                             with these. Empty otherwise.
      append_parts         — JS appends each entry to last.parts.

    Computed:
      - Plan-continuation injection: when the prompt is a short
        continuation phrase AND PLAN.md has unchecked steps, append
        the next-step nudge.
      - Action-directive injection: when classification matches a
        MESSAGE_DIRECTIVE_ACTIONS kind, append the directive.
      - /aidocs command: replace with buildAidocsExecutionPrompt
        (the actual prompt text is canonical; JS just renders).
    """
    project_root = Path(payload["project_root"])
    runtime = _runtime_for_cli(project_root)
    prompt_text = str(payload.get("prompt") or "")
    active_command = str(payload.get("active_command") or "")
    session_classification = str(payload.get("session_classification") or "")
    inject_directives = bool(payload.get("inject_directives", True))

    out: dict = {
        "replace_parts": [],
        "append_parts": [],
    }

    # /aidocs command — replace entirely.
    stripped = prompt_text.strip().lstrip("/").lower()
    if active_command == "aidocs" and stripped.startswith("aidocs"):
        # The JS still owns the literal prompt text for /aidocs
        # (buildAidocsExecutionPrompt assembles from .aidocs/
        # templates) — pure rendering. We just signal the replace.
        out["replace_parts"] = [{"type": "text", "marker": "aidocs_command"}]
        return out

    if not inject_directives:
        return out

    # Plan continuation: short user message + PLAN.md has unchecked steps.
    import re

    trimmed = re.sub(
        r"<tool-directive[^>]*>[\s\S]*?</tool-directive>",
        "",
        prompt_text,
    ).strip()
    is_continuation = len(trimmed) < 40 and re.match(
        r"^(ok|continue|next|go|yes|yep|yeah|sure|do it|"
        r"keep going|proceed|all of them|perfect|great|nice|good)",
        trimmed,
        re.IGNORECASE,
    )
    if is_continuation:
        try:
            host_state = runtime.host_state(
                project_root,
                host_session_id=str(payload.get("host_session_id") or "").strip(),
            )
            sid = str(host_state.get("session_id") or "") if isinstance(host_state, dict) else ""
            managed = bool(host_state.get("managed")) if isinstance(host_state, dict) else False
            if managed and sid:
                plan_path = project_root / ".MEMORY" / "sessions" / sid / "plans" / "PLAN.md"
                if plan_path.is_file():
                    plan_text = plan_path.read_text(encoding="utf-8")
                    incomplete = [
                        re.sub(r"^\s*-\s*\[\s*\]\s*", "", ln).strip()
                        for ln in plan_text.splitlines()
                        if re.match(r"^\s*-\s*\[\s*\]", ln)
                    ]
                    incomplete = [s for s in incomplete if s]
                    if incomplete:
                        out["append_parts"].append(
                            {
                                "type": "text",
                                "text": (
                                    f"\n<plan-continuation>\n"
                                    f"Session plan has {len(incomplete)} "
                                    f"incomplete step(s). Next: "
                                    f"{incomplete[0]}\n"
                                    f"Continue implementing. Do not stop "
                                    f"to ask — the user confirmed.\n"
                                    f"</plan-continuation>"
                                ),
                            },
                        )
        except Exception:
            pass

    # Action directive injection.
    MESSAGE_DIRECTIVE_ACTIONS = {
        "edit",
        "write_memory",
        "task_begin",
        "task_update",
        "task_complete",
    }
    if session_classification and session_classification in MESSAGE_DIRECTIVE_ACTIONS:
        directive = _get_action_directive(session_classification)
        if directive:
            out["append_parts"].append(
                {
                    "type": "text",
                    "text": (
                        f'\n<tool-directive action="{session_classification}">\n'
                        f"{directive}\n</tool-directive>"
                    ),
                },
            )
    return out


# Typed event-kind constants. Host adapters MUST reference these
# rather than pass raw strings, so a typo can't silently downgrade
# a pretool gate to a continue-on-unknown response. The JS mirror
# is the EVENTS object in opencode_plugin.js.
EVENT_PRETOOL: str = "pretool"
EVENT_POSTTOOL: str = "posttool"
EVENT_PROMPT_MUTATE: str = "prompt_mutate"
EVENT_SESSION_START: str = "session_start"
EVENT_COMPACT: str = "compact"
EVENT_OC_CHAT_MESSAGE: str = "oc_chat_message"
EVENT_OC_MESSAGE_TRANSFORM: str = "oc_message_transform"

HANDLERS: dict = {
    EVENT_PRETOOL: _handle_pretool,
    EVENT_POSTTOOL: _handle_posttool,
    EVENT_PROMPT_MUTATE: _handle_prompt_mutate,
    EVENT_SESSION_START: _handle_session_start,
    EVENT_COMPACT: _handle_compact,
    EVENT_OC_CHAT_MESSAGE: _handle_oc_chat_message,
    EVENT_OC_MESSAGE_TRANSFORM: _handle_oc_message_transform,
}

# Security-relevant events fail closed: any error path returns
# verdict="deny". Other events fail open with verdict="continue".
# This mirrors the doctrine in /goal §"fail closed where security
# decisions are undecided" and the AIDOCS edit-gate convention
# (gate lookup error → refuse closed).
FAIL_CLOSED_EVENTS: frozenset[str] = frozenset({EVENT_PRETOOL})


def _failure_envelope(event_kind: str, reason: str, **extra: object) -> dict:
    """Build the right failure envelope for the event kind."""
    base: dict = {"reason": reason, "error": reason}
    base.update(extra)
    if event_kind in FAIL_CLOSED_EVENTS:
        base["verdict"] = "deny"
    else:
        base["verdict"] = "continue"
    return base


def evaluate_event(event_kind: str, payload: object) -> tuple[str, int]:
    """Evaluate ONE event: ``(the JSON text to emit, exit code)``.

    The single evaluation path for both transports: the cold CLI (``main``)
    and the resident OpenCode worker (``host_adapter_worker``). Every failure
    is the event's own envelope (deny for FAIL_CLOSED_EVENTS, continue
    otherwise), so the two transports cannot disagree on a verdict.
    """
    if event_kind not in HANDLERS:
        return (
            json.dumps(_failure_envelope(event_kind, f"unknown event_kind {event_kind!r}")),
            1,
        )
    if not isinstance(payload, dict):
        return (
            json.dumps(
                _failure_envelope(
                    event_kind,
                    f"payload must be a JSON object, got {type(payload).__name__}",
                ),
            ),
            1,
        )

    # IDENTITY COMES FROM THE HOST (operator 2026-09-29): this adapter's
    # payload carries the host's own session id -- the same evidence a Claude
    # Code hook payload gives claude_hook.handle, which stamps it. Unstamped,
    # every caller-authority read here fell back to the per-project singleton
    # (last connect wins). A payload with NO id is stamped as scoped-and-
    # empty, so every gate refuses it instead of borrowing another window.
    from .mcp_server_runtime_helpers import (
        reset_request_host_identity,
        set_request_host_identity,
    )

    _identity = set_request_host_identity(
        str(payload.get("host_session_id") or "").strip(),
        host_kind=_host_kind(payload),
        # #1308: the SUBAGENT axis, from the SAME envelope evidence as the
        # session id (top-level only; the inner host payload is not
        # attribution). Blank/absent = main thread, as before. The deployed
        # OpenCode plugin sends none today.
        agent_id=str(payload.get("agent_id") or "").strip(),
    )
    try:
        result = HANDLERS[event_kind](payload)
    except Exception as exc:
        return (
            json.dumps(
                _failure_envelope(
                    event_kind,
                    f"{type(exc).__name__}: {exc}",
                    trace=traceback.format_exc(limit=3),
                ),
            ),
            1,
        )
    finally:
        reset_request_host_identity(_identity)

    try:
        return json.dumps(result, default=str), 0
    except Exception as exc:
        return (
            json.dumps(
                _failure_envelope(
                    event_kind,
                    f"result serialization failed: {exc}",
                ),
            ),
            1,
        )


def main(argv: list[str] | None = None) -> int:
    # #1095: install-wide startup steps at process entry. Never raises.
    from .process_bootstrap import run_process_bootstrap

    run_process_bootstrap()
    argv = list(argv) if argv is not None else sys.argv[1:]
    if not argv:
        # No event kind → unknown context; the safest default is to
        # NOT grant security clearance. continue is fine here because
        # there's no specific tool call to deny.
        print(json.dumps({"error": "no event_kind", "verdict": "continue"}))
        return 1
    event_kind = argv[0]
    if event_kind not in HANDLERS:
        print(
            json.dumps(
                _failure_envelope(
                    event_kind,
                    f"unknown event_kind {event_kind!r}",
                ),
            ),
        )
        return 1
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
    except Exception as exc:
        print(
            json.dumps(
                _failure_envelope(
                    event_kind,
                    f"invalid stdin JSON: {exc}",
                ),
            ),
        )
        return 1

    text, code = evaluate_event(event_kind, payload)
    print(text)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
