"""Shared MCP-direct tool-call gate cascade.

Slice 1 (canonical 2026-04-29). Extracted from the working
``_run_shell_unified`` body so every MCP tool surface can route
through the same managed-mode/freeze/orchestrator/needs_confirmation
cascade WITHOUT depending on the host's PreToolUse hook.

Single entry point:

    enforce_tool_call(
        hub, project_root, tool_name, tool_input,
        *, fail_closed=True, include_freeze=True,
    ) -> EnforceResult

    EnforceResult.refusal is None  → caller proceeds with the tool.
    EnforceResult.refusal is dict  → caller returns it verbatim. The
    refusal carries blocked_by + reason + (optional) freeze_state.

Behavior parity with ``_run_shell_unified`` (lines 36–189 of
``server_run_tools.py``):

  1. Resolve session_id once via ManagedModeService.get_mode.
  2. If include_freeze and an existing freeze row exists → return
     the existing-freeze envelope.
  3. Run AgentOrchestrator.check_tool. The cascade inside check_tool
     covers AccessGate.check_raw_shell/raw_tool/lane_tool +
     tool_policy.evaluate_tool + heuristic_judge.evaluate_tool_call +
     bash_policy via the orchestrator.
  4. needs_confirmation → mint a fresh freeze via
     ``freeze_service.build_freeze_response`` and return that envelope.
  5. ``check_tool`` raises → record an audit event and refuse
     (fail_closed=True).

Callers that already bypass the freeze layer (e.g. legacy tools that
must not block on operator confirmation) can pass include_freeze=False.
fail_closed=False is reserved for callers that genuinely want the
older fail-open behavior — none today; default stays True.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any


def _strike_actor_and_lane(project_root: Path) -> tuple[str, str]:
    """(actor, lane_id) for a security strike, from the identity seam only.

    #360: the strike scope key is a security ledger axis, so both facts
    must come from the authenticated chain (spawn-path env stamp, resolved
    principal type, or the #217 lane registry via
    ``task_actor_identity.resolve_task_actor``) — never from agent-supplied
    tool arguments. Non-worker callers (operator seat, conductor) resolve
    as the plain "agent" actor with no lane, exactly the pre-#360 shape.
    Fail-safe: any resolver error degrades to ("agent", "") — attribution
    softens, the block itself never does.
    """
    try:
        from .task_actor_identity import resolve_task_actor

        _actor_id, lane_id, is_worker = resolve_task_actor(project_root)
    except Exception:
        return "agent", ""
    if not is_worker:
        return "agent", ""
    return ("lane_worker", lane_id) if lane_id else ("subagent", "")


_PRECHECK_LOG_MAX = 200


def _log_precheck_exception(kind: str, exc: BaseException) -> None:
    """Privileged server-log diagnostics for a raised judge precheck (#1097).

    The ONLY sink for the exception message: never the tool result, never the
    audit payload. Bounded, then passed through the output-guard credential
    redactor. Best-effort -- a logging failure must never soften the refusal.
    """
    try:
        import logging

        msg = str(exc)[:_PRECHECK_LOG_MAX]
        try:
            from .output_guard import scan_text

            guarded = scan_text(msg, redact=True)
            if guarded.redacted_text is not None:
                msg = guarded.redacted_text
        except Exception:
            msg = "<unredactable; omitted>"
        logging.getLogger(__name__).warning(
            "judge_precheck_unavailable: %s: %s",
            kind,
            msg,
        )
    except Exception:
        pass


def _flat_judge_refusal(
    hub: Any,
    project_root: Path,
    *,
    session_id: str,
    tool_name: str,
    blocked_by: str,
    event_kind: str,
    rule_id: str,
    verdict_class: str,
    reason: str,
) -> EnforceResult:
    """A structured no-confirm, no-strike judge refusal.

    Mints nothing: no confirmation, no freeze row, no strike. The audit event
    is best-effort; its failure must never soften the refusal.
    """
    reason = f"{reason} (blocked_by={blocked_by})"
    try:
        hub.execution.record_event(
            project_root,
            event_kind=event_kind,
            source_kind="gate_tool.judge_taxonomy_precheck",
            session_id=session_id or None,
            capability_name=tool_name,
            action_kind="block",
            target_entity=str(rule_id or "")[:200],
            status="blocked",
            payload={
                "tool_name": tool_name,
                "rule_id": rule_id,
                "verdict_class": verdict_class,
            },
        )
    except Exception:
        pass
    return EnforceResult(
        refusal={"ok": False, "blocked_by": blocked_by, "reason": reason},
        session_id=session_id,
        decision_blocked_by=blocked_by,
        decision_reason=reason,
    )


def _refusal_path(tool_input: Any) -> str:
    """The single target path of a file-write call, or ''."""
    if not isinstance(tool_input, dict):
        return ""
    for key in ("path", "file_path"):
        value = tool_input.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""


def _judge_strike_target(rule_id: str, tool_input: Any, verdict: Any) -> str:
    """`<rule> @ <path>:<line>` (#1182) — what the strike ledger records."""
    path = _refusal_path(tool_input)
    if not path:
        return rule_id
    from .tool_gate_service import _split_evidence_line

    line_no, _snippet = _split_evidence_line(str(getattr(verdict, "evidence", "") or ""))
    return f"{rule_id} @ {path}:{line_no}" if line_no else f"{rule_id} @ {path}"


def _judge_strike_refusal_text(
    decision: Any,
    verdict: Any,
    tool_input: Any,
    outcome: Any,
    *,
    blocked_by: str,
    project_root: Path,
) -> str:
    """The malicious_forbidden refusal (#1182): ONE block from the renderer,
    the strike stated once. The ladder's own message is appended only when it
    carries something the header cannot say — a freeze (its id and recovery)
    or an amnestied retry; a plain first/second strike adds nothing."""
    rule = decision.triggering_rule_id
    recorded = bool(getattr(outcome, "recorded", False))
    count = int(getattr(outcome, "count", 0) or 0) if recorded else 0
    threshold = int(getattr(outcome, "threshold", 0) or 0) if recorded else 0
    note = ""
    if recorded and (getattr(outcome, "frozen", False) or count == 0):
        note = str(getattr(outcome, "message", "") or "")
    elif recorded and getattr(outcome, "warning", False):
        note = (
            "⚠ ONE more strike freezes this session (external operator only) — "
            "change the approach, do not retry."
        )
    elif getattr(outcome, "ledger_unavailable", False):
        # E78: say the strike was NOT recorded (ledger down); never "strike 0".
        note = str(getattr(outcome, "message", "") or "")
    try:
        from .tool_gate_service import render_judge_refusal

        command = tool_input.get("command") if isinstance(tool_input, dict) else ""
        return render_judge_refusal(
            rule_id=rule,
            verdict_class=str(decision.triggering_class or ""),
            description=str(getattr(verdict, "description", "") or ""),
            evidence=str(getattr(verdict, "evidence", "") or ""),
            recommendation=str(getattr(verdict, "recommendation", "") or ""),
            path=_refusal_path(tool_input),
            command=str(command or ""),
            strike_count=count,
            strike_threshold=threshold,
            strike_note=note,
            project_root=project_root,
        )
    except Exception:
        # A rendering failure must never soften the refusal.
        return (
            f"refused: malicious_forbidden rule {rule!r} — no confirm path "
            f"(blocked_by={blocked_by})"
        )


def _judge_taxonomy_precheck(
    hub: Any,
    project_root: Path,
    tool_name: str,
    tool_input: dict[str, Any],
    *,
    session_id: str,
) -> EnforceResult | None:
    """Run the explicit rule_id→class taxonomy decision and SHORT-CIRCUIT
    on malicious_forbidden with a durable strike. Returns None when the
    decision is ALLOW or ASK so the legacy cascade keeps owning those
    paths (defensive fallback).

    Inserted before the freeze short-circuit AND the orchestrator
    cascade so the decision happens at one single point that covers
    both inner-host paths (Claude/Codex/OpenCode calling ai_run /
    str_replace / etc.) AND the outer gate (ChatGPT through
    outer_gate.executor → srv.call_tool('ai_run') → enforce_tool_call).

    Returns:
      - EnforceResult(refusal=...) when DECISION_BLOCK_STRIKE — block,
        record a durable strike via SecurityViolationService (which
        escalates to a repeated_security_violation freeze at the
        configured threshold). Family = "judge_malicious_forbidden",
        actor + lane_id resolved from the identity seam
        (``_strike_actor_and_lane``), never from tool_input.
      - None when the decision is ALLOW or ASK — caller falls
        through to the existing cascade.

    """
    # Lazy imports — keep gate_tool's import footprint stable.
    from .heuristic_judge import evaluate_tool_call as _judge_eval
    from .intent_grant_detector import detect_destructive_intent
    from .judge_taxonomy import (
        DECISION_ALLOW,
        DECISION_ASK_CONFIRM,
        DECISION_BLOCK_FREEZE_NO_CONFIRM,
        DECISION_BLOCK_SECURITY_FAILURE,
        DECISION_BLOCK_STRIKE,
    )

    judge = _judge_eval(tool_name, tool_input, project_root=project_root)
    if not judge.verdicts:
        return None  # Nothing for the taxonomy to decide on.

    # Operator destructive intent — resolved from session-bound user
    # prompt tokens (claude_hook populates this on UserPromptSubmit;
    # the outer-gate ChatGPT path NEVER populates it because remote
    # MCP clients have no UPS surface — which is exactly the design,
    # remote clients can't fake operator intent).
    operator_intent = False
    if session_id:
        try:
            query_gate = getattr(hub, "query_gate", None)
            if query_gate is not None:
                # #893: the verdicts are passed so intent must SPEAK FOR the
                # rule that fired ("clean up the imports" is not consent to a
                # hard reset). Unmapped families keep the legacy behaviour.
                operator_intent = detect_destructive_intent(
                    query_gate,
                    project_root,
                    session_id,
                    judge.verdicts,
                )
        except Exception:
            operator_intent = False

    decision = judge.decide(operator_destructive_intent=operator_intent)
    if decision.decision in (DECISION_ALLOW, DECISION_ASK_CONFIRM):
        # Defer to the legacy cascade. ALLOW lets the cascade run other
        # checks (path discovery, freeze, RBAC, etc.); ASK_CONFIRM lets
        # the cascade build the freeze response with its existing
        # confirm machinery — we do NOT duplicate freeze minting here.
        return None
    if decision.decision == DECISION_BLOCK_FREEZE_NO_CONFIRM:
        # MACHINE-ENFORCED no-intent refusal (2026-05-26 split).
        # confirmable_destructive WITHOUT matching operator destructive
        # intent → block with NO confirm path. This was previously
        # inherited from the legacy cascade's reason-string inspection;
        # now the precheck returns a structured refusal so a downstream
        # caller cannot mis-route it to the confirm machinery.
        triggering_rule = decision.triggering_rule_id
        blocked_by = "judge_confirmable_no_intent"
        # Carry the judge's own recommendation ("Use ai_create_file / ai_replace
        # ...") so a refused shell write is POINTED at the governed tool instead
        # of only told it lacked intent (operator, 2026-08-25). Additive text.
        _rec = ""
        for _v in judge.verdicts:
            if getattr(_v, "rule_id", "") == triggering_rule:
                _rec = str(getattr(_v, "recommendation", "") or "").strip()
                break
        reason = (
            f"refused: confirmable_destructive rule {triggering_rule!r} "
            f"fired without matching operator destructive intent. "
            f"{decision.reason}"
            + (f" Do this: {_rec}" if _rec else "")
            + f" (blocked_by={blocked_by})"
        )
        try:
            hub.execution.record_event(
                project_root,
                event_kind="judge_confirmable_no_intent_block",
                source_kind="gate_tool.judge_taxonomy_precheck",
                session_id=session_id or None,
                capability_name=tool_name,
                action_kind="block",
                target_entity=triggering_rule[:200],
                status="blocked",
                payload={
                    "tool_name": tool_name,
                    "rule_id": triggering_rule,
                    "verdict_class": decision.triggering_class,
                    "operator_destructive_intent": operator_intent,
                },
            )
        except Exception:
            pass
        return EnforceResult(
            refusal={
                "ok": False,
                "blocked_by": blocked_by,
                "reason": reason,
            },
            session_id=session_id,
            decision_blocked_by=blocked_by,
            decision_reason=reason,
        )
    if decision.decision == DECISION_BLOCK_SECURITY_FAILURE:
        # The judge could not finish a security inspection. Hard refusal of
        # this invocation: no confirm path (intent was ignored upstream), and
        # NO strike — SecurityViolationService is deliberately not called,
        # because the defect is the judge's, not the caller's.
        _sf_verdict = next(
            (
                v
                for v in judge.verdicts
                if getattr(v, "rule_id", "") == decision.triggering_rule_id
            ),
            None,
        )
        _sf_rec = str(getattr(_sf_verdict, "recommendation", "") or "").strip()
        if _sf_rec:
            # #1182: a rule that knows its safe form (e.g. an unparseable
            # fragment's dynamic import) says WHERE and WHAT TO DO instead.
            from .tool_gate_service import _split_evidence_line

            _sf_line, _sf_snip = _split_evidence_line(
                " ".join(str(getattr(_sf_verdict, "evidence", "") or "").split())
            )
            _sf_path = _refusal_path(tool_input)
            _sf_where = f"{_sf_path}:{_sf_line}" if _sf_path and _sf_line else _sf_path
            _sf_reason = (
                f"refused (no strike) — judge.{decision.triggering_rule_id}: "
                f"{str(getattr(_sf_verdict, 'description', '') or '').strip()}"
                + (f"\n  file: {_sf_where}" if _sf_where else "")
                + (f"\n  matched: {_sf_snip}" if _sf_snip else "")
                + f"\n  safe form: {_sf_rec}"
                + "\n  Not confirmable; no security strike recorded."
            )
        else:
            _sf_reason = (
                f"refused: security inspection did not complete for rule "
                f"{decision.triggering_rule_id!r} — the command cannot be "
                "shown safe, so it does not run. Not confirmable; no strike "
                "recorded. Rewrite the command without the construct the "
                "inspector could not read."
            )
        return _flat_judge_refusal(
            hub,
            project_root,
            session_id=session_id,
            tool_name=tool_name,
            blocked_by="judge_security_inspection_failure",
            event_kind="judge_security_inspection_failure_block",
            rule_id=decision.triggering_rule_id,
            verdict_class=decision.triggering_class,
            reason=_sf_reason,
        )
    if decision.decision != DECISION_BLOCK_STRIKE:
        # An unrecognised decision is an unfinished decision: refuse, never
        # fall through to a cascade that would treat it as clean.
        return _flat_judge_refusal(
            hub,
            project_root,
            session_id=session_id,
            tool_name=tool_name,
            blocked_by="judge_taxonomy_unknown_decision",
            event_kind="judge_taxonomy_unknown_decision_block",
            rule_id=decision.triggering_rule_id,
            verdict_class=decision.triggering_class,
            reason=(
                f"refused: the judge returned an unrecognised decision "
                f"{str(decision.decision)[:60]!r} — failing closed. Not "
                "confirmable; no strike recorded."
            ),
        )

    # BLOCK_STRIKE — durable strike via SecurityViolationService keyed
    # by the correct isolation boundary:
    #   - Inner hosts: session_id (managed mode) + lane_id when known.
    #   - Outer gate: session_id is the outer-gate-minted session
    #     (e.g. "ogr_remote"-prefixed), which the executor binds per
    #     token + host_session_id pair. Same scope path; isolation is
    #     enforced by the outer gate at session-mint time.
    # #360: actor + lane come from the AUTHENTICATED identity seam
    # (task_actor_identity.resolve_task_actor — env stamp / principal /
    # #217 registry chain), NEVER from tool_input. The old
    # tool_input["lane_id"] read let the CALLER choose the strike scope
    # key — an agent-supplied string steering a security ledger axis.
    actor, lane_id = _strike_actor_and_lane(project_root)
    triggering_rule = decision.triggering_rule_id
    verdict = next(
        (v for v in judge.verdicts if getattr(v, "rule_id", "") == triggering_rule), None
    )
    # #1182: the ledger names the EVIDENCE (`<rule> @ <path>:<line>`), not just
    # the rule, so the strike trail says what was refused where.
    strike_target = _judge_strike_target(triggering_rule, tool_input, verdict)
    outcome = None
    try:
        from .security_violation_service import SecurityViolationService

        sv = SecurityViolationService(hub)
        outcome = sv.record_and_escalate(
            project_root,
            session_id=session_id,
            family="judge_malicious_forbidden",
            actor=actor,
            lane_id=lane_id,
            target=strike_target,
            tool_name=tool_name,
        )
    except Exception:
        # Strike persistence failure must NOT downgrade the block —
        # the refusal itself is the load-bearing safety property.
        outcome = None

    blocked_by = "judge_malicious_forbidden"
    reason = _judge_strike_refusal_text(
        decision,
        verdict,
        tool_input,
        outcome,
        blocked_by=blocked_by,
        project_root=project_root,
    )
    try:
        hub.execution.record_event(
            project_root,
            event_kind="judge_malicious_forbidden_block",
            source_kind="gate_tool.judge_taxonomy_precheck",
            session_id=session_id or None,
            capability_name=tool_name,
            action_kind="block",
            target_entity=triggering_rule[:200],
            status="blocked",
            payload={
                "tool_name": tool_name,
                "rule_id": triggering_rule,
                "verdict_class": decision.triggering_class,
                "operator_destructive_intent": operator_intent,
                "target": strike_target[:300],
            },
        )
    except Exception:
        pass

    return EnforceResult(
        refusal={
            "ok": False,
            "blocked_by": blocked_by,
            "reason": reason,
        },
        session_id=session_id,
        decision_blocked_by=blocked_by,
        decision_reason=reason,
    )


@dataclass
class EnforceResult:
    """Outcome of ``enforce_tool_call``.

    Either ``refusal`` is None (caller proceeds) or it is a dict the
    caller returns verbatim. ``session_id`` is exposed so callers
    that need it for downstream audit/scoping (e.g. ai_run, the
    pilot caller) don't have to re-resolve managed mode.
    """

    refusal: dict[str, Any] | None
    session_id: str = ""
    decision_blocked_by: str = ""
    decision_reason: str = ""

    decision_matched_rule: str = ""
    """WHICH policy rule produced the refusal, carried verbatim from
    ``ToolDecision.matched_rule`` (local backlog 984).

    PROVENANCE CHAIN, and it runs one way only:

        bash_policy -> ToolDecision.matched_rule -> ToolGateResult /
        EnforceResult -> the outer gate's confirmation intent

    Never synthesized higher up. A rule id re-derived at a flattening layer
    would be a SECOND answer to "which rule asked", and the confirmation intent
    binds to it — so a divergence would mint handles that satisfy a decision the
    policy never made.

    ADDITIVE and ignorable: existing callers read `decision_blocked_by` and
    `decision_reason` unchanged."""

    decision_needs_confirmation: bool = False
    """Whether the DECISION asked for confirmation, from
    ``ToolDecision.needs_confirmation`` (local backlog 984).

    CARRIED SEPARATELY FROM `decision_blocked_by` ON PURPOSE. The outer gate
    admits a confirmation challenge only when BOTH are true — needs_confirmation
    AND blocked_by == "bash_policy_ask" — and that conjunction is only worth
    anything while the two halves have INDEPENDENT provenance. Deriving this
    from the blocked_by string would make the test of both a test of one, and
    the guard would agree with itself forever: any future refusal that borrowed
    the string would arrive pre-approved for click-through.

    Refusals that are NOT confirmable leave this False, which is what keeps hard
    deny / dangerous chain / sensitive read / control plane / judge-locked
    primitive outranking `ask` by construction rather than by ordering luck."""


def enforce_tool_call(
    hub: Any,
    project_root: Path,
    tool_name: str,
    tool_input: dict[str, Any] | None,
    *,
    fail_closed: bool = True,
    include_freeze: bool = True,
    runtime: Any = None,
) -> EnforceResult:
    """Public entry point — wraps the gate cascade in the
    transport-safety boundary (lane 1.6, 2026-05-04).

    Any unhandled exception inside the cascade is caught here and
    returned as a structured refusal with `degraded_state`, so a
    gate raise NEVER propagates to the MCP transport. The transport
    stays alive across 100 sequential gate exceptions; legitimate
    tool calls afterwards succeed.

    See module docstring for the cascade behavior. Internal pipeline
    lives in `_enforce_tool_call_inner`.
    """
    # BRANCH-TRANSITION BARRIER (r0b send-back on 7cb98b4d9, blocker 2): the
    # MCP-direct / outer-gate cascade honours the same project-scoped barrier
    # as the host pretool gate. Reads pass; the holder's own call passes.
    try:
        from .branch_transition_barrier import barrier_refusal

        _bt_why = barrier_refusal(project_root, tool_name, tool_input)
    except Exception as _bt_exc:  # noqa: BLE001 - fail closed
        _bt_why = f"AIDOCS branch-transition barrier check failed ({_bt_exc!r}); refusing closed."
    if _bt_why:
        return EnforceResult(
            refusal={"ok": False, "blocked_by": "branch_transition_barrier", "reason": _bt_why},
            session_id="",
            decision_blocked_by="branch_transition_barrier",
            decision_reason=_bt_why,
        )
    try:
        return _enforce_tool_call_inner(
            hub,
            project_root,
            tool_name,
            tool_input,
            fail_closed=fail_closed,
            include_freeze=include_freeze,
            runtime=runtime,
        )
    except Exception as exc:  # noqa: BLE001
        # Q3-A: latch the degraded gate (Empire-rendered 2026-05-04).
        try:
            from .enforcement_pkg.degraded_latch import DegradedLatch

            DegradedLatch().latch(
                gate_name="gate_cascade",
                dependency_name=type(exc).__name__,
                error=str(exc)[:500],
            )
        except Exception:
            pass
        try:
            hub.execution.record_event(
                project_root,
                event_kind="gate_degraded",
                source_kind="transport_safety_boundary",
                capability_name=tool_name,
                action_kind="evaluate",
                target_entity=str(tool_name)[:200],
                status="degraded",
                payload={
                    "exc": type(exc).__name__,
                    "exc_msg": str(exc)[:500],
                    "tool_name": tool_name,
                },
            )
        except Exception:
            pass
        return EnforceResult(
            refusal={
                "ok": False,
                "blocked_by": "gate_degraded",
                "reason": (
                    f"Gate cascade raised an unhandled exception "
                    f"({type(exc).__name__}); refusing safely. "
                    f"Transport stays alive."
                ),
                "degraded_state": {
                    "gate": "transport_safety_boundary",
                    "exc_type": type(exc).__name__,
                },
            },
            session_id="",
            decision_blocked_by="gate_degraded",
            decision_reason=("gate cascade raised; transport-safety boundary."),
        )


def _enforce_tool_call_inner(
    hub: Any,
    project_root: Path,
    tool_name: str,
    tool_input: dict[str, Any] | None,
    *,
    fail_closed: bool = True,
    include_freeze: bool = True,
    runtime: Any = None,
) -> EnforceResult:
    """Inner cascade body — DO NOT call directly. Use the public
    `enforce_tool_call` wrapper, which adds the transport-safety
    boundary (lane 1.6, 2026-05-04) so a gate raise never propagates
    to the MCP transport.

    Run the shared MCP-direct tool-call gate cascade.

    See module docstring for behavior parity with
    ``_run_shell_unified``. ``hub`` must expose ``execution`` for the
    fail-closed audit emit; everything else is resolved via the
    public services.

    Runtime resolution (canonical 2026-04-30):
      - Caller-passed `runtime=` wins (production: mcp_server's
        register_run_tools/code_edit_tools should pass the warm
        RuntimeService instance to avoid per-call object churn).
      - Else `getattr(hub, "runtime", None)` if anyone hangs the
        runtime off hub (no current caller does, kept for forward
        compat).
      - Else fresh `RuntimeService(hub)` constructed inline (test
        fixtures and any non-mcp_server caller). Functionally
        equivalent for AgentOrchestrator.check_tool because
        AgentOrchestrator only reads runtime.hub +
        runtime.effective_config + a few hub-delegating sub-services
        — none of those carry per-RuntimeService state across calls.
    """
    tool_input_dict: dict[str, Any] = dict(tool_input or {})

    # Late imports keep the module import cheap and avoid circulars
    # with agent_orchestrator (which imports access_gate, which
    # imports config, which transitively imports freeze_service).
    from .agent_orchestrator import AgentOrchestrator
    from .freeze_service import (
        build_existing_freeze_response,
        build_freeze_response,
        get_existing_freeze,
    )
    from .managed_mode_service import (
        ManagedModeService,
        explain_managed_session,
        identity_failure_refuses,
    )

    # 1. Resolve session_id. A lookup ERROR is benign -- the orchestrator
    #    cascade still runs; only the freeze layer needs sid.
    #
    #    But an empty session with a REASON is not benign (fail-open audit #6,
    #    identity recut 2026-09-29; r0b1 ruling a6f0d142-ebe). It used to skip
    #    the freeze check silently, and two reasons then let a call through:
    #      * a STALE bind (the binding names a non-member session): check_tool
    #        keeps enforcing on it and can pass the call, so a frozen session
    #        with a stale binding walked past its freeze -- measured on the
    #        outer gate's confirmable_freeze path;
    #      * an UNIDENTIFIED caller on a commissioned project.
    #    Both now refuse here, as ToolGate.session_freeze_pretool already does.
    session_id = ""
    why_no_session = ""
    try:
        session_id, why_no_session = explain_managed_session(ManagedModeService(), project_root)
    except Exception:
        session_id, why_no_session = "", ""
    if not session_id and (
        why_no_session.startswith("stale_bind:")
        or why_no_session == "managed_binding_names_no_session"
    ):
        return EnforceResult(
            refusal={
                "ok": False,
                "blocked_by": "managed_binding_stale",
                "reason": (
                    "refused: this caller's managed binding names no usable session "
                    f"({why_no_session}), so its freeze state cannot be checked. "
                    "Reconnect: ai_session(mode='connect', session_id=...)."
                ),
            },
            session_id="",
            decision_blocked_by="managed_binding_stale",
            decision_reason=why_no_session,
        )
    if not session_id and identity_failure_refuses(why_no_session, project_root):
        return EnforceResult(
            refusal={
                "ok": False,
                "blocked_by": "no_caller_identity",
                "reason": (
                    "refused: the caller's identity could not be established "
                    f"({why_no_session}), so no session may act here."
                ),
            },
            session_id="",
            decision_blocked_by="no_caller_identity",
            decision_reason=why_no_session,
        )

    # 1b. CONFIRMATION-WAR SPLIT (2026-05-26): explicit rule_id→class
    #     taxonomy precheck. Runs the same heuristic_judge that the
    #     legacy cascade runs and consults the explicit decision via
    #     JudgeResult.decide(operator_destructive_intent=...). When
    #     the decision is BLOCK_STRIKE (malicious_forbidden), we
    #     short-circuit here with a durable strike (via
    #     SecurityViolationService — NOT the in-memory taxonomy
    #     counter) and refuse with NO confirm path. ALLOW and ASK
    #     fall through to the existing AgentOrchestrator.check_tool
    #     cascade, which keeps owning credential / freeze / confirm
    #     semantics (defensive fallback). This is the single insertion
    #     point that makes inner (Claude/Codex/OpenCode → ai_run) and
    #     outer (ChatGPT → outer_gate.executor → srv.call_tool('ai_run')
    #     → enforce_tool_call) paths consume the same taxonomy
    #     decision, byte-for-byte.
    try:
        _precheck = _judge_taxonomy_precheck(
            hub,
            project_root,
            tool_name,
            tool_input_dict,
            session_id=session_id,
        )
    except Exception as _pc_exc:  # noqa: BLE001 -- the refusal below IS the handling
        # #1097: A JUDGE THAT RAISED IS NOT A JUDGE THAT SAID ALLOW. This
        # branch used to set `_precheck = None` -- the same value the precheck
        # returns for ALLOW/ASK -- and fall through to the cascade. Unknown
        # laundered into proceed: the shape DRT-06/07/08 closed at three other
        # gates, still open here. What that lost: the durable strike and
        # no-confirm refusal for malicious_forbidden, and the unknown-decision
        # fail-closed path. Worse, when the cascade then crashed on the same
        # broken judge, the refusal said `evaluator_exception` -- blaming the
        # half of the gate that was healthy.
        #
        # Same class as the inspection-failure precedent (64df): the judge
        # could not finish, so this call does not run. Structured, audited,
        # NO confirm path, NO strike -- unknown is not malice, the defect is
        # ours. The exception CLASS is the audit target and is named in the
        # reason, so the operator can see WHY the gate is degraded rather
        # than only that it is. `None` below now means exactly one thing: the
        # precheck ran and decided ALLOW or ASK.
        #
        # The exception MESSAGE is never host-facing (#1097 release hold,
        # r0b2): the refusal is model-visible, and str(exc) from a security
        # evaluator is an untrusted tunnel -- internal paths, parser fragments,
        # credential-like text. Same floor as `evaluator_exception`: stable
        # reason + class only, in the refusal AND the audit payload. The
        # message goes to the privileged server log only, bounded and
        # passed through the output-guard redactor.
        #
        # BOUND, stated: this is also the outer gate's cascade, so a judge
        # crash refuses calls through the gate too -- the bound the
        # inspection-failure class already accepts.
        _pc_kind = type(_pc_exc).__name__
        _log_precheck_exception(_pc_kind, _pc_exc)
        _precheck = _flat_judge_refusal(
            hub,
            project_root,
            session_id=session_id,
            tool_name=tool_name,
            blocked_by="judge_precheck_unavailable",
            event_kind="judge_precheck_unavailable_block",
            rule_id=f"exception:{_pc_kind}",
            verdict_class="",
            reason=(
                f"refused: the judge could not evaluate this call "
                f"({_pc_kind}) -- with no decision available the call does "
                "not run. Not confirmable; no strike recorded. The gate is "
                "degraded, not the caller at fault; details are in the "
                "server log."
            ),
        )
    if _precheck is not None:
        return _precheck

    # 2. Existing-freeze short-circuit.
    #    Doctrine 2026-05-04: operations classified as
    #    `remedial_freeze_management` or `destructive_cleanup` SKIP
    #    the freeze gate by their hardcoded operation_class — they
    #    are how the operator EXITS a freeze. The bypass is
    #    registry-bound, not caller-controlled (a caller cannot
    #    escalate by passing include_freeze=False).
    #
    #    #1297: the REPORTING channels the freeze card advertises (ai_qa,
    #    ai_msg send/inbox/xaacp_send/..., ToolSearch, ai_gate_explain,
    #    wait_next) are also not refused here. The local pre-tool gate already
    #    admits them through `freeze_gate_exemption`; this cascade is the ONLY
    #    freeze check a gate (WebMCP) actor's tools/call meets, and it asked
    #    only the remedial-WORK question -- so a frozen seated gate actor was
    #    frozen AND mute (esc_80328256e3a26503: three xaacp_send reports and an
    #    ai_qa ask all refused session_frozen). Same table, per tool AND mode,
    #    hardcoded in operation_classes -- including ai_qa's per-mode rule
    #    (ask / check only, #1301): this surface keeps NO copy of it, so the
    #    gate and the local pre-tool gate cannot drift. NOT the jurisdiction half of
    #    freeze_gate_exemption: that is about host file tools and has no
    #    meaning on this surface. Admission past the freeze is not admission
    #    past the gate -- the orchestrator cascade below still runs, and the
    #    freeze row is untouched.
    from .operation_classes import bypasses_freeze_gate, freeze_remedy_reachable

    _is_remedial = bypasses_freeze_gate(tool_name) or bool(
        freeze_remedy_reachable(tool_name, tool_input_dict)
    )
    if include_freeze and session_id and not _is_remedial:
        from .freeze_service import FreezeIdentityUndecidable

        try:
            existing = get_existing_freeze(project_root, session_id, strict=True)
        except FreezeIdentityUndecidable:
            # #1121 C1 recut (r0b1 blocker 4): an auth ERROR must not make a
            # live OPERATOR freeze invisible. Refuse closed, attributing that
            # freeze to nobody (same rule as ToolGate.session_freeze_pretool).
            return EnforceResult(
                refusal={
                    "ok": False,
                    "blocked_by": "freeze_identity_undecidable",
                    "reason": (
                        "refused: your operator identity could not be verified "
                        "(authentication lookup error) while an operator freeze is "
                        "active, so whether it binds you is undecidable."
                    ),
                },
                session_id=session_id,
                decision_blocked_by="freeze_identity_undecidable",
                decision_reason="freeze_identity_undecidable",
            )
        except Exception as _fz_exc:  # noqa: BLE001 -- the refusal below IS the handling
            # #1121 C1b: an ordinary freeze-store/read failure is "could not
            # look", never "not frozen". Refuse closed at the tool boundary
            # (never let it escape, never allow). Class only, no message: the
            # refusal is model-visible.
            return EnforceResult(
                refusal={
                    "ok": False,
                    "blocked_by": "freeze_lookup_error",
                    "reason": (
                        "refused: the freeze state could not be read "
                        f"({type(_fz_exc).__name__}), so whether this session is "
                        "frozen is unknown. Refusing closed until it can be verified."
                    ),
                },
                session_id=session_id,
                decision_blocked_by="freeze_lookup_error",
                decision_reason=type(_fz_exc).__name__,
            )
        if existing is not None:
            env = build_existing_freeze_response(existing, project_root)
            return EnforceResult(
                refusal={
                    "ok": False,
                    "blocked_by": env.get("blocked_by", "session_frozen"),
                    "reason": env["permissionDecisionReason"],
                    "freeze_state": env.get("freeze_state"),
                },
                session_id=session_id,
                decision_blocked_by=str(env.get("blocked_by", "session_frozen")),
                decision_reason=str(env["permissionDecisionReason"]),
            )

    # 3. Orchestrator cascade. Runtime resolution per the precedence
    #    documented in the docstring: caller-passed > hub.runtime >
    #    fresh RuntimeService(hub). The fresh-construction fallback
    #    is required because AgentOrchestrator dereferences
    #    self.runtime.hub immediately.
    try:
        if runtime is None:
            runtime = getattr(hub, "runtime", None)
        if runtime is None:
            from .runtime_service import RuntimeService

            runtime = RuntimeService(hub)
        decision = AgentOrchestrator(runtime).check_tool(
            project_root,
            tool_name,
            tool_input_dict,
        )
    except Exception as exc:
        # 5. Fail-closed audit + refusal. Mirrors lines 128–154 of
        #    _run_shell_unified.
        if fail_closed:
            try:
                hub.execution.record_event(
                    project_root,
                    event_kind="evaluate_tool_action_failed",
                    source_kind="gate_tool.enforce_tool_call",
                    session_id=session_id or None,
                    capability_name=tool_name,
                    action_kind="evaluate",
                    target_entity=str(tool_name)[:200],
                    status="error",
                    payload={
                        "tool_name": tool_name,
                        "exc": type(exc).__name__,
                    },
                )
            except Exception:
                pass
            return EnforceResult(
                refusal={
                    "ok": False,
                    "blocked_by": "evaluator_exception",
                    "reason": ("gate cascade evaluation failed; refusing."),
                },
                session_id=session_id,
                decision_blocked_by="evaluator_exception",
                decision_reason="gate cascade evaluation failed; refusing.",
            )
        # fail_closed=False is currently unused by any caller; kept
        # for explicit opt-out symmetry. Behaves like the legacy
        # fail-open path: caller proceeds.
        return EnforceResult(refusal=None, session_id=session_id)

    if decision.allowed:
        return EnforceResult(refusal=None, session_id=session_id)

    # A web-gate caller who may not start a command is never handed a prompt
    # about one: everything below would CREATE an ask handle, a freeze or an
    # approval request. A freeze already in force answered above (#1297).
    if getattr(decision, "needs_confirmation", False):
        from . import tenant_command_authority as _authority

        if _authority.command_prompt_refused(tool_name, tool_input_dict):
            return EnforceResult(
                refusal={
                    "ok": False,
                    "blocked_by": _authority.REFUSAL_CODE,
                    "reason": _authority.REFUSAL_REASON,
                },
                session_id=session_id,
                decision_blocked_by=_authority.REFUSAL_CODE,
                decision_reason=_authority.REFUSAL_REASON,
            )

    # 4-pre. #571 THREE-WAY ROUTING. Resolve the rung BEFORE any of the
    # session/freeze machinery below, because two of the three outcomes need
    # none of it:
    #   allow — detected user-intent already covered the action (law c09cba5b:
    #           "the agent should not even be blocked").
    #   block — rung 3. No freeze row, no escalation request, no strike, and
    #           critically no session_id requirement, so an unlisted `pwd`
    #           no longer depends on a managed session or on the freeze mint's
    #           identity resolution to produce a truthful answer.
    #   freeze — rungs 1-2, unchanged pipeline below.
    _refusal_outcome = ""
    _refusal_class = ""
    if include_freeze and getattr(decision, "needs_confirmation", False):
        from .verdict_class import OUTCOME_ALLOW, OUTCOME_BLOCK, outcome_for

        _refusal_outcome, _refusal_class = outcome_for(
            blocked_by=str(getattr(decision, "blocked_by", "") or ""),
            matched_rule=str(getattr(decision, "matched_rule", "") or ""),
            risk_class=str(getattr(decision, "risk_class", "") or ""),
            user_intent_detected=bool(
                getattr(decision, "user_intent_detected", False),
            ),
        )
        if _refusal_outcome == OUTCOME_ALLOW:
            return EnforceResult(refusal=None, session_id=session_id)
        if _refusal_outcome == OUTCOME_BLOCK:
            from .freeze_service import build_workflow_block_response

            _blk = build_workflow_block_response(
                tool_name=tool_name,
                tool_input=tool_input_dict,
                reason=str(getattr(decision, "reason", "") or ""),
                verdict_class=_refusal_class,
                recommendation=str(getattr(decision, "advisory", "") or ""),
                # #588 D5: let the envelope READ BACK what is actually
                # latched instead of asserting what this branch intends to
                # write. Both are optional — a session-less block still
                # renders, it just declines to certify the freeze state.
                project_root=project_root,
                session_id=session_id,
            )
            return EnforceResult(
                refusal={
                    "ok": False,
                    "blocked_by": _blk["blocked_by"],
                    "reason": _blk["permissionDecisionReason"],
                    "block_state": _blk["block_state"],
                },
                session_id=session_id,
                # THE DECISION'S REASON, NOT THE ENVELOPE'S CLASS (local
                # backlog 984). These are two different questions and this field
                # answers the second one by name:
                #
                #   refusal["blocked_by"] = "workflow_block"   what KIND of
                #                                              refusal this is
                #   decision.blocked_by   = "bash_policy_ask"  WHY it was
                #                                              refused
                #
                # This line read `_blk["blocked_by"]`, so every confirmable
                # decision arrived upstairs relabelled "workflow_block" — the
                # transport class of EVERY rung-3 block, identical for an ask, a
                # policy block and a lifecycle block alike. The outer gate tests
                # this value against "bash_policy_ask" to decide whether an ask
                # may become a two-phase confirmation, so the relabelling
                # silently disabled that path in full: measured on the live gate
                # as `ai_run sleep 30` still answering "requires operator
                # confirmation ... there is no approval phrase to type".
                #
                # The envelope below is UNCHANGED and still says workflow_block,
                # which is what downstream renderers and the block_state
                # contract read. Nothing about how this refusal presents moves.
                decision_blocked_by=str(getattr(decision, "blocked_by", "") or ""),
                decision_reason=str(_blk["permissionDecisionReason"]),
                # THE FLATTENING POINT (local backlog 984). A genuine
                # `bash_policy_ask` resolves to OUTCOME_BLOCK here and becomes a
                # workflow refusal — correct on a HOOK-CAPABLE host, where the
                # operator answers the ask through the host's native channel.
                # WebMCP has no such channel, so its ask had no way to become
                # approved and the refusal named a confirmation the surface
                # could not give.
                #
                # Carried FROM THE DECISION, never re-derived: the provenance
                # chain is bash_policy -> ToolDecision.matched_rule -> here ->
                # the outer gate's confirmation intent. A rule id synthesized at
                # this layer would be a second answer to "which rule asked", and
                # the confirmation binds to it.
                decision_matched_rule=str(getattr(decision, "matched_rule", "") or ""),
                decision_needs_confirmation=bool(
                    getattr(decision, "needs_confirmation", False)
                ),
            )

    # 4a. needs_confirmation but no session → structured blocker, not flat deny.
    if include_freeze and getattr(decision, "needs_confirmation", False) and not session_id:
        return EnforceResult(
            refusal={
                "ok": False,
                "blocked_by": "no_managed_session",
                # Law 311bf3e6: the branch tests "no session is BOUND", so the
                # remedy must be a BIND, not `/aidocs` — that command
                # COMMISSIONS a project, and an uncommissioned project is a
                # deliberate operator choice, not the fault being reported
                # here. `ai_session` is BOOTSTRAP_EXEMPT and so is reachable
                # from inside this exact state; a slash command is not.
                "reason": (
                    "action requires operator approval but no active managed "
                    "session exists; bind one with "
                    "`ai_session(mode='connect', session_id='<id>')` "
                    "(`ai_session(mode='list')` shows them)"
                ),
            },
            session_id="",
            decision_blocked_by="no_managed_session",
            decision_reason="no managed session for confirmation",
        )

    # 4b. needs_confirmation + session_id → mint a fresh freeze.
    if include_freeze and getattr(decision, "needs_confirmation", False) and session_id:
        # Freeze mint must succeed before we present any approval prompt.
        # If build_freeze_response raises (FreezeMintError or otherwise),
        # hard-block with a truthful reason — never a hollow "Type exactly"
        # prompt that resolves against nothing.
        try:
            env = build_freeze_response(
                project_root,
                session_id,
                tool_name=tool_name,
                tool_input=tool_input_dict,
                judge_summary=str(decision.reason or ""),
                risk_class=(str(getattr(decision, "risk_class", "") or "") or "destructive_action"),
                jurisdiction=(str(getattr(decision, "jurisdiction", "") or "") or "in"),
                # #571: hand the mint site the REAL refusal identity so
                # verdict_class.classify has something to classify. Before
                # this, the only signal that crossed was risk_class — which
                # `or "destructive_action"` above had already flattened to a
                # literal — so every freeze arrived looking destructive.
                # blocked_by is passed unflattened, on purpose.
                blocked_by=str(getattr(decision, "blocked_by", "") or ""),
                matched_rule=str(getattr(decision, "matched_rule", "") or ""),
                user_intent_detected=bool(
                    getattr(decision, "user_intent_detected", False),
                ),
                # Reuse the class resolved by the 4-pre routing above rather
                # than classifying a second time — one refusal must not be able
                # to produce two different classes.
                verdict_class=_refusal_class,
            )
        except Exception:
            return EnforceResult(
                refusal={
                    "ok": False,
                    "blocked_by": "freeze_mint_failed",
                    "reason": (
                        "operator approval could not be created; action "
                        "remains blocked; retry or contact admin"
                    ),
                },
                session_id=session_id,
                decision_blocked_by="freeze_mint_failed",
                decision_reason="freeze mint failed",
            )
        return EnforceResult(
            refusal={
                "ok": False,
                "blocked_by": env.get("blocked_by", "judge_confirm_required"),
                "reason": env["permissionDecisionReason"],
                "freeze_state": env.get("freeze_state"),
            },
            session_id=session_id,
            decision_blocked_by=str(env.get("blocked_by", "judge_confirm_required")),
            decision_reason=str(env["permissionDecisionReason"]),
        )

    # Flat deny.
    blocked_by = str(getattr(decision, "blocked_by", "") or "denied")
    reason = str(getattr(decision, "reason", "") or "tool refused")
    return EnforceResult(
        refusal={
            "ok": False,
            "blocked_by": blocked_by,
            "reason": (f"refused: {reason} (blocked_by={blocked_by})"),
        },
        session_id=session_id,
        decision_blocked_by=blocked_by,
        decision_reason=reason,
    )
