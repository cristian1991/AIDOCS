"""Retention classification for every ``execution_events`` event_kind.

WHY THIS EXISTS (measured 2026-08-23). Retention on the audit ledger was a
hardcoded tuple::

    event_kind IN ('tool_call_started', 'tool_call_completed', 'tool_call_failed')

That matched 40,918 of the 235,307 rows then in the table -- 17.4%. The six
largest kinds matched no rule at all, the ledger had never been pruned in 27
days, and at 701.7 MB the write lock saturated hard enough that governed tool
calls started executing with NO result audit written.

Extending the tuple would only re-arm the trap for the next emitter. The
emitter set is the authority instead: every kind carries a classification,
and :func:`unclassified_event_kinds` (enforced by
``tests/audit/test_execution_event_retention_registry.py``) fails the build
when a kind is emitted anywhere in the server package without one.

THE DISTINCTION THE CLASSES ENCODE. An audit trail records DECISIONS,
REFUSALS and PRIVILEGED ACTS. It does not record the heartbeat of a
background reconciler. High-frequency MECHANICAL events are telemetry that
happens to be written to an audit table; they are trimmed hard. DECISION and
FORENSIC rows are the reason the table exists, and retention cannot reach the
forensic ones at all.

RUNTIME vs BUILD TIME. At runtime an unregistered kind resolves to
:data:`RetentionClass.OPERATIONAL` -- bounded by the ordinary horizon and by
the count cap. That is the deliberate INVERSION of the 2026-08-23 failure,
where an unclassified kind was retained forever. Governance-shaped names
(:data:`_FORENSIC_PREFIXES`) resolve to FORENSIC even when unregistered, so
the fallback can never silently shorten the horizon on a security record.
Declaration is enforced by the test, not by dropping audit rows on the floor.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from .xaacp_stream import (
    AUDIT_STREAM_ACK,
    AUDIT_STREAM_DECIDE,
    AUDIT_STREAM_DELIVER,
    AUDIT_STREAM_READ,
    AUDIT_STREAM_SEND,
)


class RetentionClass(str, Enum):
    """How long a kind of audit row earns its space."""

    #: Heartbeat / telemetry of a mechanism. Emitted per-occurrence by a
    #: background loop or a renderer, carries no decision, and duplicates
    #: something already recorded. Trimmed hardest.
    MECHANICAL = "mechanical"
    #: The ordinary lifecycle of work: tool calls, lane state, service
    #: bookkeeping. Real signal for "what happened this week", worthless a
    #: year later. Standard horizon, participates in the count cap.
    OPERATIONAL = "operational"
    #: A gate decision, refusal, grant, or state transition someone may have
    #: to justify. Long horizon, never count-capped -- a burst of chatter
    #: must not be able to evict a refusal.
    DECISION = "decision"
    #: Security and governance record. Never pruned, by age or by count.
    FORENSIC = "forensic"


@dataclass(frozen=True)
class RetentionPolicy:
    #: Age horizon in days. 0 means "never age-pruned".
    keep_days: int
    #: Whether the class participates in the newest-N count cap.
    count_capped: bool


#: Defaults. ``ExecutionIndexStore.auto_prune`` overrides the day counts from
#: config (``execution.retention.*``); FORENSIC is deliberately not
#: configurable, so no setting can turn retention into a shredder.
DEFAULT_POLICY: dict[RetentionClass, RetentionPolicy] = {
    RetentionClass.MECHANICAL: RetentionPolicy(keep_days=1, count_capped=True),
    RetentionClass.OPERATIONAL: RetentionPolicy(keep_days=7, count_capped=True),
    RetentionClass.DECISION: RetentionPolicy(keep_days=90, count_capped=False),
    RetentionClass.FORENSIC: RetentionPolicy(keep_days=0, count_capped=False),
}

#: SAFETY NET for a kind that reaches the runtime unregistered. A name shaped
#: like a governance record is treated as one; anything else falls to
#: OPERATIONAL, which is bounded. Not a substitute for declaring the kind --
#: the registry test still fails until it is in EVENT_KIND_RETENTION.
_FORENSIC_PREFIXES: tuple[str, ...] = (
    "security_violation",
    "freeze_",
    "rbac_",
    "anticoup_",
    "escalation_",
    "memory_promoted_to_empire",
    "global_law_",
    "soul_act",
    "governed_deletion",
    "webmcp_clear_freeze",
    "host_binding_",
    "operator_out_of_band_grant",
)

_M = RetentionClass.MECHANICAL
_O = RetentionClass.OPERATIONAL
_D = RetentionClass.DECISION
_F = RetentionClass.FORENSIC

#: The authority. Every event_kind emitted anywhere under
#: ``mcp/server/aidocs_mcp`` must appear here -- enforced by
#: ``tests/audit/test_execution_event_retention_registry.py``.
EVENT_KIND_RETENTION: dict[str, RetentionClass] = {
    # ── MECHANICAL ──────────────────────────────────────────────────
    # Host-hook intercepts. `record_hook_event` writes one row per hook
    # firing with status='observed' and no reader anywhere in the tree.
    # PreToolUse ALSO produces a native_tool_use row through
    # tool_gate_service.record_pretool_audit, so `pretooluse` is a second
    # observation of an event already audited. 32,823 rows on 2026-08-23.
    "pretooluse": _M,
    "posttooluse": _M,
    "sessionstart": _M,
    "sessionend": _M,
    "userpromptsubmit": _M,
    "precompact": _M,
    "postcompact": _M,
    "subagentstart": _M,
    "subagentstop": _M,
    "stop": _M,
    "notification": _M,
    "permissionrequest": _M,
    "prompt_classified": _M,
    # The renderer's own duration/token stamp — a THIRD row for a call that
    # already has tool_call_started + tool_call_completed carrying the same
    # numbers, with no reader. 21,610 rows on 2026-08-23.
    "tool_call": _M,
    # Background reconciler heartbeats.
    "index_sitter_reconcile": _M,  # RETIRED — see RETIRED_EVENT_KINDS
    "backlog_autosync": _M,
    "tenant_clone_reconcile": _M,
    "workflow_trigger_evaluated": _M,
    "shell_provider_resolved": _M,
    "assistant_turn_end": _M,
    "palace.call": _M,
    # Compaction bookkeeping, drained from LifecycleResult.audit_events by
    # hook_pipeline.on_post_compact. The SUCCESS row fires once per compaction
    # and has the same shape as the hook observations above — mechanical.
    #
    # #954: `compaction_epoch_bumped` was emitted for MONTHS while absent from
    # this registry, and the registry never noticed. Its static scan reads
    # `record_event(...)` call sites; these kinds arrived as
    # `audit_events.append((kind, payload))` tuples, which it cannot see. The
    # blind spot was harmless only because the consumer discarded the tuples —
    # wiring them (#622) made the kinds real, which is what forced this entry.
    "compaction_epoch_bumped": _M,
    # The test-retry edit witness WINDOW. These three rows exist only to
    # describe one in-flight edit invocation, and their useful life is
    # _EDIT_PREIMAGE_TTL_SECONDS = 15 MINUTES (agent_orchestrator.py): a
    # preimage is closed by its postimage, disposed on abort, or retired as
    # expired. MECHANICAL's 1-day horizon is already ~96x that life, and the
    # volume is one row PER NAMED PATH PER EDIT INVOCATION on the hottest path
    # in the tree -- exactly the shape that filled the table in 2026-08-23.
    # They share a class deliberately: a closure row must not outlive, nor be
    # outlived by, the row it closes.
    #
    # NOTE the asymmetry with `edit_invocation_terminal` below, which is
    # DECISION. These three going early is harmless (the window is over);
    # the terminal receipt going early manufactures a false "still open".
    "edit_preimage": _M,
    "edit_postimage": _M,
    "edit_preimage_expired": _M,
    # ── OPERATIONAL ─────────────────────────────────────────────────
    # One report row per worktree sweep (worktree_lifecycle.sweep): what was
    # kept and why, the merged branches "deletable by operator". Fires on
    # every SessionStart / merge / SubagentStop sweep, so it ages out; each
    # create/remove it describes has its own FORENSIC row below.
    "worktree_sweep": _O,
    # The governed tool-call lifecycle. The only kinds the OLD filter
    # covered -- 17.4% of the table.
    "tool_call_started": _O,
    "tool_call_completed": _O,
    "tool_call_failed": _O,
    "tool_edit_completed": _O,
    # The host-side twin: the ONLY audit record that a native (non-MCP)
    # tool ran. LOAD-BEARING — prompt_context_service reads it for the
    # session's already-used-tools hint and server_plan_task_tools sums it
    # for task activity, both session/recency scoped.
    "native_tool_use": _O,
    "conductor_comms": _O,
    "lane_mailbox": _O,
    "lane_worker_state": _O,
    "session_scaffold": _O,
    "session.context.updated": _O,
    "session.handoff.updated": _O,
    "session.plan.section.replaced": _O,
    "session.plan.step.toggled": _O,
    "new_cli_session": _O,
    "user_prompt_received": _O,
    "stop_capture_memory": _O,  # RETIRED — see RETIRED_EVENT_KINDS
    "outer_gate_transport": _O,
    "future_sight_preflight": _O,
    "daemon_unreachable": _O,
    "deprecated_setting_used": _O,
    "dev_ai_run_bash_path_set": _O,
    "notify_orphan_gc": _O,
    "checkpoint_gc": _O,
    "test_runner_invocation": _O,
    "test_retry_reset": _O,
    "test_retry_block": _O,
    "palace.decision": _O,
    "palace_maintenance_backfill": _O,
    "palace_maintenance_mine": _O,
    "memory_anchor_lag": _O,
    "memory_export_lag": _O,
    "memory_palace_lag": _O,
    "memory_route_lag": _O,
    "palace_retirement_legacy_lookup_lag": _O,
    "memory_index_empty_content_degraded": _O,
    # #1061 stream transport (r0b: ordinary traffic must not bloat the ledger).
    # Same tier as conductor_comms: the message body lives in the stream store;
    # these rows are delivery bookkeeping. The DECISION on an item is stream_decide.
    AUDIT_STREAM_SEND: _O,  # one row per message -- high volume
    AUDIT_STREAM_DELIVER: _O,  # delivery receipt, duplicates the send
    AUDIT_STREAM_READ: _O,  # read receipt, high volume
    # Receipt/ownership acknowledgement, NOT a decision (the terminal decision
    # lands later as stream_decide, which is DECISION). One per message.
    AUDIT_STREAM_ACK: _O,
    # Agent-chosen, cosmetic, self-only XAACP nickname (xaacp_ranks.
    # set_own_nickname). No authority attaches to it; it only labels the
    # stream traffic above, so it keeps the same horizon as that traffic.
    "xaacp_nickname": _O,
    # ── DECISION ────────────────────────────────────────────────────
    # Refusals, blocks and grants. Never count-capped: a burst of chatter
    # must not be able to evict the record of a refusal.
    "project_boundary": _D,
    "lane_tool_refused": _D,
    "lane_write_refused": _D,
    "lane_tool_block": _D,
    "lane_msg_read_block": _D,
    "lane_exit_grant": _D,
    "lane_raw_tool_grant": _D,
    "lane_dispatch_refused": _D,
    "lane_dispatched": _D,
    "lane_review_verdict": _D,
    "lane_file_conflict": _D,
    "lane_auto_bound": _D,
    "raw_tool_block": _D,
    "raw_tool_grant": _D,
    "tool_policy_block": _D,
    "tool_call_refused": _D,
    "tool_decision_trace": _D,
    "sleep_spawn_refused": _D,
    "bash_policy_block": _D,
    "bash_allowlist_block": _D,
    "bash_denylist_block": _D,
    # #1223: the session journal file is gone; these two rows ARE the record
    # of what a session did (task begin/complete, every bash-gate verdict).
    "task_lifecycle": _D,
    "bash_gate_decision": _D,
    # #1226 wake continuation: a degraded / ambiguous identity decision at the
    # gate (r0b2 B2), and the chat agent's own wake pause / unpause / deactivate
    # (Q1, operator decision). Both are decisions someone may have to justify.
    "wake_continuation_decision": _D,
    # #1287: a continuation supersede released the superseded run's XAACP
    # claims -- the same decision class as its wake_continuation sibling.
    "wake_continuation_superseded": _D,
    # 2026-11-16 (outer_gate_transport._ogt_no_project_refusal): a tools/call or
    # project-tool REFUSED at the project stage, with its typed reason (plain
    # no_project_selected, or a wake-continuation one: degraded / pending / axis
    # mismatch / wake_resume_required), surface, run key hash and continuation
    # answer. A refusal, so DECISION like its wake_continuation_decision sibling
    # and every *_refused kind: forensic value is the point (the Argus incident
    # left NO gate trace of the refused run), and volume is bounded by refused
    # calls (one row per refused request, no retry loop on the gate side) --
    # count-capping would let routine traffic evict the record of a refusal.
    "project_stage_refusal": _D,
    # A1 SRT: the sandbox refused a run (fail-closed) or reported its verdict
    # for one -- containment decisions someone may have to justify.
    "sandbox_refused": _D,
    "sandbox_verdict": _D,
    "wake_binding_control": _D,
    "judge_advisory": _D,
    "judge_block": _D,
    "judge_confirmable_no_intent_block": _D,
    "judge_malicious_forbidden_block": _D,
    # Non-strike security hard blocks (inspection could not finish / the
    # taxonomy returned a decision the gate does not know). Same retention as
    # their judge siblings: a refusal decision, kept as one.
    "judge_security_inspection_failure_block": _D,
    "judge_taxonomy_unknown_decision_block": _D,
    # #1097: the judge PRECHECK raised, so the call is refused closed with no
    # strike -- the same class as the inspection-failure block above
    # (gate_tool.py, "Same class as the inspection-failure precedent").
    "judge_precheck_unavailable_block": _D,
    "evaluate_tool_action_failed": _D,
    "gate_degraded": _D,
    "friction_routing_block": _D,
    # Output guard: what was redacted or withheld from a context.
    "output_guard_finding": _D,
    "output_guard_scan_failed_closed": _D,
    "run_output_guard_finding": _D,
    "run_output_guard_failed_closed": _D,
    "host_read_output_guard_finding": _D,
    "host_read_output_redacted": _D,
    "host_output_redacted": _D,
    "host_output_withheld": _D,
    # #1136 F2: an output scan that could not certify — withheld, or let
    # through by an explicit operator opt-out. Distinct from a redaction.
    "output_scan_unknown_withheld": _D,
    "output_scan_unknown_passthrough": _D,
    # Stop DUTY 2, the failure-stewardship gate (claude_hook.py). The gate
    # evaluation raised and the Stop was refused closed (exception TYPE only),
    # or the transcript scan could not certify its coverage (byte-ceiling cut
    # = truncated, unreadable = unknown). Same class as the judge precheck /
    # inspection-failure blocks and the uncertified output scan above: a
    # fail-closed decision someone may have to justify, never count-capped.
    "stewardship_gate_error": _D,
    "stewardship_scan_truncated": _D,
    "stewardship_scan_unknown": _D,
    # Shell: what actually executed, under which policy.
    "shell_egress_executed": _D,
    "shell_egress_refused": _D,
    "shell_policy_enforced": _D,
    "shell_policy_native_completed": _D,
    "shell_policy_shadow": _D,
    "shell_policy_shadow_error": _D,
    "shell_native_receipt_failed": _D,
    "shell_native_output_guard_degraded": _D,
    "in_process_egress": _D,
    # Durable state someone may have to justify changing.
    "config_set": _D,
    "config_write_internal": _D,
    "config_delete_internal": _D,
    "control_plane_mutation": _D,
    "control_plane_migration": _D,
    "todo_mutation": _D,
    "backlog_mutation": _D,
    # An operator-run cleanup closed a pending update-intent row as a false
    # positive (update_intent_cleanup.py). The row is never deleted; this audit
    # event, written FIRST and fail-closed, is the only record of WHY it left
    # `pending`. A durable state change someone may have to justify, so
    # DECISION like todo/backlog mutations: a burst of chatter must not be able
    # to count-cap it away.
    "update_intent_false_positive": _D,
    # #885. The APPEND-ONLY replacement for the token-usage DELETE: an
    # operator hid figures from a report. DECISION, so a burst of chatter can
    # never count-cap away the watermark the token queries floor on -- losing
    # one would silently un-hide the numbers it was written to hide.
    "token_usage_reset": _D,
    "backlog_lww_superseded": _D,
    # #1063: a recorded credential refusal judged stale (credential changed or a
    # later gate call succeeded) and backoff reset -- an authority-relevant
    # decision to resume syncing past a refusal.
    "backlog_sync_refusal_superseded": _D,
    # #1061 operator bridge: operator-origin input admitted to / refused from
    # the governed stream (payload: ids + content_sha256, never text).
    "operator_prompt_bridged": _D,
    "operator_prompt_bridge_refused": _D,
    "skill_write": _D,
    "memory_capture": _D,
    # DRT-06 server-minted read receipts. DECISION, not FORENSIC, and the
    # count cap is the axis that decides it:
    #   - NOT count-capped (so not OPERATIONAL). This row is the EVIDENCE
    #     `edit_memory_gate` consults. If a burst of chatter could evict it,
    #     a memory that WAS read becomes "you never read it" -- the refusal
    #     the DECISION class exists to protect, arriving as a false positive.
    #   - Age-pruned (so not FORENSIC), because a receipt's value EXPIRES by
    #     construction: it dies when the body revision changes or the memory
    #     epoch rotates on compaction, and the verifier only ever scans the
    #     newest `_MAX_RECEIPT_SCAN` rows. One row per memory body per read
    #     on a hot path, kept forever, with no reader past its epoch, is the
    #     2026-08-23 saturation trap in a new costume.
    "memory_read_receipt": _D,
    "restore_facade": _D,
    "deslop_apply_intent": _D,
    "deslop_apply_result": _D,
    "file_deleted": _D,
    "file_hard_deleted": _D,
    "file_delete_refused": _D,
    "file_delete_noop": _D,
    "file_restored": _D,
    "file_restore_refused": _D,
    # DECISION, matching file_deleted beside it: both answer "who moved this,
    # and why" long after the fact, which is the question a reader brings to a
    # path that is no longer there. A rename is the quieter of the two — a
    # delete leaves a .TRASH entry, a rename leaves nothing but this row.
    "file_renamed": _D,
    "workflow_definition_add_initiated": _D,
    "workflow_definition_added": _D,
    "workflow_definition_update_initiated": _D,
    "workflow_definition_updated": _D,
    "workflow_definition_remove_initiated": _D,
    "workflow_definition_removed": _D,
    "workflow_definition_mutation_failed": _D,
    "workflow_definition_audit_repair_needed": _D,
    "workflow_definitions_migrated": _D,
    "workflow_procedure_markdown_not_authority": _D,
    # Session authority + managed-mode transitions.
    "managed_mode": _D,
    "managed_mode_auto_activated": _D,
    "admin_clear_reconnect": _D,
    "session.privilege_restored": _D,
    "session.degraded_set": _D,
    "session.degraded_cleared": _D,
    "session.reconnect_cleared": _D,
    "sticky_grant_registered": _D,
    "sticky_grant_refused_already_callable": _D,
    "sticky_grant_silently_dropped": _D,
    "turn_sealed": _D,
    "turn_seal_failed": _D,
    "operator_intent": _D,
    # 8dffd6552 (bleed B): one operator-prompt consent for a local
    # ai_session create/delete was consumed (atomically, single use). A grant
    # being spent -- kept as the decision record.
    "session.user_intent_action_consumed": _D,
    "dashboard_memory_capture_intent": _D,
    "attempted_inactive_memory_read": _D,
    "attempted_palace_maintenance": _D,
    "agent_handoff": _D,
    "worker_spawned": _D,
    "worker_killed": _D,
    "worker_exited": _D,
    "machine_concurrency_reset": _D,
    "daemon_lifecycle_requested": _D,
    "daemon_lifecycle_refused": _D,
    "daemon_stop_unattributed": _D,
    "prompt_mutation_failed": _D,
    "prompt_mutation_rolled_back": _D,
    "prompt_submit_transaction_degraded": _D,
    "prompt_submit_post_commit_degraded": _D,
    "preflight_degraded": _D,
    # #1212 prompt_mutator refusals: a prompt blocked as hostile with no
    # attributable source, or blocked on an ambiguous co-reference. Gate
    # refusals someone may have to justify -- never count-capped.
    "preflight_blocked_unattributed_hostile": _D,
    "preflight_blocked_ambiguous_coref": _D,
    # #1061 Consul governance semantics (r0b ruling: long-horizon DECISION,
    # not FORENSIC -- FORENSIC is for anomalies/credential proof). Each is the
    # durable record behind a MECHANICAL host-hook row. PRE-REGISTERED: see
    # PENDING_EVENT_KINDS.
    "consul_turn_mirror": _D,  # what a seated Consul's turn said/did
    "consul_park_enter": _D,  # seat parked: a governance state transition
    "consul_park_return": _D,  # seat resumed: closes the park interval
    "consul_peer_verdict": _D,  # peer verification outcome someone must justify
    "consul_stop_outcome": _D,  # the retained turn-end record (raw `stop` is 1-day)
    "consul_peer_absent": _D,  # verification did NOT happen -- must outlive chatter
    AUDIT_STREAM_DECIDE: _D,  # a decision on a stream item; never count-capped
    # #1060 r0b: explicit member git.push grant/revoke (and refused attempts) --
    # authority mutations on the shared org push credential. DECISION per r0b.
    "git_push_grant": _D,
    "git_push_revoke": _D,
    # A branch switch performed through ai_git. NOT forensic like `git_push`:
    # no shared credential is spent and nothing leaves the machine, so the
    # never-pruned tier would be over-claiming. It is still a state transition
    # someone may have to justify -- it moves the working tree out from under
    # every other agent on this checkout, which is why it runs behind the
    # liveness blockers and the branch-transition barrier (mcp_server.py
    # ai_git.switch). DECISION, so a burst of chatter can never count-cap away
    # the answer to "who moved the branch, and when".
    "git_switch": _D,
    # A placed subagent's ai_git call, refused for every op by
    # subagent_git_broker.admit (a push also notifies the parent). A security
    # refusal someone may have to justify, so it is never count-capped.
    "subagent_git_auto": _D,
    # #1237: ai_run refused a spawn because a workspace file would stand in
    # for a program the gate approved by name. A security refusal, so the
    # same class as sleep_spawn_refused / bash_policy_block: never count-capped.
    # Not FORENSIC: an agent can trigger it repeatedly, and a never-pruned
    # class would turn that refusal path into an unbounded ledger.
    "venv_shadow_refused": _D,
    # ai_run / ai_run_output withheld command output because the secret guard
    # could not run (server_run_tools._withhold_unguarded_output). A refusal
    # decision; not FORENSIC, since a broken guard can repeat it every read.
    "run_output_guard_degraded": _D,
    # Operator-assigned XAACP rank (xaacp_ranks.apply_operator_rank; ONE
    # writer, operator-attested channels only). A label, not a permission, so
    # not FORENSIC; but it is authoritative durable state the operator set and
    # reviewers cite by name, so DECISION like config_set / git_switch.
    "xaacp_rank": _D,
    # POSITIVE terminal evidence that a native edit invocation ended, keyed by
    # the full native identity (host_session_id + tool_use_id + tool_name).
    # DECISION rather than MECHANICAL/OPERATIONAL beside the witness rows
    # above, and the COUNT CAP is what decides it:
    #   - r0b ruled that lease absence / TTL is NOT quiescence, so this receipt
    #     is the ONLY thing that may retire a native witness. If a burst of
    #     chatter could evict it, an invocation that demonstrably ENDED reads
    #     as still open and the retry gate refuses a rerun that should unlock
    #     -- a refusal invented by retention, which is precisely what the
    #     uncapped DECISION tier exists to prevent (cf. `memory_read_receipt`).
    #   - Age-pruned (so not FORENSIC): readers compare its rowid against their
    #     own window, and no window outlives the 15-minute preimage TTL, so the
    #     row has no reader past its horizon. Keeping one row per completed
    #     edit invocation forever is the 2026-08-23 trap in a new costume.
    "edit_invocation_terminal": _D,
    # RFC 0003 §16.1 application-boundary events (#1096), pinned ahead of their
    # emitters (see PENDING_EVENT_KINDS), each with the class the sealed §16.1
    # table states: "Refusal and mutation kinds are always DECISION". A refused
    # call -- mutation or read -- is ONE kind, `app_call_refused`. An invalid
    # backend response and an identity link are decisions someone may have to
    # justify; a completed read and an entitlement refresh are ordinary
    # lifecycle. v1 has no approval step (§10), so there is no proposal or
    # confirmation kind.
    "app_call_refused": _D,
    "app_mutation_applied": _D,
    "app_mutation_outcome_unknown": _D,
    "app_backend_invalid_response": _D,
    "app_identity_linked": _D,
    "app_read_completed": _O,
    "app_entitlement_refreshed": _O,
    # RFC 0003 implementation vocabulary (S12): §16.1's table is "suggested",
    # not exhaustive; spelling per §22.5. Status per kind is the closed
    # matrix app_packs.boundary_audit.KIND_STATUS.
    # S12-B1: the pre-call audit row §9 / §14.1 require -- the durable
    # authorization-to-egress decision, recorded before mutation identity,
    # assertion and transport. A decision, never count-capped.
    "app_call_admitted": _D,
    # S12-B6: §16.1 REQUIRES seat / pairing / rotation / grant / link / other
    # control-plane transitions (§5.1) as DECISION. These are the S7 acts.
    "app_binding_created": _D,
    "app_binding_trust_installed": _D,
    "app_binding_activated": _D,
    # LEGACY kind (r0b2 1f36de37-024): kept so historical rows keep their class.
    "app_binding_disabled": _D,
    "app_binding_transitioned_disabled": _D,
    "app_binding_contract_upgraded": _D,
    "app_pairing_offered": _D,
    "app_pairing_responded": _D,
    "app_pairing_confirmed": _D,
    "app_pairing_refused": _D,
    "app_org_signer_flipped": _D,
    "app_org_signer_provisioned": _D,
    "app_control_plane_refused": _D,
    # S11 (§3.6 R-c / R-h): admin freeze clear and tenant policy tightening
    # are control-plane transitions (§5.1, §16.1) -> DECISION.
    "app_scope_freeze_cleared": _D,
    "app_tenant_policy_tightened": _D,
    # S6 (§2.5a, §16.1): the admin seat-pin reset is a control-plane act.
    "app_seat_pin_reset": _D,
    # A completed connect ceremony released its seat's pin (operator decision 2026-11-03).
    "app_seat_pin_released_on_connect": _D,
    # S8 (§8.2, §16.1): the human-confirmed link-code issuance is a link
    # control-plane transition. The link itself is `app_identity_linked`.
    "app_link_code_issued": _D,
    # #1134 B4/B6: the one-time binding-authority seal and the §9d
    # generation-switch attestation are control-plane decisions.
    "app_binding_authority_sealed": _D,
    "app_generation_attested": _D,
    # #1134 B2 (C11): the connect-ceremony authority transitions.
    "app_connect_authorize_created": _D,
    "app_connect_asserted": _D,
    "app_seat_admitted": _D,
    "app_link_finalized": _D,
    "app_seat_confirmed": _D,
    "app_connect_code_released": _D,
    "app_connect_refused": _D,
    "app_connect_abandoned": _D,
    "app_link_abandon_sent": _D,
    "app_seat_revoked": _D,
    "app_owner_epoch_updated": _D,
    # ── FORENSIC ────────────────────────────────────────────────────
    # Never pruned, by age or by count.
    #
    # DO NOT TOUCH sentinel trail (fix/dnt-every-actor, dnt_edit_gate): every
    # subagent / lane refusal, every lane grant-unlocked edit and every
    # main-agent edit of a sentinel file, with actor, signal, mapped path and
    # worktree path. Rare by construction and the only trail that answers "who
    # touched the DNT file, as which actor" after the fact (4b1a92745 had none).
    "dnt_edit_refused": _F,
    "dnt_edit_grant_unlocked": _F,
    "dnt_edit_main_agent": _F,
    # Worktree lifecycle actions (feat/worktree-lifecycle): every worktree
    # created through the sanctioned door, every one a sweep removed or
    # unlocked (Claude Code pid lock, pid dead + SubagentStop seen), and every
    # removal that failed (Windows file lock). The only answer to "who made /
    # deleted this checkout, and on what evidence" after the directory is gone.
    "worktree_created": _F,
    "worktree_removed": _F,
    "worktree_unlocked": _F,
    "worktree_remove_failed": _F,
    "worktree_lease_released": _F,
    #
    # Compaction sub-effect FAILURES (#622). Three reasons they are forensic
    # rather than mechanical, and the volume argument is the weakest of them:
    #   1. They fire ONLY on failure, so the row cost is negligible — unlike
    #      `compaction_epoch_bumped` above, which fires every compaction.
    #   2. Each records a bookkeeping guarantee that SILENTLY DID NOT HAPPEN.
    #      `strike_reset` is the sharpest: lifecycle_service:1253 states the
    #      directive ("a compacted agent is effectively a fresh mind, so the
    #      freeze threshold starts over"), so a swallowed failure means the
    #      agent keeps its strike count and freezes earlier than the law says.
    #      That is security evidence and belongs beside the rows above it.
    #   3. THE DEFECT BEING FIXED IS "THIS WAS INVISIBLE". Pruning these would
    #      restore the invisibility on a delay — the question would be
    #      answerable for a while and then silently stop being answerable,
    #      which is worse than never having the row, because the absence would
    #      read as "no failure".
    # #949 depends on (3): its unexplained postcompact-row gap is asked against
    # exactly this evidence.
    "compaction_token_reset_failed": _F,
    "compaction_epoch_bump_failed": _F,
    "compaction_strike_reset_failed": _F,
    "security_violation_recorded": _F,
    # #1060: every gate-surface push through the org credential — who pushed,
    # which refspec, what result. The commit author does not prove the pusher
    # under a shared token; this row does, so it is never pruned.
    "git_push": _F,
    # #1118 (RFC 9700 §4.14.2): a consumed refresh token was presented again and
    # its whole family was revoked. Evidence of a leaked or double-held
    # credential -- never pruned.
    "refresh_token_reuse_detected": _F,
    "security_violation_strike": _F,
    "security_violation_strike_voided": _F,
    "security_violation_reset": _F,
    "security_violation_freeze_created": _F,
    "security_violation_threshold_warning": _F,
    "freeze_admin_clear_ambiguous": _F,
    "freeze_admin_clear_tier_refused": _F,
    "webmcp_clear_freeze_refused": _F,
    "webmcp_clear_freeze_noop": _F,
    # #1256: who turned a project's preflight off or on, and every refused try.
    "preflight_switch_changed": _F,
    "preflight_switch_refused": _F,
    "stewardship_deferred_frozen": _F,
    # stewardship_health.FLAG_NAME: turn(s) sealed as the operator-accepted
    # availability exception -- failure stewardship NOT verified and no debt
    # store accepted the record at the time. This row is the ONLY durable
    # evidence that an unverified seal happened (the in-memory flag dies with
    # the broker), so it is the same fact class as `audit_emit_failed`:
    # evidence that evidence was missing. Never pruned.
    "stewardship_degraded_unrecorded": _F,
    "rbac_denied": _F,
    "rbac_bootstrap_bypass": _F,
    "tenant_rbac_bootstrapped": _F,
    "tenant_rbac_adopted_existing": _F,
    "tenant_rbac_bootstrap_skipped": _F,
    "escalation_requested": _F,
    "escalation_approved": _F,
    "escalation_denied": _F,
    "escalation_consumed": _F,
    "escalation_grant_consumed": _F,
    "anticoup_verdict": _F,
    "global_law_retire_requested": _F,
    "global_law_retired": _F,
    "memory_promoted_to_empire": _F,
    "soul_act": _F,
    "governed_deletion": _F,
    "host_binding_approve": _F,
    "host_binding_revoke": _F,
    "operator_out_of_band_grant": _F,
    # Governed-shell ask, 'allow always <id>': the operator PERMANENTLY widened the
    # project bash allowlist (bash.allow.<base>). Same fact class as
    # operator_out_of_band_grant beside it -- an operator granting agents
    # authority -- and the grant itself never expires, so the only record of
    # WHO granted it must not either (DECISION's 90 days would leave a live
    # allow rule with no attributable origin). One row per operator act, so
    # the cost is negligible. NOT rescued by `_FORENSIC_PREFIXES`
    # (operator_out_of_band_grant is an exact prefix, not `operator_`), so it
    # is pinned by name in `_REGISTRY_ONLY_FORENSIC`.
    "operator_shell_allow_always": _F,
    "self_approve_mint_failed": _F,
    # Agent-to-agent approval authority (r0b ruling, 2026-09-12). ONE kind for
    # all five lifecycle writes — request, decide, expire, consume, rebind — the
    # verb is carried by `action_kind`, and a second kind is only worth minting
    # when RETENTION differs, which it does not here.
    #
    # It was emitted as `conductor_comms` (OPERATIONAL: 7 days, count-capped),
    # so conductor chatter could evict the audit record of an approval decision.
    # Placed beside `escalation_requested/approved/denied/consumed` above
    # deliberately: those are the same fact in the escalation domain and are all
    # FORENSIC. DECISION's 90 days would be wrong for the same reason it is
    # wrong for `escalation_approved` — an authorisation someone may have to
    # justify does not stop needing justification on day 91.
    #
    # NOT rescued by `_FORENSIC_PREFIXES`, so it is pinned by name in
    # `_REGISTRY_ONLY_FORENSIC` (tests/audit/...registry.py). No `approval_`
    # prefix was added: a prefix would silently forensic-ify any future
    # `approval_*` kind, which is the catch-all the prefix-net test forbids.
    "approval_authority": _F,
    # A LOST audit row is the one fact that must never itself be pruned.
    "audit_emit_failed": _F,
}


def classify(event_kind: str) -> RetentionClass:
    """Resolve a kind's retention class. Never raises, never returns None.

    NOT on the deletion path. Retention builds its SQL from
    :func:`kinds_in_class` and :func:`forensic_prefixes`, both of which read
    source literals, so nothing here decides what gets deleted -- this is
    the answer to "what class is this kind", for callers and for tests.
    The normalisation below is therefore defence in depth for a direct
    caller, NOT the guard that protects a stored row.

    That guard is in two other places, and it exists because the conductor
    mutation gate (2026-08-23, mutant R10) asked whether a padded kind was
    reachable: the write boundary strips (``record_event_on_connection``)
    and the retention SQL reads through ``_KIND_EXPR``'s TRIM for the rows
    written before it did. Removing the strip here changes no deletion
    outcome; removing either of those two silently gives a security record
    a seven-day horizon.
    """
    kind = str(event_kind or "").strip()
    hit = EVENT_KIND_RETENTION.get(kind)
    if hit is not None:
        return hit
    if kind.startswith(_FORENSIC_PREFIXES):
        return RetentionClass.FORENSIC
    return RetentionClass.OPERATIONAL


def kinds_in_class(retention_class: RetentionClass) -> tuple[str, ...]:
    return tuple(
        sorted(k for k, v in EVENT_KIND_RETENTION.items() if v is retention_class)
    )


def forensic_prefixes() -> tuple[str, ...]:
    return _FORENSIC_PREFIXES


# ── Display classification ──────────────────────────────────────────────
# ONE rule for "is this row a block / a failure / a strike / noise", read by
# every dashboard count and stream filter (Live tiles, Events tiles, the
# signal stream). It sits beside the retention registry because the same
# registry decides what is MECHANICAL; it never feeds the deletion path.
#
# The rule is SHAPE-based, not a name list, so a new ``*_block`` emitter is
# counted the day it ships:
#   strike  -- a security strike row. It accompanies its own block row, so
#              it is reported on its own and NEVER folded into "blocked".
#   quiet   -- MECHANICAL kinds (heartbeats that duplicate an audited act),
#              the consul park bookkeeping, and the ``allowed`` half of a
#              boundary check. Refused boundary rows stay visible.
#   blocked -- kind ends in a refusal suffix, or the row's status is one.
#   failed  -- kind ends in ``_failed``, or the row's status is ``failed``.
#   normal  -- everything else.
DISPLAY_BLOCKED = "blocked"
DISPLAY_FAILED = "failed"
DISPLAY_STRIKE = "strike"
DISPLAY_QUIET = "quiet"
DISPLAY_NORMAL = "normal"

_STRIKE_KINDS: frozenset[str] = frozenset({"security_violation_strike"})
_BLOCK_SUFFIXES: tuple[str, ...] = ("_block", "_refused", "_denied")
_BLOCK_STATUSES: frozenset[str] = frozenset({"blocked", "refused", "denied"})
_FAILED_SUFFIXES: tuple[str, ...] = ("_failed",)
_FAILED_STATUSES: frozenset[str] = frozenset({"failed"})
#: Non-MECHANICAL kinds that are stream noise regardless of status: the
#: consul seat park / return bookkeeping (one pair per wait).
_QUIET_EXTRA_KINDS: frozenset[str] = frozenset({"consul_park_enter", "consul_park_return"})
#: (kind, status) pairs that are noise ONLY in that status: a boundary check
#: that passed. The same kind with status ``refused`` is a block.
_QUIET_KIND_STATUS: frozenset[tuple[str, str]] = frozenset({("project_boundary", "allowed")})


def quiet_kinds() -> tuple[str, ...]:
    """Kinds that are quiet whatever their status (MECHANICAL + extras)."""
    return tuple(sorted(set(kinds_in_class(RetentionClass.MECHANICAL)) | _QUIET_EXTRA_KINDS))


def quiet_kind_status_pairs() -> tuple[tuple[str, str], ...]:
    return tuple(sorted(_QUIET_KIND_STATUS))


#: The ONE normalisation, mirrored exactly by :func:`_sql_norm_kind` /
#: :func:`_sql_norm_status` (Argus BLOCK 5b7d452c2: Python stripped/lowercased
#: while SQL compared raw columns, so ' Allowed ' boundary rows were quiet in
#: the counts and visible in the stream). Python ``str.strip()``/``lower()`` are
#: Unicode-aware while SQLite TRIM/LOWER are not, so both sides use the same
#: explicit ASCII whitespace set and ASCII-only case folding.
_WS = " \t\n\r\f\v"
_SQL_WS = "char(32, 9, 10, 13, 12, 11)"
_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def _norm_kind(event_kind: str | None) -> str:
    return str(event_kind or "").strip(_WS)


def _norm_status(status: str | None) -> str:
    return str(status or "").strip(_WS).translate(_ASCII_LOWER)


def _sql_norm_kind(col: str) -> str:
    return f"TRIM(COALESCE({col}, ''), {_SQL_WS})"


def _sql_norm_status(col: str) -> str:
    # SQLite LOWER() folds ASCII only (no ICU) -- the same as _ASCII_LOWER.
    return f"LOWER(TRIM(COALESCE({col}, ''), {_SQL_WS}))"


def display_class(event_kind: str | None, status: str | None = None) -> str:
    """Classify one row for display. Never raises."""
    kind = _norm_kind(event_kind)
    st = _norm_status(status)
    if kind in _STRIKE_KINDS:
        return DISPLAY_STRIKE
    if kind in _QUIET_EXTRA_KINDS or (kind, st) in _QUIET_KIND_STATUS:
        return DISPLAY_QUIET
    if EVENT_KIND_RETENTION.get(kind) is RetentionClass.MECHANICAL:
        return DISPLAY_QUIET
    if kind.endswith(_BLOCK_SUFFIXES) or st in _BLOCK_STATUSES:
        return DISPLAY_BLOCKED
    if kind.endswith(_FAILED_SUFFIXES) or st in _FAILED_STATUSES:
        return DISPLAY_FAILED
    return DISPLAY_NORMAL


def quiet_sql_predicate(kind_col: str = "event_kind", status_col: str = "status") -> tuple[str, list[str]]:
    """SQL predicate (and params) that is TRUE exactly for a NON-quiet row.

    Built from the same constants AND the same normalisation as
    :func:`display_class` (trim the kind; trim + ASCII-lowercase the status;
    NULL as ''), so the stream filter and the counts cannot drift apart --
    pinned row for row by test_execution_event_display_class.
    """
    kinds = quiet_kinds()
    pairs = quiet_kind_status_pairs()
    k = _sql_norm_kind(kind_col)
    s = _sql_norm_status(status_col)
    parts = [f"{k} NOT IN ({', '.join('?' for _ in kinds)})"]
    params: list[str] = list(kinds)
    for kind, st in pairs:
        parts.append(f"NOT ({k} = ? AND {s} = ?)")
        params.extend([kind, st])
    return "(" + " AND ".join(parts) + ")", params


#: Kinds that count as one governed tool call each (start row of the governed
#: lifecycle + the host-side native twin). ``tool_call`` is the MECHANICAL
#: renderer stamp and is deliberately NOT counted -- it duplicates these.
TOOL_CALL_KINDS: frozenset[str] = frozenset({"tool_call_started", "native_tool_use"})


def tally_display(groups: "list[tuple[str | None, str | None, int]]") -> dict[str, int]:
    """Fold (event_kind, status, count) groups into the dashboard tiles."""
    out = {
        "total": 0,
        "tool_calls": 0,
        DISPLAY_BLOCKED: 0,
        DISPLAY_FAILED: 0,
        "strikes": 0,
        DISPLAY_QUIET: 0,
    }
    for kind, st, n in groups:
        n = int(n or 0)
        out["total"] += n
        if _norm_kind(kind) in TOOL_CALL_KINDS:
            out["tool_calls"] += n
        cls = display_class(kind, st)
        if cls == DISPLAY_STRIKE:
            out["strikes"] += n
        elif cls in (DISPLAY_BLOCKED, DISPLAY_FAILED, DISPLAY_QUIET):
            out[cls] += n
    return out


# ── Emitter discovery ───────────────────────────────────────────────────
# A static scan, on purpose. The point is to fail a BUILD when someone adds
# an emitter, which means it must work without importing (and therefore
# without running) the module that holds the new emitter.

_DEFAULT_SOURCE_ROOT = Path(__file__).resolve().parent

#: Positional index of `event_kind` for the two positional-friendly writers.
_POSITIONAL_EVENT_KIND: dict[str, int] = {
    "record_event": 1,  # record_event(project_root, event_kind, source_kind)
    "record_event_on_connection": 2,  # (conn, project_root, event_kind, ...)
}

#: Dynamic emitter sites that CANNOT be resolved statically, each with the
#: kinds it may emit. Keyed by "<relative path>::<kwarg>=<expression>" so the
#: declaration survives the line moving. A site that reaches
#: :func:`undeclared_dynamic_sites` fails the registry test until it is
#: declared here -- an unreadable emitter is exactly how the drift started.
DECLARED_DYNAMIC_SOURCES: dict[str, tuple[str, ...]] = {
    # hook_pipeline.record_hook_event: `event_kind = event_name.lower()`.
    # The host hook vocabulary AIDOCS installs (claude_hooks_install) plus
    # the events other hosts dispatch through the same entrypoint.
    "hook_pipeline.py::phase=event_kind": (
        "sessionstart",
        "userpromptsubmit",
        "pretooluse",
        "posttooluse",
        "permissionrequest",
        "precompact",
        "postcompact",
        "stop",
        "subagentstart",
        "subagentstop",
        "notification",
        "sessionend",
    ),
    # _compute_row_hash(event_kind=row["event_kind"]) — a HASH input over an
    # already-written row, not an emitter. Declared so the scan stays honest
    # rather than carrying a name-based denylist.
    "execution_index_store.py::event_kind=row['event_kind']": (),
    # hook_pipeline.on_post_compact drains LifecycleResult.audit_events —
    # `for _kind, _payload in ...: record_event(project_root, _kind, ...)`. The
    # kind is a LOOP VARIABLE, so no static scan can read it.
    #
    # #954: this whole CHANNEL was invisible to the scanner before the drain
    # existed. The tuples were built by lifecycle_service and DISCARDED by this
    # caller, so `compaction_epoch_bumped` was emitted for months while absent
    # from EVENT_KIND_RETENTION and nothing detected it. The registry was
    # accidentally correct because the channel was accidentally inert. Wiring
    # it (#622) is what made the declaration necessary — and this entry is the
    # mechanism working as designed, not an exception to it.
    "hook_pipeline.py::event_kind=_kind": (
        "compaction_epoch_bumped",
        "compaction_token_reset_failed",
        "compaction_epoch_bump_failed",
        "compaction_strike_reset_failed",
    ),
    # tool_call_log.record: `event_kind = _PHASE_EVENT_KIND.get(phase, phase)`.
    # Every kind it can write is already counted -- either as a value of the
    # phase mapping or at the literal `phase=` call site it forwards.
    "tool_call_log.py::event_kind=event_kind": (),
    # mcp_server._record_tool_execution_state: `phase =
    # _EVENT_KIND_TO_PHASE.get(event_kind, event_kind)` — the inverse of the
    # same mapping, over an event_kind its callers pass as a literal.
    "mcp_server.py::phase=phase": (),
    # judge_overrides: forwards a kind resolved from the judge decision it
    # was handed; the literals live at the gate_tool call sites.
    "judge_overrides.py::event_kind=event_kind": (),
    # claude_hook._flush_stewardship_flags: `event_kind=_sh.FLAG_NAME`, the
    # stewardship_health module constant (a single fixed string).
    "claude_hook.py::event_kind=_sh.FLAG_NAME": ("stewardship_degraded_unrecorded",),
}

#: Kinds no longer emitted by this tree but still present in databases on
#: disk. Retention must keep classifying them or those rows become the next
#: unprunable stratum. Removing an emitter does not remove its rows.
RETIRED_EVENT_KINDS: frozenset[str] = frozenset(
    {
        # Collapsed 2026-08-23 into the O(1) `index_reconcile_state`
        # heartbeat row. 30,202 per-occurrence rows were in the saturated
        # table; historical ones still need an age horizon.
        "index_sitter_reconcile",
        # Auto-bind removed by the identity recut (2026-09-29, #1121): a
        # window binds only by an explicit ai_session(connect), so nothing
        # emits this any more; historical rows keep their age horizon.
        "managed_mode_auto_activated",
        # #1136 F2 (2026-10-04): an uncertifiable host-output scan is now
        # audited as `output_scan_unknown_withheld` (Read and Bash alike);
        # historical rows keep their age horizon.
        "host_output_withheld",
        # fix/stop-live-park (2026-11-16): the Stop duty now asks only "is a
        # wait_next live?", so the credited park-return row is no longer
        # written; historical rows keep their age horizon.
        "consul_park_return",
        # fix/stop-reply-field-safe: Stop no longer captures memory from
        # the reply, so nothing emits this; historical rows keep their age
        # horizon.
        "stop_capture_memory",
    }
)

#: Kinds classified AHEAD of their emitter, each mapped to its owner ticket.
#: The ONLY sanctioned exemption from the registry's dead-entry check: it lets
#: a deploy carry the classification before the emitter lands (so the VPS
#: "unclassified event_kind" gate never trips), and
#: ``test_a_pending_kind_graduates_once_emitted`` fails as soon as an emitter
#: exists, so an entry cannot linger here once real.
PENDING_EVENT_KINDS: dict[str, str] = {
    # consul_turn_mirror / consul_park_return / consul_stop_outcome /
    # consul_peer_absent GRADUATED: emitted by receive_lease_stop (#1061);
    # consul_park_enter GRADUATED: emitted by conductor_comms.xaacp_wait_next.
    "consul_peer_verdict": "#1061 lane-consul-stop (emitted when the peer rules on a turn_end mirror)",
    "app_call_refused": "#1096 RFC 0003 §16.1 (emitter lands with the app_invoke path)",
    "app_mutation_applied": "#1096 RFC 0003 §16.1 (emitter lands with the app_invoke path)",
    "app_mutation_outcome_unknown": "#1096 RFC 0003 §16.1 (emitter lands with the app_invoke path)",
    "app_backend_invalid_response": "#1096 RFC 0003 §16.1 (emitter lands with the app_invoke path)",
    "app_read_completed": "#1096 RFC 0003 §16.1 (emitter lands with the app_invoke path)",
    "app_entitlement_refreshed": "#1096 RFC 0003 §16.1 (emitter lands with delegated entitlement)",
    "app_identity_linked": "#1096 RFC 0003 §16.1 (emitter lands with identity linking)",
    "app_call_admitted": "#1096 RFC 0003 §9/§14.1 S12-B1 (emitter lands with the app_invoke path)",
    "app_binding_created": "#1096 RFC 0003 §16.1 S12-B6 (emitter: S7 control-plane audit wiring)",
    "app_binding_trust_installed": "#1096 RFC 0003 §16.1 S12-B6 (emitter: S7 control-plane audit wiring)",
    "app_binding_activated": "#1096 RFC 0003 §16.1 S12-B6 (emitter: S7 control-plane audit wiring)",
    # LEGACY (r0b2 1f36de37-024): historical rows only; no longer emitted.
    "app_binding_disabled": "#1096 RFC 0003 §16.1 S12-B6 LEGACY, superseded by app_binding_transitioned_disabled",
    "app_binding_transitioned_disabled": "#1134 r0b2 1f36de37-024 (emitter: BindingStore._disable)",
    "app_binding_contract_upgraded": "#1132 in-place contract upgrade (emitter: BindingStore.upgrade_contract)",
    "app_pairing_offered": "#1096 RFC 0003 §16.1 S12-B6 (emitter: S7 control-plane audit wiring)",
    "app_pairing_responded": "#1096 RFC 0003 §16.1 S12-B6 (emitter: S7 control-plane audit wiring)",
    "app_pairing_confirmed": "#1096 RFC 0003 §16.1 S12-B6 (emitter: S7 control-plane audit wiring)",
    "app_pairing_refused": "#1096 RFC 0003 §16.1 S12-B6 (emitter: S7 control-plane audit wiring)",
    "app_org_signer_flipped": "#1096 RFC 0003 §16.1 S12-B6 (emitter: S7 control-plane audit wiring)",
    "app_org_signer_provisioned": "#1134 first org request signer at the first pair-offer (emitter: runtime.AppRuntime)",
    "app_control_plane_refused": "#1096 RFC 0003 §16.1 S12-B6 (emitter: S7 control-plane audit wiring)",
    "app_scope_freeze_cleared": "#1109 RFC 0003 §3.6 R-c S11 (emitter: app_packs.app_freeze control-plane audit wiring)",
    "app_tenant_policy_tightened": "#1109 RFC 0003 §3.6 R-h S11 (emitter: app_packs.app_policy control-plane audit wiring)",
    "app_seat_pin_reset": "#1109 RFC 0003 §2.5a S6 (emitter: app_packs.seat_pin control-plane audit wiring)",
    "app_seat_pin_released_on_connect": "#1134 operator decision 2026-11-03, seat lockout after a host subject change (emitter: app_packs.seat_pin.SeatPinService.release_on_connect)",
    "app_link_code_issued": "#1109 RFC 0003 §8.2 S8 (emitter: app_packs.link control-plane audit wiring)",
    "app_binding_authority_sealed": "#1134 WIRE §9a seal (emitter: app_packs.binding_seal.BindingSealService.seal)",
    "app_generation_attested": "#1134 WIRE §9d (emitter: app_packs.generation_attestation.attest_generation_switch)",
    "app_connect_authorize_created": "#1134 WIRE §7.1 (emitter: app_packs.connect.ConnectService.start)",
    "app_connect_asserted": "#1134 WIRE §3 (emitter: app_packs.connect.ConnectService.chatgpt_connect)",
    "app_seat_admitted": "#1134 WIRE §7.3 (emitter: app_packs.connect.ConnectService._admit)",
    "app_link_finalized": "#1134 WIRE §7.4 (emitter: app_packs.connect.ConnectService._finalize)",
    "app_seat_confirmed": "#1134 WIRE §8.1a (emitter: app_packs.connect.ConnectService._release)",
    "app_connect_code_released": "#1134 WIRE §7.3 (emitter: app_packs.connect.ConnectService._release)",
    "app_connect_refused": "#1134 WIRE §7.3 R-9 (emitter: app_packs.connect.ConnectService._refuse)",
    "app_connect_abandoned": "#1134 WIRE §7.5 (emitter: app_packs.connect.ConnectService._abandon)",
    "app_link_abandon_sent": "#1134 WIRE §7.5 (emitter: app_packs.connect.ConnectService._abandon)",
    "app_seat_revoked": "#1134 WIRE §5 fix 6 (emitter: app_packs.connect.ConnectService.revoke)",
    "app_owner_epoch_updated": "#1134 slice 2 CAT wire §1(d) (emitter: app_packs.connect.ConnectService.owner_epoch)",
}


def _module_constants(trees: dict[Path, ast.Module]) -> dict[str, set[str]]:
    """Module-level ``NAME = "literal"`` bindings, pooled across the package.

    Pooled rather than per-file because emitters routinely import their kind
    constant from the module that owns the feature.
    """
    consts: dict[str, set[str]] = {}
    for tree in trees.values():
        for node in tree.body:
            targets: list[ast.expr] = []
            if isinstance(node, ast.Assign):
                targets = list(node.targets)
                value = node.value
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                targets = [node.target]
                value = node.value
            else:
                continue
            if not (isinstance(value, ast.Constant) and isinstance(value.value, str)):
                continue
            for target in targets:
                if isinstance(target, ast.Name):
                    consts.setdefault(target.id, set()).add(value.value)
    return consts


def _phase_map(trees: dict[Path, ast.Module]) -> dict[str, str]:
    """The ``*_PHASE_EVENT_KIND`` phase -> event_kind mapping.

    ``tool_call_log.record(phase=...)`` writes the MAPPED string, so a
    ``phase="guard_finding"`` call site emits ``output_guard_finding``. Every
    value in the table is reachable, so each is an emitted kind whether or
    not a literal call site for it exists today.
    """
    found: dict[str, str] = {}
    for tree in trees.values():
        for node in tree.body:
            if isinstance(node, ast.Assign):
                names = [t.id for t in node.targets if isinstance(t, ast.Name)]
                value = node.value
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                names = [node.target.id]
                value = node.value
            else:
                continue
            if not any("PHASE_EVENT_KIND" in n.upper() for n in names):
                continue
            if not isinstance(value, ast.Dict):
                continue
            for key, item in zip(value.keys, value.values, strict=False):
                if not (isinstance(item, ast.Constant) and isinstance(item.value, str)):
                    continue
                phase = (
                    key.value
                    if isinstance(key, ast.Constant) and isinstance(key.value, str)
                    else item.value
                )
                found[phase] = item.value
    return found


def _local_kind_positions(
    trees: dict[Path, ast.Module],
) -> dict[Path, dict[str, int]]:
    """Per-file positional index of the event-kind argument for a LOCALLY
    DEFINED helper that shadows one of the known positional writer names.

    ``server_code_tools`` defines its own ``record_event(kind, status,
    payload)`` -- a different signature from the store's
    ``record_event(project_root, event_kind, source_kind)``. Reading index 1
    for both harvests the STATUS string as an event kind. The definition is
    in the same file as the call, so read it instead of guessing.

    Deliberately narrow on both axes: only names the scanner already treats
    as positional writers, and only within the defining file. Matching every
    function with a ``kind`` parameter turned symbol-search, judge-taxonomy
    and intent-token helpers into ~40 phantom emitters.
    """
    positions: dict[Path, dict[str, int]] = {}
    for path, tree in trees.items():
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            if node.name not in _POSITIONAL_EVENT_KIND:
                continue
            names = [
                a.arg
                for a in (*node.args.posonlyargs, *node.args.args)
                if a.arg not in ("self", "cls")
            ]
            for wanted in ("event_kind", "kind"):
                if wanted in names:
                    positions.setdefault(path, {})[node.name] = names.index(wanted)
                    break
    return positions


def _param_names(tree: ast.Module) -> dict[int, set[str]]:
    """Parameter names in scope at each function's body, keyed by the
    function node's id. A wrapper forwarding its own ``event_kind`` parameter
    is a PASS-THROUGH: the literal lives at its callers, which are scanned."""
    scopes: dict[int, set[str]] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            args = node.args
            names = {
                a.arg
                for a in (
                    *args.posonlyargs,
                    *args.args,
                    *args.kwonlyargs,
                )
            }
            if args.vararg:
                names.add(args.vararg.arg)
            if args.kwarg:
                names.add(args.kwarg.arg)
            scopes[id(node)] = names
    return scopes


def _parse_tree(path: Path) -> ast.Module | None:
    try:
        return ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, SyntaxError):
        return None


def _scan(source_root: Path | None) -> tuple[dict[str, list[str]], list[str]]:
    """Return (kind -> emitter sites, unresolved dynamic sites).

    Cached per resolved root for the life of the process: a full parse of
    the server package costs ~20s, and the registry test asks three separate
    questions of the same answer.
    """
    root = Path(source_root) if source_root is not None else _DEFAULT_SOURCE_ROOT
    key = str(root.resolve())
    hit = _SCAN_CACHE.get(key)
    if hit is None:
        hit = _scan_uncached(root)
        _SCAN_CACHE[key] = hit
    kinds, dynamic = hit
    return {k: list(v) for k, v in kinds.items()}, list(dynamic)


_SCAN_CACHE: dict[str, tuple[dict[str, list[str]], list[str]]] = {}


def _scan_uncached(root: Path) -> tuple[dict[str, list[str]], list[str]]:
    trees: dict[Path, ast.Module] = {}
    for py in sorted(root.rglob("*.py")):
        tree = _parse_tree(py)
        if tree is not None:
            trees[py] = tree

    consts = _module_constants(trees)
    phases = _phase_map(trees)
    local_positions = _local_kind_positions(trees)
    kinds: dict[str, list[str]] = {}
    dynamic: list[str] = []

    for kind in set(phases.values()):
        kinds.setdefault(kind, []).append("<phase mapping>")

    for py, tree in trees.items():
        try:
            rel = py.relative_to(root).as_posix()
        except ValueError:  # pragma: no cover - defensive
            rel = py.name
        params = _param_names(tree)
        enclosing: dict[int, set[str]] = {}
        for fn in ast.walk(tree):
            if isinstance(fn, ast.FunctionDef | ast.AsyncFunctionDef):
                for inner in ast.walk(fn):
                    enclosing.setdefault(id(inner), set()).update(params[id(fn)])

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            fn = node.func
            callee = (
                fn.attr
                if isinstance(fn, ast.Attribute)
                else (fn.id if isinstance(fn, ast.Name) else "")
            )
            candidates: list[tuple[str, ast.expr]] = [
                (kw.arg, kw.value)
                for kw in node.keywords
                if kw.arg in ("event_kind", "phase")
            ]
            # A bare-Name call resolves against the LOCAL definition, whose
            # signature may differ from the store's; an attribute call is the
            # store/hub API.
            idx = (
                local_positions.get(py, {}).get(callee)
                if isinstance(fn, ast.Name)
                else None
            )
            if (
                idx is None
                and isinstance(fn, ast.Name)
                and callee in _POSITIONAL_EVENT_KIND
                and callee in enclosing.get(id(node), set())
            ):
                # INJECTED callback: `record_event` arrives as a parameter,
                # so its signature is the INJECTOR's, not the store's. Both
                # shapes are in this tree -- server_code_tools injects
                # `(event_kind, status, payload)` while empire_soul_gate and
                # skill_store inject the store's own root-first method. Take
                # the FIRST position that reads as a string: index 1 alone
                # harvested the STATUS ('intent', 'applied', 'rolled_back')
                # and lost deslop_apply_intent/_result entirely.
                for probe in (0, 1):
                    if len(node.args) > probe and _resolve(node.args[probe], consts):
                        idx = probe
                        break
            if idx is None and not (
                isinstance(fn, ast.Name) and callee in enclosing.get(id(node), set())
            ):
                idx = _POSITIONAL_EVENT_KIND.get(callee)
            if idx is not None and len(node.args) > idx:
                candidates.append(("event_kind", node.args[idx]))

            for kwarg, value in candidates:
                site = f"{rel}:{node.lineno}"
                resolved = _resolve(value, consts)
                if resolved is not None:
                    for kind in resolved:
                        # `record(phase=...)` writes the MAPPED kind; an
                        # unmapped phase passes through to the column as-is.
                        final = phases.get(kind, kind) if kwarg == "phase" else kind
                        kinds.setdefault(final, []).append(site)
                    continue
                if isinstance(value, ast.Name) and value.id in enclosing.get(
                    id(node), set()
                ):
                    # Pass-through wrapper parameter; its callers carry the
                    # literal and are scanned in this same pass.
                    continue
                dynamic.append(f"{rel}::{kwarg}={ast.unparse(value)}")

    return kinds, sorted(set(dynamic))


def _resolve(value: ast.expr, consts: dict[str, set[str]]) -> set[str] | None:
    if isinstance(value, ast.Constant):
        return {value.value} if isinstance(value.value, str) else None
    if isinstance(value, ast.Name):
        hit = consts.get(value.id)
        return set(hit) if hit else None
    if isinstance(value, ast.IfExp):
        left = _resolve(value.body, consts)
        right = _resolve(value.orelse, consts)
        if left and right:
            return left | right
        return None
    return None


def discover_emitted_event_kinds(
    source_root: Path | None = None,
) -> dict[str, list[str]]:
    """Every ``event_kind`` this source tree can write, mapped to its sites.

    Includes the kinds named by :data:`DECLARED_DYNAMIC_SOURCES`, so a
    declared dynamic emitter still has to classify what it emits.
    """
    kinds, _ = _scan(source_root)
    for site, declared in DECLARED_DYNAMIC_SOURCES.items():
        for kind in declared:
            kinds.setdefault(kind, []).append(f"{site} (declared)")
    return kinds


def discover_dynamic_emitter_sites(source_root: Path | None = None) -> list[str]:
    _, dynamic = _scan(source_root)
    return dynamic


def undeclared_dynamic_sites(source_root: Path | None = None) -> list[str]:
    """Dynamic sites with no declared kind set -- an emitter nobody can read."""
    declared = tuple(DECLARED_DYNAMIC_SOURCES)
    return [
        site
        for site in discover_dynamic_emitter_sites(source_root)
        if not any(site.endswith(key) for key in declared)
    ]


def unclassified_event_kinds(
    source_root: Path | None = None,
) -> dict[str, list[str]]:
    """Emitted kinds with no entry in :data:`EVENT_KIND_RETENTION`."""
    return {
        kind: sites
        for kind, sites in discover_emitted_event_kinds(source_root).items()
        if kind not in EVENT_KIND_RETENTION
    }
