"""DRT-13 -- the Stop -> wait_next wiring.

THE RULING, AND WHAT THIS BOX CAN ACTUALLY ENFORCE
--------------------------------------------------
The ruling: "everything where hooks can fire a 'Stop' hook must end with
a wait_next that can transmit an OPERATOR's intent/prompt via xaacp."
The park happens AT STOP, when the actor is idle -- not mid-turn -- so
the earlier 300s-vs-30s objection does not apply to the park's PLACE in
the turn. It still applies to the park's PLACE IN THE PROCESS, and that
distinction is the whole design here:

    The Stop HOOK must not park. The Stop PATH must end in a park.

A hook is a short-lived subprocess under a host-enforced budget (~30s on
this host) and this box's broker is already timing out around 10s. A
300s ``xaacp_wait_next`` inside ``_handle_stop`` would blow the budget
and, worse, starve every other Stop function -- stewardship, the update
gate, the deploy nudge, the backlog banner -- because the host kills the
hook wholesale. So the park belongs IN-MODEL, one tool call after Stop,
where it costs no hook budget at all and can block the full lease.

What the hook does instead is the part only the hook can do: it ARMS the
lease, recording that this actor now owes a park. That write is the fact
a dashboard needs and the fact an alarm is computed from. Whether the
actor then actually parks is observable -- that is precisely the
``rearm_overdue`` state -- so coverage is MEASURED rather than assumed.

REGIME-A ENFORCEMENT FOR SEATED CONSULS -- ORDERED 2026-09-14 (#1061)
-------------------------------------------------------------------
The runtime-enforceable half of regime A is a Stop ``decision: block``
whose reason orders the agent to call ``ai_msg(mode='wait_next')``. It was
withheld while it was an unapproved change to Stop's exit semantics. The
operator ORDERED it on 2026-09-14: "stop hook should send the session's r0b
the r0a stop hook for verification and interpretation of alignment and force
r0a to wait_next ... the wait_next channel is the GLOBAL messaging/waiting
layer". ``consul_stop_duty`` below is that enforcement, scoped to a SEATED
Consul (conductor / co_conductor seat resolved from durable occupancy). The
reason is the wording preserved while it was withheld, reconstructed
verbatim from ``.MEMORY/sessions/ubermega/plans/drt-closure.md`` ("WITHHELD:
DRT-11 regime-A Stop enforcement"), first with ``timeout_seconds=300``, then
1200. SUPERSEDED 2026-11-16: the operator reworded the block and moved the
park to 86400 s; the shipped text is quoted under THE LIVE-PARK RULE below
and must match ``STOP_PARK_REASON`` exactly (pinned by
test_stop_fault_containment_and_diagnosis_door).

The hook still never PARKS (see below); it refuses the SEAL, and the park
happens in-model one tool call later, where it costs no hook budget.

THE LIVE-PARK RULE -- OPERATOR 2026-11-16 (reproduced live)
-----------------------------------------------------------
The duty asks ONE question: is a wait_next for this actor LIVE right now?
Yes -> the turn may end, whatever ran after the park. No (never armed,
returned, timed out, superseded without a live successor, heartbeat lapsed,
revoked) -> the Stop is blocked with::

    wait_next not armed. Arm it: ai_msg(mode='wait_next',
    session_id='{session_id}', timeout_seconds=86400)

(``STOP_PARK_REASON``, the sid filled in by ``stop_park_reason``; the number
is ``WAIT_NEXT_ARM_SECONDS``, the operator's 24 h rule, shared with
``WAIT_NEXT_REQUEST``. Change the constant and this quote together.) It
replaced the turn-order logic -- a park had to be entered after the last
non-park tool call, with turn-start markers and credited-park re-seals to
paper over re-evaluations -- which blocked a turn whose wait_next was still
running the moment any tool ran after it, and forced a re-arm that
superseded the live park ("STOP RE-ARMING IF ALREADY ARMED").

LIVE means ``xaacp_last_park``'s ``park_live``: the park log's CURRENT park
(entered, not returned) holds a waiting receive lease under its own server
generation and epoch, renewed by the park's heartbeat within
``PARK_HEARTBEAT_TTL_SECONDS`` (120 s). On a bound project the hub answers
from its own store. The hub settles and re-arms at every slice boundary, so
between two slices of ONE forwarded park it says ``park_live=False`` with
``park_live_reason='slice_boundary'``; ONLY then may this edge's lease for
the forwarded park (``_LocalParkLease``) bridge the gap, and only when the
edge's live park carries the SAME park id the hub holds (the forwarded park
key both stores record) with a fresh edge heartbeat. Any other hub reason --
superseded / not_armed / expired / returned / revoked -- blocks, whatever the
edge lease says (Argus at 2ff6d4cb5 B1).

KNOWN LIMITS. (1) A park whose transport died SILENTLY -- the MCP server
process alive, the request never cancelled, the client gone -- keeps
heartbeating and reads live until it returns; only a cancelled request or a
dead process stops the heartbeat. (2) The check is one read at Stop: a park
that returns after the read lets this turn end unparked; the next Stop sees
no live park and blocks. (3) A hub that predates ``park_live`` can never
PROVE a park live: its answer is UNKNOWN and the Stop blocks. (The temporary
degraded fallback for such a hub, and its ``stop.legacy_park_degraded``
switch, were deleted after their 2026-11-30 cutoff.)

ARMS LAST, FAILS QUIET, FAILS AFTER
-----------------------------------
``arm_on_stop`` is called at the very end of ``_handle_stop``, after
every pre-existing function has run to completion and after all four of
that handler's early-return gates. A blocked turn is not an ending turn,
so a blocked Stop correctly arms nothing. Every failure mode -- an
unresolvable route, a broken ledger, a locked database -- returns or
raises into the caller's ``except Exception: pass`` and leaves Stop's
behaviour bit-for-bit as it was.

NO RELEASE ON RE-ENTRY -- OPERATOR RULE 2026-11-15 (live-tested)
---------------------------------------------------------------
A seated Consul (pair) must NEVER end a turn without a LIVE wait_next park. The
duty used to carry a "loop safety" release: a Stop re-entered with
``stop_hook_active`` (already blocked once) was audited ``missed_park`` and
SEALED, so one ignored order let the turn end unparked. That release is gone:
every Stop is blocked until a live park exists, and each repeated block is
still recorded ``missed_park`` (status ``blocked``, with a ``repeat`` counter,
reset by the next seal) so a looping seat is visible on the dashboard. The
only exits are the ones where a park is IMPOSSIBLE, not merely missing:
``frozen_yield`` (a freeze under which wait_next is unreachable) and
``authority_unavailable`` (the XAACP authority cannot answer) -- both audited.
The lone-seat path (no peer: never blocked) and SubagentStop are unchanged.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .receive_lease_store import ReceiveLeaseStore

# The lease a Stop-time arm takes out. Deliberately the park the Stop ORDERS
# (1200 s, operator order -- a Claude Code park is 20 min), because the lease
# must not expire while a legitimate park is still running -- that would
# report a healthy actor as overdue, which is crying wolf. wait_next grants
# it: through the ai_msg handler (request liveness observable) the cap is
# xaacp.wait_next_max_seconds (default 86400 s); only a direct call with no
# observable liveness keeps the old 300 s cap. A little slack is added so
# clock skew between the hook process and the parking process cannot
# manufacture a false alarm.
STOP_PARK_SECONDS = 1200
STOP_LEASE_SECONDS = float(STOP_PARK_SECONDS) + 30.0

# The park every ORDER names (the Stop block and the regime-B request): the
# operator's 24 h rule (2026-11-16). Deliberately not STOP_PARK_SECONDS, which
# sizes the Stop-time lease arm and so the overdue alarm's clock.
WAIT_NEXT_ARM_SECONDS = 86400

# Regime B: doctrine REQUIRES the park and the runtime REQUESTS it. This
# is the request. It is informational text for an operator surface; it
# carries no enforcement and triggers no kill, eviction or transfer.
WAIT_NEXT_REQUEST = (
    "RECEIVE OBLIGATION: end this turn with "
    f"ai_msg(mode='wait_next', session_id=..., timeout_seconds={WAIT_NEXT_ARM_SECONDS}) so an "
    "OPERATOR prompt or an agent message can reach you over XAACP while "
    "you are idle. A turn that ends without a park leaves you addressable "
    "but not receptive."
)

# Regime A, SHIPPED for seated Consuls (#1061, design decision 2026-09-14),
# worded by the operator 2026-11-16. A TEMPLATE: `stop_park_reason` fills in
# the seat's session id. Consumed by `consul_stop_duty`.
STOP_PARK_REASON = (
    "wait_next not armed. Arm it: "
    f"ai_msg(mode='wait_next', session_id='{{session_id}}', timeout_seconds={WAIT_NEXT_ARM_SECONDS})"
)


def stop_park_reason(session_id: str) -> str:
    """The Stop block's text for this seat's session."""
    return STOP_PARK_REASON.format(session_id=str(session_id or ""))


def _resolve_route(project_root: Path, payload: dict[str, Any]) -> dict[str, Any] | None:
    """Resolve the canonical actor route for the stopping actor.

    Returns ``None`` rather than guessing. An unresolvable actor must
    stay UNKNOWN: arming a route we invented would launder an unknown
    into a definite answer, and a wrong route is worse than no row
    because it reports coverage that does not exist.

    ``actor_kind`` is recorded for the alarm label and the dashboard
    only. How the actor was spawned never enters identity or a gate.
    """
    try:
        from .agent_memory_epoch import derive_agent_context_id, resolve_host_identity
        from .managed_mode_service import ManagedModeService, resolve_managed_session
    except Exception:
        return None

    host_session_id = str(payload.get("session_id") or "").strip()
    agent_id = str(payload.get("agent_id") or "").strip()
    if not host_session_id:
        return None
    try:
        host_kind, _sid = resolve_host_identity(project_root=project_root)
    except Exception:
        host_kind = ""
    host_kind = str(host_kind or "claude_code")
    try:
        actor_id = derive_agent_context_id(
            host_kind=host_kind,
            project_root=project_root,
            host_session_id=host_session_id,
            agent_id=agent_id or None,
        ).strip()
    except Exception:
        return None
    if not actor_id:
        return None
    try:
        session_id = str(
            resolve_managed_session(
                ManagedModeService(), project_root, host_session_id=host_session_id
            )
            or ""
        ).strip()
    except Exception:
        session_id = ""
    if not session_id:
        return None
    return {
        "session_id": session_id,
        "actor_id": actor_id,
        "lane_id": "",
        "actor_kind": "subagent" if agent_id else "agent",
        "host": host_kind,
        "role": "",
    }


def _is_finished_subagent(event_name: str, payload: dict[str, Any]) -> bool:
    """True only on the canonical signal: SubagentStop WITH a payload agent_id.

    Design decision 2026-09-13 (#489 retention). Never inferred from a name or
    a route's recorded kind. A SubagentStop without an agent_id is an
    UNRESOLVABLE kind, and unknown is not finished -- it keeps the arm.
    """
    return str(event_name or "") == "SubagentStop" and bool(
        str((payload or {}).get("agent_id") or "").strip()
    )


def arm_on_stop(
    project_root: Path,
    *,
    event_name: str,
    payload: dict[str, Any],
) -> dict[str, Any] | None:
    """Discharge the Stop-time receive duty for the actor whose turn just ended.

    A SEAT (Stop, or any stop whose kind cannot be resolved) ARMS the lease:
    it is idle and now owes a park. Returns the armed row plus the
    ``request`` text -- unchanged.

    A FINISHED SUBAGENT (SubagentStop carrying an agent_id) RELEASES its lease
    instead (design decision 2026-09-13). Arming there left every finished
    subagent ``waiting`` forever -- ~501 overdue leases in one session.
    Release is the explicit settle the receive law requires for a finished
    actor; a resumed subagent re-arms at its existing arm point (the
    ``xaacp_wait_next`` park). Returns ``{"event", "lease", "action":
    "released"}`` so the Stop duty ledger can record the release.

    Returns ``None`` when the route could not be resolved. NEVER blocks,
    NEVER parks, NEVER returns a hook decision.
    """
    route = _resolve_route(project_root, payload)
    if route is None:
        return None
    if _is_finished_subagent(event_name, payload):
        row = ReceiveLeaseStore().release(
            project_root,
            session_id=route["session_id"],
            actor_id=route["actor_id"],
            lane_id=route["lane_id"],
            reason="subagent_stop",
        )
        return {"event": str(event_name or ""), "lease": row, "action": "released"}
    row = ReceiveLeaseStore().arm(
        project_root,
        lease_seconds=STOP_LEASE_SECONDS,
        **route,
    )
    return {
        "event": str(event_name or ""),
        "lease": row,
        "request": WAIT_NEXT_REQUEST,
    }


# ── THE PARK REQUEST'S READER HALF ───────────────────────────────────
#
# `arm_on_stop` COMPUTES the request and its caller DISCARDS the value --
# measured in claude_hook._handle_stop, and said out loud in arm_on_stop's
# own docstring ("the caller ignores the value entirely"). A lease was armed
# and NOTHING EVER TOLD THE AGENT TO PARK. The loop was four inches short.
#
# The missing inch is not a second write at Stop. Stop is a STDERR-ONLY
# event for this host (claude_hook_shim's #589 posture table): it carries no
# additionalContext shape, so text cannot leave the hook without changing
# what Stop RETURNS -- an exit-semantics change that is reported, never
# shipped. The request therefore rides the surface the operator-controlled
# host already reads on every turn: the notification rail.
#
# WHO READS WHAT. Every actor reads the same obligation: the one
# `actor_receive_lease` row. SUPERSEDED CLAIM (design decision 2026-09-14,
# #1061): this comment used to say a Claude Code seat is exempt from parking
# because it has hooks. The opposite holds -- wait_next is the
# GLOBAL messaging/waiting layer -- so a SEATED Consul on Claude Code IS made
# to park: `consul_stop_duty` refuses its seal until it has. Hooks and
# notices are additional surfaces, never a substitute for the park. Pinned by
# tests/host/test_consul_stop_park_1061.py.


def park_request_block(
    project_root: Path,
    *,
    host_session_id: str,
    agent_id: str = "",
) -> str:
    """The notification-rail block for an actor that owes a park, or "".

    ONE LINE OF TEXT, ONCE PER ARM. `claim_park_request` is a conditional
    SQL latch cleared by the next `arm`, so this announces once per arm
    EVENT while the OBLIGATION outlives the announcement -- it stays in the
    lease row, queryable through `ReceiveLeaseStore.get` / `list_actors`,
    which is what "announce once, stay queryable" means.

    KIND IS `must_act`; THIS BLOCK DOES NOT ITSELF ENFORCE. These are two
    different questions and an earlier draft of this docstring conflated them,
    claiming "informational traffic only". KIND answers "is an action owed" --
    and an owed park owes one, which is `must_act` by the taxonomy's own
    definition. ENFORCEMENT answers "does this block", and THIS text does not:
    the Stop enforcement for seated Consuls lives in `consul_stop_duty`
    (#1061), and every other actor's park remains requested, not enforced.
    Classifying this `info` to express "does not block" would be
    the announcement/obligation conflation the notification law forbids: an
    actor would read a real duty as a weather report. (r0a ruling 2026-09-10,
    resolving the conflict the notification lane flagged in-code.)

    So: NO ACK is required of the reader, and nothing here blocks -- but it is
    enforced-workflow traffic and must travel in the `must_act` channel,
    never concatenated into informational prose.

    Returns "" -- never a placeholder line -- when the route is
    unresolvable, when no lease is armed, or when this arm was already
    announced. No-padding: nothing to say means no block.

    /!\\ UNWIRED. THIS FUNCTION HAS NO PRODUCTION CALLER YET, and by this
    repo's law that means it is NOT DONE. It must be wired into
    ``notification_injector._collect_notification_blocks`` alongside the
    other pull-model builders -- ``backlog_surfacer``'s block is the exact
    precedent: same shape, same fail-quiet contract, same
    dedupe-claimed-at-the-reader placement. That file belongs to another
    lane, so the wiring is NAMED here rather than taken.
    """
    route = _resolve_route(project_root, {"session_id": host_session_id, "agent_id": agent_id})
    if route is None:
        return ""
    store = ReceiveLeaseStore()
    try:
        row = store.get(
            project_root,
            session_id=route["session_id"],
            actor_id=route["actor_id"],
            lane_id=route["lane_id"],
        )
    except Exception:
        return ""
    # Only a route that is ACTUALLY armed-and-owed gets a request. A
    # `working`, `released` or `unknown` route is not owed a park right now,
    # and nagging one would be the false-alarm generator this store exists
    # to avoid.
    if str(row.get("state") or "") != "waiting":
        return ""
    # A wait_next that is IN FLIGHT right now is the answer to this request,
    # not a reason for it: asking a parked actor to park made it re-arm and
    # supersede its own live park. The latch is NOT claimed, so if that park
    # stops renewing (it returned, its client or process died) the request
    # announces again.
    if row.get("park_live"):
        return ""
    # The read above and this claim are two statements, so the claim itself
    # re-checks that no park went live and that the row is still the one
    # read (r0b2 B1): a park renewing, or a newer park arming, in between
    # makes it fail rather than announce at a parked actor.
    if not store.claim_park_request(
        project_root,
        session_id=route["session_id"],
        actor_id=route["actor_id"],
        lane_id=route["lane_id"],
        park_gen=int(row.get("park_gen") or 0),
        park_epoch=str(row.get("park_epoch") or ""),
    ):
        return ""
    return WAIT_NEXT_REQUEST


# ══ #1061 SEATED CONSUL STOP: MIRROR TO THE PEER, REFUSE THE SEAL UNTIL PARKED ══
#
# PINNED STATE MACHINE (binding; design decision 2026-09-14):
#   1. existing Stop blockers run first (the caller returns before reaching
#      this duty when any of them blocks -- a blocked turn is not a turn end);
#   2. only a SEATED Consul is affected: the seat is resolved from durable
#      occupancy (`xaacp_seat_incumbent`, matched on this host session), never
#      from a name; a subagent payload (agent_id) is never the seat;
#   3. pair only: ONE turn_end mirror per substantive turn to the unique peer
#      seat through the one actor stream, sanitized user-visible text only,
#      capped with hash + protected pointer; no peer -> consul_peer_absent;
#   4. PAIR ONLY: refuse the seal unless a wait_next park for the actor is
#      LIVE right now (operator rule 2026-11-16: whatever ran after it). A lone
#      seat (no peer holder) is audited lone_seat_not_enforced and seals
#      (design decision 2026-09-15, superseding "lone seat and pair alike");
#   5. stop_hook_active (already blocked once this stop) is BLOCKED AGAIN,
#      every time, until a park is live (operator rule 2026-11-15,
#      superseding "never blocks again ... and the turn seals"); each repeat
#      is audited missed_park, status blocked, with a repeat counter;
#   6. frozen actor: wait_next is freeze-reachable as receive-only
#      (operation_classes._RECEIVE_ONLY_TOOLS), so the order to park stays
#      performable. If that reachability is ever withdrawn, Stop YIELDS
#      (frozen_yield) rather than ordering an unperformable park;
#   7. every transition is a retained DECISION audit event carrying ids and
#      hashes, never the mirrored text.

CONSUL_SEAT_ROLES = ("conductor", "co_conductor")
MIRROR_BODY_CAP = 4000
#: The message_kind stream-core's turn-mirror door stores (local filter only).
MIRROR_MESSAGE_KIND = "consul_turn_mirror"
OUTCOME_BLOCKED_FOR_PARK = "blocked_for_park"
#: The turn sealed on a LIVE wait_next (in flight, heartbeat-renewed).
OUTCOME_SEALED_ON_INFLIGHT_PARK = "sealed_on_inflight_park"
#: Which signal proved (or failed to prove) the park live -- audited as
#: ``park_live_source`` on every sealed/blocked outcome.
PARK_LIVE_SOURCE_LEASE = "lease_heartbeat"
PARK_LIVE_SOURCE_EDGE = "edge_forwarded_park"

OUTCOME_MISSED_PARK = "missed_park"
OUTCOME_FROZEN_YIELD = "frozen_yield"
OUTCOME_LONE_SEAT_NOT_ENFORCED = "lone_seat_not_enforced"


def _hidden_block_re():
    import re

    return re.compile(
        r"<(system-reminder|system|developer|thinking|antml:[a-z_]+)\b[^>]*>.*?</\1\s*>",
        re.S | re.I,
    )


def _sanitize_visible(text: str) -> str:
    """User-visible final output only: hidden blocks removed, then the
    project's credential guard (`output_guard.scrub_persisted_text`). A guard
    failure degrades to its mask, never to unscanned text."""
    import re

    raw = str(text or "")
    raw = _hidden_block_re().sub("", raw)
    # An UNCLOSED hidden block hides everything after its open tag.
    raw = re.sub(r"<(system-reminder|system|developer|thinking)\b[^>]*>.*\Z", "", raw, flags=re.S | re.I)
    from .output_guard import scrub_persisted_text

    return scrub_persisted_text(raw).strip()


def _consul_state_init(conn) -> None:
    conn.execute(
        "CREATE TABLE IF NOT EXISTS consul_stop_state ("
        "session_id TEXT NOT NULL, actor_id TEXT NOT NULL, "
        "last_mirror_turn TEXT NOT NULL DEFAULT '', "
        "last_mirror_marker TEXT NOT NULL DEFAULT '', "
        "last_mirror_at REAL, last_seal_at REAL, updated_at REAL NOT NULL, "
        "PRIMARY KEY (session_id, actor_id))"
    )
    # 2026-11-15: the seal's turn key + causal turn id, so a re-evaluation of
    # the SAME Stop keeps its causal turn id (mirror dedupe). Added in place on
    # an existing store. (Older stores also carry last_seal_park /
    # last_seal_turn_start from the retired turn-order logic; never read.)
    have = {str(r[1]) for r in conn.execute("PRAGMA table_info(consul_stop_state)").fetchall()}
    for col in _SEAL_CREDIT_COLUMNS:
        if col not in have:
            conn.execute(
                f"ALTER TABLE consul_stop_state ADD COLUMN {col} TEXT NOT NULL DEFAULT ''"  # noqa: S608 - constant
            )
    # 2026-11-15: consecutive re-entry blocks since the last seal (a looping seat).
    if "block_repeats" not in have:
        conn.execute("ALTER TABLE consul_stop_state ADD COLUMN block_repeats INTEGER NOT NULL DEFAULT 0")


#: The seal record: the size-free turn key and the causal turn id the seal
#: was audited under (mirror dedupe only -- never a seal decision).
_SEAL_CREDIT_COLUMNS = ("last_seal_turn", "last_seal_causal_turn")


def _stop_turn_key(seat: dict[str, Any], payload: dict[str, Any]) -> str:
    """A SIZE-FREE key for the turn this Stop ends: host session + final message.

    Deliberately not the transcript: the host appends queue-operation,
    attachment, system and task-notification entries around a Stop with no new
    turn, so two evaluations of ONE Stop can see different transcript sizes.
    It ONLY reuses the causal turn id (mirror dedupe): two turns can end with
    the same message, so it never decides a seal. "" when there is no message.
    """
    import hashlib

    from .hook_reply import resolve_stop_reply

    message, _field = resolve_stop_reply(payload)
    if not message:
        return ""
    return hashlib.sha256(f"{seat.get('host_session_id')}\0{message}".encode()).hexdigest()[:24]


def _consul_state(project_root: Path, session_id: str, actor_id: str) -> dict[str, Any]:
    from .receive_lease_store import _connect as _lease_connect

    with _lease_connect(project_root) as conn:
        _consul_state_init(conn)
        row = conn.execute(
            "SELECT * FROM consul_stop_state WHERE session_id=? AND actor_id=?",
            (session_id, actor_id),
        ).fetchone()
        conn.commit()
    return dict(row) if row is not None else {}


def _consul_state_put(project_root: Path, session_id: str, actor_id: str, **fields: Any) -> None:
    import time

    from .receive_lease_store import _connect as _lease_connect

    allowed = {
        "last_mirror_turn", "last_mirror_marker", "last_mirror_at", "last_seal_at", "block_repeats",
        *_SEAL_CREDIT_COLUMNS,
    }
    cols = {k: v for k, v in fields.items() if k in allowed}
    now = time.time()
    with _lease_connect(project_root) as conn:
        _consul_state_init(conn)
        conn.execute(
            "INSERT OR IGNORE INTO consul_stop_state (session_id, actor_id, updated_at) "
            "VALUES (?, ?, ?)",
            (session_id, actor_id, now),
        )
        for key, value in cols.items():
            conn.execute(
                f"UPDATE consul_stop_state SET {key}=?, updated_at=? "  # noqa: S608 - allowlisted
                "WHERE session_id=? AND actor_id=?",
                (value, now, session_id, actor_id),
            )
        conn.commit()


#: STREAM-CORE's consul-stop doors (conductor_comms, #1061). Each routes to the
#: local store on an unbound project and to the XAACP AUTHORITY on a bound one,
#: so a cloud-bound Consul is enforced through the same calls.
STREAM_CORE_API: dict[str, str] = {
    "seat_of_host": "xaacp_seat_of_host",
    "last_park": "xaacp_last_park",
    "turn_mirror": "xaacp_turn_mirror_append",
}
OUTCOME_AUTHORITY_UNAVAILABLE = "authority_unavailable"


class ConsulAuthorityUnavailable(Exception):
    """A stream-core door could not answer (bound authority down/refusing)."""


class _ConsulPort:
    def __init__(self, project_root: Path) -> None:
        from . import conductor_comms as cc

        self.root = project_root
        self.cc = cc
        self.remote = cc.xaacp_authority_for(project_root) is not None

    def call(self, capability: str, **kwargs: Any) -> dict[str, Any]:
        name = STREAM_CORE_API[capability]
        # DIRECT imports at the use site (read at call time, so a patched
        # conductor_comms attribute is honoured). No string dispatch.
        if capability == "seat_of_host":
            from .conductor_comms import xaacp_seat_of_host as fn
        elif capability == "last_park":
            from .conductor_comms import xaacp_last_park as fn
        elif capability == "turn_mirror":
            from .conductor_comms import xaacp_turn_mirror_append as fn
        else:  # pragma: no cover - STREAM_CORE_API lookup already raised
            raise ConsulAuthorityUnavailable(f"unknown stream-core capability {capability!r}")
        try:
            out = fn(self.root, **kwargs)
        except Exception as exc:  # noqa: BLE001 - reported as an outcome, never silent
            raise ConsulAuthorityUnavailable(f"{name}: {type(exc).__name__}: {exc}") from exc
        if not isinstance(out, dict):
            raise ConsulAuthorityUnavailable(f"{name} returned {type(out).__name__}")
        if out.get("ok") is False and (self.remote or capability != "turn_mirror"):
            raise ConsulAuthorityUnavailable(
                f"{name} refused: {out.get('status')}: {out.get('error') or ''}"
            )
        return out


def resolve_consul_seat(
    project_root: Path,
    payload: dict[str, Any],
    *,
    port: _ConsulPort | None = None,
) -> dict[str, Any] | None:
    """The seat THIS host session holds (``xaacp_seat_of_host``) -- or None.

    None for a subagent payload (agent_id present), an unresolvable managed
    route, and a host session holding no (or an ambiguous) Consul seat. A door
    that cannot answer RAISES ``ConsulAuthorityUnavailable``: a bound project
    never silently skips the duty.
    """
    if str((payload or {}).get("agent_id") or "").strip():
        return None
    host = str((payload or {}).get("session_id") or "").strip()
    if not host:
        return None
    route = _resolve_route(project_root, payload)
    if route is None or route.get("actor_kind") == "subagent":
        return None
    port = port or _ConsulPort(project_root)
    sid = str(route["session_id"])
    out = port.call("seat_of_host", session_id=sid, host_session_id=host)
    role = str(out.get("seat_role") or "").strip()
    actor = str(out.get("actor_id") or "").strip()
    if role not in CONSUL_SEAT_ROLES or not actor or out.get("ambiguous"):
        return None
    peer_actor = str(out.get("peer_actor_id") or "").strip()
    if peer_actor == actor:
        peer_actor = ""
    return {
        "session_id": sid,
        "actor_id": actor,
        "route_actor_id": str(route.get("actor_id") or ""),
        "role": role,
        "host_session_id": host,
        "peer_role": str(out.get("peer_role") or next(r for r in CONSUL_SEAT_ROLES if r != role)),
        "peer_actor_id": peer_actor,
        "peer_status": "held" if peer_actor else "vacant",
        "peer_liveness": "live" if out.get("peer_live") else ("unproven" if peer_actor else ""),
        "authority": "remote" if port.remote else "local",
    }


def _park_state(port: _ConsulPort, seat: dict[str, Any]) -> dict[str, Any]:
    """``xaacp_last_park``: the authority's own park log (enter/return, written
    by xaacp_wait_next), ``park_live`` and the activity marker. A Stop-time
    lease arm cannot forge it (gen 0 proves no park)."""
    return port.call(
        "last_park",
        session_id=seat["session_id"],
        actor_id=seat["actor_id"],
        # the gate derives the actor from this host identity (cloud-bound Stop)
        host_session_id=seat["host_session_id"],
    )


#: _park_liveness verdicts.
_PARK_LIVE, _PARK_NOT_LIVE = "live", "not_live"


def _park_liveness(
    port: _ConsulPort, seat: dict[str, Any], park: dict[str, Any], now: float
) -> tuple[str, str, str]:
    """THE question: is a wait_next for this actor LIVE right now?
    ``(verdict, park_live_source, reason)``, verdict live / not_live.

    1. the authority's ``park_live`` (its park log's current park holds a
       heartbeat-renewed receive lease under its own generation + epoch);
    2. bound project only, and only when the hub says
       ``park_live_reason='slice_boundary'``: THIS edge's live forwarded park
       carries the SAME park id the hub holds (the forwarded park key), with
       a fresh edge heartbeat -- a slice boundary of the same park. Any other
       reason (not_armed / expired / returned / revoked) blocks;
    3. a hub that predates ``park_live`` (key absent): UNKNOWN -- blocked.
    """
    if park.get("park_live"):
        return _PARK_LIVE, PARK_LIVE_SOURCE_LEASE, "live"
    if "park_live" in park:
        hub_park = str(park.get("last_park_id") or "")
        if port.remote and hub_park and park.get("park_live_reason") == "slice_boundary":
            try:
                from .conductor_comms import xaacp_live_park_id_local

                edge_park = xaacp_live_park_id_local(
                    port.root, session_id=seat["session_id"],
                    actor_id=str(seat.get("route_actor_id") or seat["actor_id"]), now=now,
                )
            except Exception:  # noqa: BLE001 -- unproven is not live
                edge_park = ""
            if edge_park == hub_park:
                return _PARK_LIVE, PARK_LIVE_SOURCE_EDGE, "slice_boundary_same_park"
        return _PARK_NOT_LIVE, PARK_LIVE_SOURCE_LEASE, str(park.get("park_live_reason") or "unknown")
    # A hub without the field can never PROVE a park live: UNKNOWN, blocked.
    return _PARK_NOT_LIVE, PARK_LIVE_SOURCE_LEASE, "hub_without_park_live"


def _iso_to_epoch(value: Any) -> float | None:
    from datetime import datetime

    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).timestamp()
    except (TypeError, ValueError):
        return None


#: ai_msg modes that are RECEIVING, not work: the park itself and its reads.
_RECEIVE_MODES = frozenset({"wait_next", "xaacp_inbox", "xaacp_read", "xaacp_subjects", "inbox", "xaacp_ack"})

#: Bytes read from the END of the host transcript for the activity anchor.
_TRANSCRIPT_TAIL_BYTES = 1_048_576


def transcript_last_work_at(payload: dict[str, Any]) -> float | None:
    """When this actor last did WORK: the timestamp of the most recent tool_use
    in the host transcript that is not a wait_next park. Structure only --
    tool NAMES and the ai_msg mode; no tool output, no text, is ever read into
    anything. None when unknowable (no transcript, unreadable, no tool use)."""
    import json

    path = str((payload or {}).get("transcript_path") or "").strip()
    if not path:
        return None
    try:
        with open(path, "rb") as fh:
            fh.seek(0, 2)
            size = fh.tell()
            fh.seek(max(0, size - _TRANSCRIPT_TAIL_BYTES))
            tail = fh.read().decode("utf-8", errors="replace")
    except OSError:
        return None
    for line in reversed(tail.splitlines()):
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        message = entry.get("message") if isinstance(entry, dict) else None
        content = message.get("content") if isinstance(message, dict) else None
        if not isinstance(content, list):
            continue
        for item in reversed(content):
            if not isinstance(item, dict) or item.get("type") != "tool_use":
                continue
            name = str(item.get("name") or "").lower()
            args = item.get("input") if isinstance(item.get("input"), dict) else {}
            if name.endswith("ai_msg") and str(args.get("mode") or "").lower() in _RECEIVE_MODES:
                continue
            return _iso_to_epoch(entry.get("timestamp"))
    return None


def mirror_subject(seat: dict[str, Any]) -> str:
    """The explicit subject of one Consul turn mirror (sender-set, one line)."""
    from .conductor_comms import xaacp_derived_subject

    role = str(seat.get("role") or "seat").strip() or "seat"
    peer = str(seat.get("peer_role") or "peer").strip() or "peer"
    return xaacp_derived_subject(f"[turn_end] {role} -> {peer}")


def _mirror_turn(
    port: _ConsulPort,
    seat: dict[str, Any],
    payload: dict[str, Any],
    *,
    causal_turn_id: str,
    state: dict[str, Any],
    park: dict[str, Any],
    now: float,
) -> None:
    import hashlib
    from datetime import UTC, datetime

    from .execution_index_store import ExecutionIndexStore

    project_root = port.root
    sid, actor = seat["session_id"], seat["actor_id"]
    marker = str(park.get("activity_marker") or "")
    # SUBSTANTIVE TURNS ONLY (r0a, cloud ping-pong fix): mirror iff the host
    # transcript shows non-receive WORK after this actor's last seal AND after
    # its last mirror. The stream activity marker is NOT a trigger: an inbound
    # peer mirror moves it, and mirroring on that made two Consuls wake each
    # other forever. Unknown work (no/unreadable transcript) -> no mirror,
    # audited; the park is still required by the caller.
    last_work_at = transcript_last_work_at(payload)
    if last_work_at is None:
        if str(state.get("last_mirror_turn") or "") != f"nowork:{causal_turn_id}":
            ExecutionIndexStore().record_event(
                project_root,
                event_kind="consul_turn_mirror",
                source_kind="hook",
                session_id=sid,
                action_kind="stop_mirror",
                target_entity=seat["peer_actor_id"],
                status="skipped",
                payload={"session_id": sid, "actor_id": actor, "causal_turn_id": causal_turn_id,
                         "reason": "work_unknown", "at": now},
            )
            _consul_state_put(project_root, sid, actor, last_mirror_turn=f"nowork:{causal_turn_id}")
        return
    floor = max(float(state.get("last_seal_at") or 0.0), float(state.get("last_mirror_at") or 0.0))
    if last_work_at <= floor:
        return
    from .hook_reply import resolve_stop_reply

    visible = _sanitize_visible(resolve_stop_reply(payload)[0])
    if not visible:
        return
    digest = hashlib.sha256(visible.encode("utf-8")).hexdigest()
    truncated = len(visible) > MIRROR_BODY_CAP
    pointer = f"aidocs-turn://{sid}/{actor}/{causal_turn_id}"
    stamp = datetime.fromtimestamp(now, UTC).isoformat()
    header = (
        f"[turn_end] {seat['role']} {actor} -> {seat['peer_role']} (informational; "
        "review for alignment)\n"
        f"causal_turn_id: {causal_turn_id}\n"
        f"operator_prompt_ref: {str(payload.get('prompt_id') or '')}\n"
        f"sent_at: {stamp}\n"
        f"content_sha256: {digest}\n"
        f"pointer: {pointer}\n"
        f"truncated: {'true' if truncated else 'false'}\n---\n"
    )
    body = header + (visible[:MIRROR_BODY_CAP] if truncated else visible)
    error = ""
    try:
        # stream-core's door: origin 'hook', the authority re-verifies the seat
        # from ITS derived host identity, idempotent on causal_turn_id.
        sent = port.call(
            "turn_mirror",
            session_id=sid,
            host_session_id=seat["host_session_id"],
            body=body,
            # The SENDER names its message (the authority never derives one).
            subject=mirror_subject(seat),
            sha256=digest,
            pointer=pointer,
            causal_turn_id=causal_turn_id,
        )
    except ConsulAuthorityUnavailable as exc:
        sent, error = {"ok": False, "status": "authority_unavailable"}, str(exc)[:300]
    ok = bool(sent.get("ok"))
    ExecutionIndexStore().record_event(
        project_root,
        event_kind="consul_turn_mirror",
        source_kind="hook",
        session_id=sid,
        action_kind="stop_mirror",
        target_entity=seat["peer_actor_id"],
        status="ok" if ok else "failed",
        payload={
            "session_id": sid,
            "actor_id": actor,
            "sender_seat": seat["role"],
            "peer_actor_id": seat["peer_actor_id"],
            "peer_seat": seat["peer_role"],
            "causal_turn_id": causal_turn_id,
            "message_id": str(sent.get("message_id") or ""),
            "duplicate": bool(sent.get("duplicate")),
            "content_sha256": digest,
            "content_len": len(visible),
            "truncated": truncated,
            "pointer": pointer,
            "origin": "hook",
            "authority": seat.get("authority"),
            "send_status": str(sent.get("status") or ("ok" if ok else "")),
            "error": error,
            "at": now,
        },
    )
    if ok:
        try:
            after = str(_park_state(port, seat).get("activity_marker") or marker)
        except ConsulAuthorityUnavailable:
            after = marker
        _consul_state_put(
            project_root, sid, actor,
            last_mirror_turn=causal_turn_id, last_mirror_marker=after, last_mirror_at=now,
        )


def _stop_outcome(
    project_root: Path, seat: dict[str, Any], outcome: str, now: float,
    *, status: str | None = None, **extra: Any,
) -> None:
    """One consul_stop_outcome DECISION row. ``status`` defaults to the outcome;
    a repeated block records outcome missed_park with status ``blocked``."""
    from .execution_index_store import ExecutionIndexStore

    ExecutionIndexStore().record_event(
        project_root,
        event_kind="consul_stop_outcome",
        source_kind="hook",
        session_id=seat.get("session_id"),
        action_kind="stop",
        target_entity=seat.get("actor_id") or seat.get("host_session_id"),
        status=status or outcome,
        payload={
            "session_id": seat.get("session_id"),
            "actor_id": seat.get("actor_id"),
            "seat": seat.get("role"),
            "host_session_id": seat.get("host_session_id"),
            "peer_actor_id": seat.get("peer_actor_id"),
            "peer_present": bool(seat.get("peer_actor_id")),
            "authority": seat.get("authority"),
            "outcome": outcome,
            "at": now,
            **extra,
        },
    )


def _authority_unavailable(
    project_root: Path, payload: dict[str, Any], seat: dict[str, Any] | None, error: str, now: float
) -> None:
    """A BOUND project whose authority cannot answer: never trap the turn,
    never skip silently -- the outcome is a retained DECISION row."""
    base = dict(seat or {})
    if not base:
        route = _resolve_route(project_root, payload) or {}
        base = {
            "session_id": route.get("session_id"),
            "host_session_id": str(payload.get("session_id") or ""),
            "authority": "remote",
        }
    _stop_outcome(project_root, base, OUTCOME_AUTHORITY_UNAVAILABLE, now, error=error[:300])


def consul_stop_duty(
    project_root: Path,
    *,
    event_name: str,
    payload: dict[str, Any],
    frozen: Any = False,
    now: float | None = None,
) -> dict[str, Any] | None:
    """#1061: the seated-Consul Stop duty. Returns a Stop block decision or None.

    None (Stop unchanged) for anything that is not a genuine Stop of a seated
    Consul, and for a bound project whose authority cannot answer (audited
    ``authority_unavailable``). See the state machine above.
    """
    import hashlib
    import time

    if str(event_name or "") != "Stop":
        return None
    if str((payload or {}).get("agent_id") or "").strip():
        return None
    ts = float(now if now is not None else time.time())
    port = _ConsulPort(project_root)
    try:
        seat = resolve_consul_seat(project_root, payload, port=port)
    except ConsulAuthorityUnavailable as exc:
        _authority_unavailable(project_root, payload, None, str(exc), ts)
        return None
    if seat is None:
        return None
    sid, actor = seat["session_id"], seat["actor_id"]
    state = _consul_state(project_root, sid, actor)
    anchor = float(state.get("last_seal_at") or 0.0)
    # A RE-EVALUATION of the Stop the last seal ended (the hook client's local
    # fallback after a late broker answer runs the SAME Stop again ~2-3 s
    # later) keeps that seal's causal turn id: re-deriving it from the anchor
    # the first run just wrote would name a new turn and re-mirror it. Matched
    # on the size-free turn key. A false match only suppresses a duplicate
    # mirror; it never decides a block -- only park liveness does.
    turn_key = _stop_turn_key(seat, payload)
    same_turn = bool(turn_key) and str(state.get("last_seal_turn") or "") == turn_key
    sealed_causal = str(state.get("last_seal_causal_turn") or "")
    explicit_turn = str(payload.get("turn_id") or "").strip()
    causal_turn_id = (
        explicit_turn
        or (sealed_causal if same_turn else "")
        or hashlib.sha256(f"{sid}:{actor}:{seat['host_session_id']}:{anchor!r}".encode()).hexdigest()[:24]
    )

    def _seal() -> None:
        _consul_state_put(
            project_root, sid, actor, last_seal_at=ts, last_seal_turn=turn_key,
            last_seal_causal_turn=causal_turn_id, block_repeats=0,
        )
    # 2b. PAIR ONLY (design decision 2026-09-15). The forced park exists so the
    # Consul PAIR can reach each other and the operator between turns. A lone
    # seat -- typically an agent that once ran ai_seat(enter) in some project
    # and kept working -- has no peer to be reached by, and blocking every one
    # of its Stops made ordinary project work unusable. It keeps the soft
    # receive request (arm_on_stop) and is audited once per turn; never blocked.
    if not seat["peer_actor_id"]:
        if str(state.get("last_mirror_turn") or "") != f"absent:{causal_turn_id}":
            from .execution_index_store import ExecutionIndexStore

            ExecutionIndexStore().record_event(
                project_root,
                event_kind="consul_peer_absent",
                source_kind="hook",
                session_id=sid,
                action_kind="stop_mirror",
                target_entity=seat["peer_role"],
                status="peer_absent",
                payload={
                    "session_id": sid,
                    "actor_id": actor,
                    "seat": seat["role"],
                    "peer_seat": seat["peer_role"],
                    "peer_status": seat["peer_status"],
                    "peer_liveness": seat["peer_liveness"],
                    "causal_turn_id": causal_turn_id,
                    "at": ts,
                },
            )
            _stop_outcome(project_root, seat, OUTCOME_LONE_SEAT_NOT_ENFORCED, ts,
                          causal_turn_id=causal_turn_id)
            _consul_state_put(project_root, sid, actor, last_mirror_turn=f"absent:{causal_turn_id}")
        # No last_seal_at: nothing was discharged, and the anchor keeps the
        # causal turn stable so a re-stop is not re-audited.
        return None
    try:
        park = _park_state(port, seat)
    except ConsulAuthorityUnavailable as exc:
        _authority_unavailable(project_root, payload, seat, str(exc), ts)
        return None
    park_at = float(park.get("last_park_return_at") or 0.0)
    entered_at = float(park.get("last_park_enter_at") or 0.0)

    # 3. mirror -- only a pair reaches here (a lone seat returned at 2b).
    # A failed mirror must not cancel the park order: contained, audited.
    try:
        _mirror_turn(
            port, seat, payload,
            causal_turn_id=causal_turn_id, state=state, park=park, now=ts,
        )
    except Exception as exc:  # noqa: BLE001
        from .execution_index_store import ExecutionIndexStore

        ExecutionIndexStore().record_event(
            project_root,
            event_kind="consul_turn_mirror",
            source_kind="hook",
            session_id=sid,
            action_kind="stop_mirror",
            target_entity=seat["peer_actor_id"],
            status="failed",
            payload={
                "session_id": sid,
                "actor_id": actor,
                "peer_actor_id": seat["peer_actor_id"],
                "causal_turn_id": causal_turn_id,
                "error": f"{type(exc).__name__}: {exc}"[:300],
                "at": ts,
            },
        )

    # 6. freeze: order a park only while the park is performable.
    if callable(frozen):
        frozen = bool(frozen())
    if frozen:
        from .operation_classes import freeze_remedy_reachable

        if not freeze_remedy_reachable("ai_msg", {"mode": "wait_next"}):
            _stop_outcome(project_root, seat, OUTCOME_FROZEN_YIELD, ts, causal_turn_id=causal_turn_id)
            _seal()
            return None

    # 4. THE ONE QUESTION (operator rule 2026-11-16): is a wait_next for this
    # actor LIVE right now? Claude Code moves an MCP call that runs past ~10 s
    # to the background, so at turn end the park is normally still running.
    # What ran after it -- in this turn or any earlier one -- is irrelevant; a
    # returned, timed-out, superseded-without-successor or dead park is not
    # live. `last_work_at` is audited only.
    verdict, source, why = _park_liveness(port, seat, park, ts)
    last_work_at = transcript_last_work_at(payload)
    if verdict == _PARK_LIVE:
        _stop_outcome(
            project_root, seat, OUTCOME_SEALED_ON_INFLIGHT_PARK, ts,
            causal_turn_id=causal_turn_id, park_in_flight=True, park_live_source=source,
            park_entered_at=entered_at or None, park_granted_seconds=park.get("last_park_granted_seconds"),
            park_requested_seconds=park.get("last_park_requested_seconds"), last_work_at=last_work_at,
        )
        _seal()
        return None
    reason = stop_park_reason(sid)

    # 5. NO RELEASE (operator rule 2026-11-15): a re-entered Stop
    # (stop_hook_active) is blocked again until a park is live. It writes no
    # seal -- nothing was discharged -- and counts the repeat so a looping
    # seat is visible. The only exits (park IMPOSSIBLE) are above:
    # frozen_yield and authority_unavailable.
    if bool(payload.get("stop_hook_active")):
        repeat = int(state.get("block_repeats") or 0) + 1
        _stop_outcome(
            project_root, seat, OUTCOME_MISSED_PARK, ts, status="blocked",
            causal_turn_id=causal_turn_id, park_returned_at=park_at or None, last_work_at=last_work_at,
            park_live_source=source, park_live_reason=why, blocked=True, repeat=repeat,
        )
        _consul_state_put(project_root, sid, actor, block_repeats=repeat)
        return {"decision": "block", "reason": reason}

    _stop_outcome(
        project_root, seat, OUTCOME_BLOCKED_FOR_PARK, ts,
        causal_turn_id=causal_turn_id, park_returned_at=park_at or None, last_work_at=last_work_at,
        park_live_source=source, park_live_reason=why,
    )
    return {"decision": "block", "reason": reason}
