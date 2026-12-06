"""THE STALLED-REQUEST WATCHDOG (🔔): a request that stalls warns its SENDER.

Failure mode: a request is acked and then gets no outcome (for example, the
recipient's wake run failed), a follow-up sits undelivered, and the sender is
never told. So the sender is told, loudly, as an
AIOS system notice on its own stream (notice_bus) -- so a parked sender's
wait_next WAKES on it and a sender that never parks gets it on its next tool
result.

STAGES (per request the actor sent, still without an outcome):
  ``undelivered``  not delivered, or delivered but not received, and not
                   acknowledged, ``xaacp.stall_undelivered_minutes`` after it
                   was sent (default 10);
  ``no_outcome``   acknowledged (or received) but no outcome,
                   ``xaacp.stall_unanswered_minutes`` after that (default 30).
A recipient whose last wake FAILED (gave up, or was sent and the woken run
never resumed) is an escalator: both stages then fire after at most
``WAKE_FAILED_CAP_SECONDS``.

ONCE PER (request, stage, repeat): the notice id is
``aios:stall:<message>:<stage>:<n>``; a further one follows at most every
``xaacp.stall_repeat_minutes`` (default 30), and an older one nobody was handed
yet is superseded by it. It stops at the outcome: the sweep only looks at
pending requests, and a notice still undelivered when its request moves on is
superseded at claim time (xaacp_stream.system_notice_void).

WATCHED KINDS: only requests that expect an answer --
``xaacp.stall_watch_kinds`` (default ``request,review,review_request,
question,task``), any ``*_request`` kind, or ``*`` for every kind. A plain
``message`` is never watched.

NO DISCLOSURE: the notice names the request id, the recipient id, the
sender-visible delivery facts (delivered / received / acked and when) and the
recipient's wake state as a coarse phrase. Never a host session, callback,
principal, client or binding.

RUNS LAZILY, on the store that holds the request: whenever the sender parks
(wait_next) or receives on a tool result, and in the parked sender's idle
probe (so the park wakes when a notice falls due). Nobody else needs to be
told, so no timer is required.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from pathlib import Path

from . import notice_bus, xaacp_stream

SETTING_UNDELIVERED = "xaacp.stall_undelivered_minutes"
SETTING_UNANSWERED = "xaacp.stall_unanswered_minutes"
SETTING_REPEAT = "xaacp.stall_repeat_minutes"
SETTING_KINDS = "xaacp.stall_watch_kinds"
DEFAULT_UNDELIVERED_MINUTES = 10
DEFAULT_UNANSWERED_MINUTES = 30
DEFAULT_REPEAT_MINUTES = 30
DEFAULT_KINDS = "request,review,review_request,question,task"
#: A recipient whose wake failed: warn after at most this long.
WAKE_FAILED_CAP_SECONDS = 300.0
#: A wake sent this long ago whose run never redeemed its ticket "never resumed".
WAKE_RESUME_GRACE_SECONDS = 120.0
#: Pending requests looked at per scan (oldest first).
SCAN_LIMIT = 200

STAGE_UNDELIVERED = "undelivered"
STAGE_NO_OUTCOME = "no_outcome"
_OUT_DIRECTION = "xaacp_out"
_COLUMNS = (
    "id, direction, message_kind, subject, target_actor_id, sender_actor_id, lane_id, created_at, "
    "acked_at, delivery, session_id, source_session_id, source_project_id, target_project_id"
)


@dataclass(frozen=True)
class StallConfig:
    undelivered_s: float
    unanswered_s: float
    repeat_s: float
    kinds: frozenset[str]


@dataclass(frozen=True)
class _Plan:
    stage: str
    basis: float
    state_text: str  # with {minutes}


def _minutes(project_root: Path, key: str, default: int) -> float:
    try:
        from .config import get_setting

        value = float(get_setting(key, project_root=project_root, default=default))
    except Exception:  # noqa: BLE001 -- an unreadable setting is its default
        value = float(default)
    return max(0.0, value) * 60.0


def config(project_root: Path) -> StallConfig:
    try:
        from .config import get_setting

        raw = str(get_setting(SETTING_KINDS, project_root=project_root, default=DEFAULT_KINDS) or "")
    except Exception:  # noqa: BLE001
        raw = DEFAULT_KINDS
    return StallConfig(
        undelivered_s=_minutes(project_root, SETTING_UNDELIVERED, DEFAULT_UNDELIVERED_MINUTES),
        unanswered_s=_minutes(project_root, SETTING_UNANSWERED, DEFAULT_UNANSWERED_MINUTES),
        repeat_s=_minutes(project_root, SETTING_REPEAT, DEFAULT_REPEAT_MINUTES),
        kinds=frozenset(k.strip().lower() for k in raw.split(",") if k.strip()),
    )


def watched(kind: str, cfg: StallConfig) -> bool:
    k = str(kind or "").strip().lower()
    return bool(k) and ("*" in cfg.kinds or k in cfg.kinds or k.endswith("_request"))


def wake_state(conn: sqlite3.Connection, *, session_id: str, actor_id: str, now: float) -> tuple[str, bool]:
    """(phrase, failed) for the recipient's most recent wake on this store;
    ("", False) when it has none (or the wake tables do not exist here)."""
    try:
        row = conn.execute(
            "SELECT o.state, o.last_status, o.attempts, o.delivered_at, o.ticket_consumed_at "
            "FROM mcp_event_outbox o JOIN mcp_event_subscriptions s ON s.id = o.subscription_id "
            "WHERE s.session_id=? AND s.recipient_actor_id=? "
            "ORDER BY o.created_at DESC, o.generation DESC LIMIT 1",
            (session_id, actor_id),
        ).fetchone()
    except sqlite3.Error:
        return "", False
    if row is None:
        return "", False
    state, last_status, attempts, delivered_at, consumed_at = (
        str(row[0] or ""), str(row[1] or ""), int(row[2] or 0), row[3], row[4],
    )
    if state == "dead":
        return f"last wake failed ({last_status or 'gave up'})", True
    if consumed_at is not None:
        return f"last wake resumed {int(max(0.0, now - float(consumed_at)) // 60)} min ago", False
    if delivered_at is not None:
        ago = max(0.0, now - float(delivered_at))
        if ago >= WAKE_RESUME_GRACE_SECONDS:
            return f"last wake sent {int(ago // 60)} min ago, the woken run never resumed", True
        return "last wake sent just now", False
    if attempts and last_status and not last_status.startswith("2"):
        return f"wake failing (attempt {attempts}, last status {last_status})", True
    return "wake pending", False


def _incoming_event(conn: sqlite3.Connection, message_id: str, target: str) -> tuple | None:
    return conn.execute(
        "SELECT delivered_at, received_at FROM xaacp_stream WHERE message_id=? AND reader_actor_id=? "
        "AND event_kind=? ORDER BY seq LIMIT 1",
        (message_id, target, xaacp_stream.EVENT_INCOMING),
    ).fetchone()


def _plan(conn: sqlite3.Connection, row) -> _Plan | None:
    mid, direction, created, acked = str(row[0]), str(row[1] or ""), float(row[7] or 0.0), row[8]
    if acked is not None:
        return _Plan(STAGE_NO_OUTCOME, float(acked), "acked {minutes} min ago, no outcome")
    if direction == _OUT_DIRECTION:
        if str(row[9] or "") == "pending_delivery":
            return _Plan(STAGE_UNDELIVERED, created, "sent {minutes} min ago, not delivered to the recipient's project")
        return _Plan(STAGE_NO_OUTCOME, created, "delivered {minutes} min ago, not acknowledged, no outcome")
    event = _incoming_event(conn, mid, str(row[4] or ""))
    if event is None or event[0] is None:
        return _Plan(STAGE_UNDELIVERED, created, "sent {minutes} min ago, not delivered to the recipient")
    if event[1] is None:
        return _Plan(STAGE_UNDELIVERED, created, "sent {minutes} min ago, handed out but not received")
    return _Plan(STAGE_NO_OUTCOME, float(event[1]), "received {minutes} min ago, not acknowledged, no outcome")


def _candidates(conn: sqlite3.Connection, *, session_id: str, sender_actor_id: str) -> list:
    return conn.execute(
        f"SELECT {_COLUMNS} FROM messages WHERE sender_actor_id=? AND direction IN ('xaacp', ?) "
        "AND COALESCE(NULLIF(decision_status, ''), status, 'pending')='pending' "
        "AND COALESCE(target_actor_id, '') != sender_actor_id "
        "AND COALESCE(NULLIF(source_session_id, ''), session_id)=? ORDER BY created_at LIMIT ?",
        (sender_actor_id, _OUT_DIRECTION, session_id, SCAN_LIMIT),
    ).fetchall()


def _cross_project_copy(row) -> bool:
    src, tgt = str(row[12] or "").strip(), str(row[13] or "").strip()
    return str(row[1] or "") == "xaacp" and bool(src) and bool(tgt) and src != tgt


def notice_id(message_id: str, stage: str, n: int) -> str:
    return f"aios:stall:{message_id}:{stage}:{n}"


def scan(
    conn: sqlite3.Connection,
    *,
    session_id: str,
    sender_actor_id: str,
    cfg: StallConfig,
    now: float,
    write: bool,
) -> tuple[bool, float | None]:
    """Look at the sender's pending watched requests. Returns (a warning is due
    and not yet published, the next moment one falls due). ``write=True``
    publishes every due warning in the caller's transaction; ``write=False``
    is the read-only form the idle probe uses."""
    due_any = False
    nexts: list[float] = []
    for row in _candidates(conn, session_id=session_id, sender_actor_id=sender_actor_id):
        if not watched(str(row[2] or ""), cfg) or _cross_project_copy(row):
            continue
        plan = _plan(conn, row)
        if plan is None:
            continue
        threshold = cfg.undelivered_s if plan.stage == STAGE_UNDELIVERED else cfg.unanswered_s
        if threshold <= 0:
            continue  # this stage is switched off
        wake_text, wake_failed = wake_state(conn, session_id=str(row[10] or ""), actor_id=str(row[4] or ""), now=now)
        if wake_failed:
            threshold = min(threshold, WAKE_FAILED_CAP_SECONDS)
        age = now - plan.basis
        if age < threshold:
            nexts.append(plan.basis + threshold)
            continue
        n = 1 + int((age - threshold) // cfg.repeat_s) if cfg.repeat_s > 0 else 1
        if cfg.repeat_s > 0:
            nexts.append(plan.basis + threshold + n * cfg.repeat_s)
        nid = notice_id(str(row[0]), plan.stage, n)
        if conn.execute("SELECT 1 FROM aios_notices WHERE notice_id=?", (nid,)).fetchone() is not None:
            continue
        due_any = True
        if write:
            _publish(conn, row, plan, nid, age=age, wake_text=wake_text, now=now)
    return due_any, (min(nexts) if nexts else None)


def _publish(conn: sqlite3.Connection, row, plan: _Plan, nid: str, *, age: float, wake_text: str, now: float) -> None:
    mid, kind, subject, target = str(row[0]), str(row[2] or ""), str(row[3] or ""), str(row[4] or "")
    sender, lane = str(row[5] or ""), str(row[6] or "")
    sid = str(row[11] or "") or str(row[10] or "")
    for (older,) in conn.execute(
        "SELECT notice_id FROM aios_notices WHERE subject_ref=? AND source=? AND notice_id != ?",
        (mid, notice_bus.SOURCE_STALL, nid),
    ).fetchall():
        notice_bus.retract(conn, notice_id=str(older), now=now)
    headline = f"🔔 STALLED {kind} {mid} to {target}: " + plan.state_text.format(minutes=int(age // 60))
    if wake_text:
        headline += f"; {wake_text}"
    body = (
        f"Re-send: ai_msg(mode='xaacp_send', session_id='{sid}', target_actor_id='{target}', "
        f"message_kind='{kind}', subject={subject!r}, in_reply_to='{mid}', body='<restate the request>')\n"
        "Or escalate: tell the operator this request is stuck (the recipient may be down)."
    )
    notice_bus.publish(
        conn,
        session_id=sid,
        reader_actor_id=sender,
        lane_id=lane,
        notice_id=nid,
        kind=notice_bus.KIND_MUST_ACT,
        source=notice_bus.SOURCE_STALL,
        headline=headline,
        body=body,
        subject_ref=mid,
        void_rule=(
            xaacp_stream.VOID_SUBJECT_PROGRESSED if plan.stage == STAGE_UNDELIVERED
            else xaacp_stream.VOID_SUBJECT_TERMINAL
        ),
        now=now,
    )
