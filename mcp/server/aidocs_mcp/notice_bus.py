"""THE AIOS NOTICE BUS: system notices ride each actor's ONE ordered XAACP stream.

Operator (2026-11-16): "ai_msg is the notification channel for everything AIOS
needs". A system notice -- a detached run finished (📣), a request the actor
sent has stalled (🔔) -- is ONE event on the reader's stream
(``xaacp_stream.EVENT_SYSTEM``), its text one row of ``aios_notices``. So it
is delivered exactly the way an XAACP message is:

  * a parked ``wait_next`` WAKES on it (the park polls the stream);
  * a tool result carries it IN FULL (the tool-result rail, first-class for
    hosts that cannot hold a background wait_next);
  * either way through the SAME compare-and-set claim, so one notice id is
    published once and held by one path at a time; it stays open (never lost)
    and is handed out again after a claim lapses, until a receipt confirms it
    -- delivery is at-least-once, not exactly-once.

MIGRATION (``notifications.bus``):
  ``off``     nothing is published; the legacy surfaces deliver as before.
  ``shadow``  (default) notices are published AND the legacy surface for that
              source (the 📣 run queue) still renders on tool results -- but it
              claims the bus event before rendering it (``claim_for_legacy``),
              so a notice wait_next already handed out is never shown again,
              and one the tool result showed is never handed out again.
Flipping to a bus-only mode is a later operator decision, not this module's.

Publishing is LOCAL-AUTHORITY ONLY: on a cloud-bound project the stream lives
on the gate, so a run notice is not published here and the legacy queue alone
carries it (named, never silent: ``publish_run_done`` returns "").
"""

from __future__ import annotations

import logging
import sqlite3
import time
from pathlib import Path
from typing import Any

from . import xaacp_stream

logger = logging.getLogger("aidocs.notice_bus")

SETTING_MODE = "notifications.bus"
MODE_OFF = "off"
MODE_SHADOW = "shadow"
MODES = (MODE_OFF, MODE_SHADOW)
DEFAULT_MODE = MODE_SHADOW

#: Where a notice comes from (``aios_notices.source``).
SOURCE_RUN = "run"
SOURCE_STALL = "xaacp_stall"

#: The claim surface of the legacy 📣 renderer (shadow mode).
SURFACE_LEGACY = "legacy_tool_result"

#: Notice kinds, the same closed set notification_injector renders.
KIND_MUST_ACT = "must_act"
KIND_INFRA = "infra"


def bus_mode(project_root: Path) -> str:
    """The configured mode; anything unknown reads as the default."""
    try:
        from .config import get_setting

        value = str(get_setting(SETTING_MODE, project_root=project_root, default=DEFAULT_MODE) or "")
    except Exception:  # noqa: BLE001 -- an unreadable setting is the default, never "off"
        value = DEFAULT_MODE
    value = value.strip().lower()
    return value if value in MODES else DEFAULT_MODE


def publish(
    conn: sqlite3.Connection,
    *,
    session_id: str,
    reader_actor_id: str,
    lane_id: str,
    notice_id: str,
    kind: str,
    source: str,
    headline: str,
    body: str = "",
    subject_ref: str = "",
    void_rule: str = "",
    now: float | None = None,
) -> int | None:
    """Write one notice and its stream event, in the caller's transaction.
    Idempotent per notice id: returns the new event's seq, or None if it
    already existed.

    #1318 I12 OWNER BINDING: a notice id belongs to the (session, reader) its
    row was first written for. A publish for another session or reader is
    REFUSED (None, nothing appended): the stored row's text was never
    published to that reader, so an event pointing it there would deliver
    foreign text. The stored row is never rewritten (its owner keeps it)."""
    at = time.time() if now is None else float(now)
    conn.execute(
        "INSERT OR IGNORE INTO aios_notices (notice_id, session_id, reader_actor_id, kind, source, "
        "headline, body, subject_ref, void_rule, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (notice_id, session_id, reader_actor_id, kind, source, headline, body, subject_ref, void_rule, at),
    )
    owner = conn.execute(
        "SELECT session_id, reader_actor_id FROM aios_notices WHERE notice_id=?", (notice_id,)
    ).fetchone()
    if owner is None or (str(owner[0] or ""), str(owner[1] or "")) != (str(session_id), str(reader_actor_id)):
        logger.warning("notice %s refused: not published to this reader/session (#1318 I12)", notice_id)
        return None
    return xaacp_stream.append(
        conn,
        session_id=session_id,
        reader_actor_id=reader_actor_id,
        message_id=notice_id,
        kind=xaacp_stream.EVENT_SYSTEM,
        lane_id=lane_id,
        now=at,
        origin=xaacp_stream.ORIGIN_SYSTEM,
    )


def retract(conn: sqlite3.Connection, *, notice_id: str, now: float) -> None:
    """The notice is no longer news (its run's output was read): a copy nobody
    was handed yet is superseded, never delivered."""
    xaacp_stream.supersede_undelivered(conn, message_id=notice_id, now=now, kind=xaacp_stream.EVENT_SYSTEM)


def render(entry: dict[str, Any]) -> str:
    """The text an agent sees for a system entry, on any surface."""
    headline = str(entry.get("headline") or "").strip()
    body = str(entry.get("body") or "").strip()
    return f"{headline}\n{body}" if body else headline


# ── the 📣 run-completion notice ───────────────────────────────────────────


def run_notice_id(run_id: str) -> str:
    return f"aios:run:{run_id}"


def _local_store(project_root: Path) -> bool:
    from . import conductor_comms as cc

    try:
        return cc.xaacp_authority_for(project_root) is None
    except Exception:  # noqa: BLE001 -- an unknown authority is not this store
        return False


def publish_run_done(project_root: Path, *, route: dict, record: dict) -> str:
    """Publish a finished detached run to the actor that launched it.

    ``route`` is the launcher's XAACP route, captured at spawn time on the
    request thread (the monitor thread has no caller). Returns the notice id,
    or "" when nothing was published (bus off, no route, not the authority)."""
    sid = str((route or {}).get("session_id") or "").strip()
    actor = str((route or {}).get("actor_id") or "").strip()
    if not sid or not actor or bus_mode(project_root) == MODE_OFF or not _local_store(project_root):
        return ""
    from . import conductor_comms as cc
    from .run_notifications import format_block

    notice_id = run_notice_id(str(record.get("run_id") or ""))
    try:
        with cc._connect(project_root) as conn:
            publish(
                conn,
                session_id=sid,
                reader_actor_id=actor,
                lane_id=str(route.get("lane_id") or ""),
                notice_id=notice_id,
                kind=KIND_INFRA,
                source=SOURCE_RUN,
                headline=format_block([record]),
            )
            conn.commit()
    except Exception:  # noqa: BLE001 -- the legacy queue still carries it
        logger.warning("notice bus: run notice %s not published", notice_id, exc_info=True)
        return ""
    return notice_id


def retract_notices(project_root: Path, notice_ids: list[str]) -> None:
    """Retract several notices on this store (best-effort, never raises)."""
    ids = [n for n in dict.fromkeys(notice_ids) if n]
    if not ids or not _local_store(project_root):
        return
    from . import conductor_comms as cc

    try:
        with cc._connect(project_root) as conn:
            now = time.time()
            for notice_id in ids:
                retract(conn, notice_id=notice_id, now=now)
            conn.commit()
    except Exception:  # noqa: BLE001
        logger.debug("notice bus: retract failed", exc_info=True)


def claim_for_legacy(project_root: Path, notice_id: str) -> tuple[str, tuple]:
    """SHADOW MODE: may the legacy tool-result renderer show this notice?

    Returns ``(verdict, claims)``:
      ``claimed``   render it; ``claims`` confirms it once the result carries it;
      ``closed``    another path already delivered it (or it was retracted):
                    do not render, drop the legacy record;
      ``in_flight`` another surface holds a live claim: do not render now;
      ``absent``    not on the bus (bus off, cloud-bound): render as before.
    """
    if not notice_id or not _local_store(project_root):
        return "absent", ()
    from . import conductor_comms as cc

    try:
        with cc._connect(project_root) as conn:
            out = xaacp_stream.claim_system_notice(conn, notice_id=notice_id, via=SURFACE_LEGACY, now=time.time())
            conn.commit()
    except Exception:  # noqa: BLE001 -- an unreadable bus never hides the notice
        return "absent", ()
    state = str(out.get("state") or "absent")
    if state != "claimed":
        return state, ()
    return "claimed", ((str(out["session_id"]), str(out["reader_actor_id"]), (str(out["claim_id"]),)),)
