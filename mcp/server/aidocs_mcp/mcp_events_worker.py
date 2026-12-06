"""Lane 1 MCP Events: one delivery-worker tick across project stores (#1226).

The gate's loop calls tick() on a timer with the roots it serves. Each project's
wakes live in its own conductor_comms store, so a tick opens every EXISTING store
(it never creates one), sends up to `per_project` due wakes there through
mcp_events_delivery.deliver_due, and moves on. One broken store is logged and
counted, never allowed to stop the others: a wake is a hint, and a failed tick
just leaves the wakes queued for the next one.

The authority recheck is per project and injected (`authorized_for(root)` returns
the predicate deliver_due applies to each subscription). actor_still_attached is
its store-local half: a chat whose XAACP actor is no longer attached is not woken
(deliver_due then revokes the subscription). The principal's project ACL is the
gate's half and is supplied by the gate.
"""

from __future__ import annotations

import logging
import socket
import sqlite3
from collections.abc import Iterable
from pathlib import Path
from typing import Callable

from . import conductor_comms as cc
from . import mcp_events_store as store
from .mcp_events_delivery import Delivery, deliver_due, https_post_pinned
from .mcp_events_secret import Keyring

logger = logging.getLogger("aidocs.mcp_events_worker")

PER_PROJECT_PER_TICK = 20

_COUNTERS = {
    "sent": "sent", "revoked": "revoked", "secret_unavailable": "parked",
    "authority_unknown": "parked", "callback_refused": "refused",
    # #1226: NEVER sent, so never counted as sent. The pause fence holds the wake
    # (r0b2 B6); a client-less binding issues no ticket (r0b2 B5).
    "held_paused": "parked", "binding_inactive": "parked",
    "binding_without_client": "refused",
    # r0b2 B7: the lease was lost before any POST (another worker holds it, or a
    # deactivate killed the claimed event). Nothing was sent here.
    "lease_lost": "lost",
    # r0b2 B8: over MAX_BODY_BYTES, refused locally before post().
    "body_too_large": "refused",
}
#: FAIL-CLOSED (r0b2 B7): an outcome missing from _COUNTERS is never counted as
#: sent. It lands here and is logged as an error, so a new outcome is noticed.
_UNKNOWN_COUNTER = "unknown"


def deliver_pending(
    conn: sqlite3.Connection,
    *,
    keyring: Keyring,
    now: float,
    authorized: Callable[[sqlite3.Row], bool],
    limit: int,
    post=https_post_pinned,
    resolve=socket.getaddrinfo,
    budget=None,
) -> list[Delivery]:
    """Up to `limit` delivery attempts in one store, stopping when nothing is due."""
    out: list[Delivery] = []
    while len(out) < limit:
        # A wake whose recipient already has every message (it picked them up
        # on a tool result, mid-work) is skipped, never sent (operator
        # 2026-11-16: no wake for an entry already delivered by piggy-back).
        done = deliver_due(
            conn, keyring=keyring, now=now, authorized=authorized, post=post, resolve=resolve, budget=budget,
            is_stale=cc.xaacp_wake_is_stale(conn),
        )
        if done is None:
            break
        out.append(done)
    return out


def actor_still_attached(project_root: Path) -> Callable[[sqlite3.Row], bool]:
    """The store-local authority half: is the subscription's XAACP actor still
    attached in its session?"""

    def check(sub) -> bool:
        return bool(
            cc._xaacp_actor_attached(project_root, str(sub["recipient_actor_id"]), str(sub["session_id"]))
        )

    return check


#: The notice-bus seam (2026-11-16): one dict per notice -- notice_id, kind, text
#: (starts with the bell), event_id, session_id, recipient_actor_id, binding_id,
#: messages, sent_at, attempts, http_status, last_error, and the project root.
#: RETURNING normally is the sink's success ack: only then is the notice marked
#: done. Raising leaves it pending and it is redelivered next tick (at least once:
#: a sink should dedupe on notice_id). The notice-bus branch adopts this signature.
NoticeSink = Callable[[dict], None]


def _backstop(conn: sqlite3.Connection, *, now: float, after_seconds: float) -> int:
    try:
        n = store.rewake_unclaimed(conn, now=now, after_seconds=after_seconds)
        conn.commit()
    except sqlite3.Error:
        conn.rollback()
        logger.warning("MCP Events backstop failed (no rewake this tick)", exc_info=True)
        return 0
    if n:
        logger.warning(
            "MCP Events backstop: %d message(s) still unclaimed after an ACCEPTED wake get one more wake", n
        )
    return n


class NoticesUnavailable(Exception):
    """The notice outbox could not be staged or read: the answer is UNKNOWN, never
    "nothing pending" (Argus on a045baaf1). The tick counts the project as failed
    and reports notices_degraded; the pending rows themselves are untouched."""


def _notices(
    conn: sqlite3.Connection, *, now: float, after_seconds: float, sink: NoticeSink | None, root: Path
) -> tuple[int, int, int]:
    """Stage new unredeemed-wake notices durably, then hand every PENDING valid one to
    the sink; ack each only on the sink's success, record each failure (Argus BLOCK
    B). A row whose payload is not a valid notice is flagged (audited once), kept
    pending, and never handed out or acked. Returns (delivered now, still pending,
    invalid). No sink: nothing is consumed. Raises NoticesUnavailable when the
    outbox cannot be staged or read."""
    try:
        staged = store.stage_unredeemed_wake_notices(conn, now=now, after_seconds=after_seconds)
        conn.commit()
    except sqlite3.Error as exc:
        conn.rollback()
        raise NoticesUnavailable(f"stage: {type(exc).__name__}: {exc}") from exc
    try:
        pending = store.pending_wake_notices(conn)
    except sqlite3.Error as exc:
        raise NoticesUnavailable(f"read: {type(exc).__name__}: {exc}") from exc
    if staged:
        logger.warning("MCP Events: %d new unredeemed-wake notice(s) staged in %s", staged, root)
    invalid = [n for n in pending if n.get("invalid")]
    for notice in invalid:
        if store.flag_invalid_wake_notice(conn, notice["notice_id"], now=now):
            logger.error(
                "MCP Events notice %s has an invalid payload: kept pending, never acked or handed out",
                notice["notice_id"],
            )
        conn.commit()
    valid = [n for n in pending if not n.get("invalid")]
    if sink is None:
        return 0, len(pending), len(invalid)
    delivered = 0
    for notice in valid:
        try:
            sink({**notice, "project_root": str(root)})
        except Exception as exc:  # noqa: BLE001 - a notice sink never stops a tick
            logger.warning("MCP Events notice sink failed for %s (kept pending)", notice["notice_id"], exc_info=True)
            store.fail_wake_notice(conn, notice["notice_id"], error=f"{type(exc).__name__}: {exc}", now=now)
            conn.commit()
            continue
        if store.ack_wake_notice(conn, notice["notice_id"], now=now):
            delivered += 1
        conn.commit()
    return delivered, len(pending) - delivered, len(invalid)


def tick(
    project_roots: Iterable[Path],
    *,
    keyring: Keyring,
    now: float,
    authorized_for: Callable[[Path], Callable[[sqlite3.Row], bool]],
    post=https_post_pinned,
    resolve=socket.getaddrinfo,
    per_project: int = PER_PROJECT_PER_TICK,
    budget=None,
    rewake_after_seconds: float | None = None,
    unredeemed_after_seconds: float | None = None,
    notice_sink: NoticeSink | None = None,
) -> dict:
    """One pass over `project_roots`; returns counts (sent/revoked/parked/refused/
    lost/unknown, projects visited, failed_projects, rewoken, notices delivered,
    notices_pending, notices_invalid, notices_degraded). Only a real POST counts as
    sent; an unmapped outcome counts as unknown and is logged as an error. `budget`
    is the gate's global ledger, shared by every project of the pass (and by
    concurrent passes).

    2026-11-16 (Argus: 4 of 6 wakes accepted by ChatGPT, never redeemed): before
    delivering, the BACKSTOP queues ONE more wake for every message still
    unclaimed `rewake_after_seconds` after ChatGPT ACCEPTED its wake; after
    delivering, every wake accepted but unredeemed for `unredeemed_after_seconds`
    is staged as ONE durable notice and handed to `notice_sink`, done only when the
    sink returns (no sink: it stays pending and counted in notices_pending). When a
    project's notice outbox cannot be staged or read, the project counts as failed,
    notices_degraded is True and notices_pending is None (unknown, never 0)."""
    rewake_after = (
        float(rewake_after_seconds) if rewake_after_seconds is not None
        else store.seconds_setting(store.ENV_REWAKE_SECONDS, store.REWAKE_SECONDS)
    )
    unredeemed_after = (
        float(unredeemed_after_seconds) if unredeemed_after_seconds is not None
        else store.seconds_setting(store.ENV_UNREDEEMED_NOTICE_SECONDS, store.UNREDEEMED_NOTICE_SECONDS)
    )
    report: dict = {
        "projects": 0, "sent": 0, "revoked": 0, "parked": 0, "refused": 0, "lost": 0,
        _UNKNOWN_COUNTER: 0, "failed_projects": 0, "rewoken": 0, "notices": 0, "notices_pending": 0,
        "notices_invalid": 0, "notices_degraded": False,
    }
    for root in project_roots:
        root = Path(root)
        if not cc._db_path(root).exists():
            continue
        report["projects"] += 1
        try:
            conn = cc._connect(root)
        except Exception:  # noqa: BLE001 - one project never stops the tick
            logger.warning("MCP Events tick: cannot open the store of %s", root, exc_info=True)
            report["failed_projects"] += 1
            continue
        try:
            report["rewoken"] += _backstop(conn, now=now, after_seconds=rewake_after)
            for done in deliver_pending(
                conn, keyring=keyring, now=now, authorized=authorized_for(root),
                limit=per_project, post=post, resolve=resolve, budget=budget,
            ):
                counter = _COUNTERS.get(done.outcome)
                if counter is None:
                    logger.error(
                        "MCP Events tick: unmapped delivery outcome %r for %s (counted as unknown, never sent)",
                        done.outcome, done.event_id,
                    )
                    counter = _UNKNOWN_COUNTER
                report[counter] += 1
            try:
                delivered, still_pending, invalid = _notices(
                    conn, now=now, after_seconds=unredeemed_after, sink=notice_sink, root=root
                )
            except NoticesUnavailable as exc:
                logger.error("MCP Events notice outbox UNAVAILABLE for %s (%s): reported degraded", root, exc)
                report["failed_projects"] += 1
                report["notices_degraded"] = True
                report["notices_pending"] = None
            else:
                report["notices"] += delivered
                report["notices_invalid"] += invalid
                if report["notices_pending"] is not None:
                    report["notices_pending"] += still_pending
        except Exception:  # noqa: BLE001 - one project never stops the tick
            logger.warning("MCP Events tick failed for %s", root, exc_info=True)
            report["failed_projects"] += 1
        finally:
            conn.close()
    return report
