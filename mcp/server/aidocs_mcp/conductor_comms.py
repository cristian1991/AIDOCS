"""Conductor communication — SQLite-backed message queue between agents, conductors, and operators.

Three communication patterns (agent-callable tool in parentheses):
1. Agent → Conductor/Operator: agent asks a question, waits for answer (ai_qa action='ask')
2. Conductor/Operator → Agent: push guidance, agent sees it on next tool call (ai_guidance)
3. Lane control: pause/resume/expand scope (ai_lane)

SQLite is the transfer medium. Dashboard is the operator UI. Hooks inject messages into agent context.
"""

from __future__ import annotations

import contextlib
import contextvars
import json
import os
import logging
import re
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from uuid import uuid4

# #755: canonical connect — WAL, synchronous=NORMAL, busy_timeout and
# foreign_keys=ON, none of which raw sqlite3.connect() applies. This
# schema declares no FOREIGN KEYs, so enabling enforcement is inert here.
# row_factory stays ROW (the helper's default): this store read by name
# already, so the hand-set line it replaces is redundant.
from ._sqlite_connect import connect as _canonical_connect

# How far one proof of a LIVE park reaches (receive_lease_store; imports only
# the sqlite helper, so no cycle).
from .receive_lease_store import PARK_HEARTBEAT_TTL_SECONDS as XAACP_PARK_LEASE_TTL_SECONDS

logger = logging.getLogger("aidocs.conductor_comms")
# ONE LIVENESS CHECK, OWNED BY THE LEASE. Imported rather than re-implemented:
# `_window_process_is_alive` is the single place that checks BOTH HALVES of a
# window key -- pid AND creation filetime -- and it carries a documented
# Windows scar (2026-05-13: `os.kill(pid, 0)` there can leave a handle in a
# state that crashes the enclosing process's next stdio read, so it uses
# OpenProcess + GetExitCodeProcess). A private copy here would be a second
# chance to drop the creation-time half, which is the recycled-pid one-way
# door (#880 item 1), and a second chance to get the scar wrong.
from .window_binding_store import _window_process_is_alive as _seat_window_is_alive

logger = logging.getLogger("aidocs.conductor_comms")

_THINK_MODES = {"off", "low", "medium", "high"}
_TASK_DEFAULT_THINK_MODE = {
    "implement": "low",
    "refactor": "medium",
    "design": "high",
    "test": "low",
    "docs": "low",
    "research": "medium",
    "debug": "medium",
    "review": "high",
    "deploy": "medium",
}
_REASONING_VARIANT_SUFFIXES = (":fast", ":thinking", ":reasoning", ":deep")
_CAPABILITY_CACHE: dict[tuple[str, str, str], dict[str, object]] = {}
_FALLBACK_LOG_CACHE: set[tuple[str, str, str, str, str]] = set()


def _db_path(project_root: Path) -> Path:
    return project_root / ".MEMORY" / ".index" / "conductor_comms.sqlite3"


# Schema + legacy migrations run ONCE per process per database INCARNATION
# (r0b2 d0f57457-223 / cc982a11-517; b9c7ed4f-bd6 item 2): measured, every
# wait_next poll re-ran ~40 DDL/PRAGMA statements and the legacy
# `direction='cerberus'` UPDATE - a WRITE transaction per connection open - so
# 100 idle waiters fought for the SQLite write lock and lost parks to
# "database is locked". The memo key is a random incarnation id stored IN the
# database (comms_meta), not file metadata: st_ctime changes on Linux with
# writes and checkpoints, which would re-run the DDL; a recreated database
# gets a new id and its schema again. First-time setup is serialised across
# threads (_SCHEMA_INIT_LOCK, double-checked) and across processes (one
# BEGIN IMMEDIATE transaction around the DDL and migrations).
_SCHEMA_READY: set[tuple[str, str]] = set()
_SCHEMA_INIT_LOCK = threading.RLock()


def _comms_incarnation(conn: sqlite3.Connection) -> str | None:
    try:
        row = conn.execute("SELECT value FROM comms_meta WHERE key = 'incarnation'").fetchone()
    except sqlite3.Error:
        return None  # no such table yet: a fresh (or pre-incarnation) database
    return str(row[0]) if row else None


def _connect(project_root: Path) -> sqlite3.Connection:
    path = _db_path(project_root)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = _canonical_connect(str(path), timeout=5)
    try:
        current = _comms_incarnation(conn)
        if current is not None and (str(path), current) in _SCHEMA_READY:
            return conn
        with _SCHEMA_INIT_LOCK:
            current = _comms_incarnation(conn)
            if current is None or (str(path), current) not in _SCHEMA_READY:
                _init_schema(conn)
                committed = _comms_incarnation(conn)
                if committed is None:  # never memoise an unverified setup
                    raise sqlite3.OperationalError("conductor_comms schema setup left no incarnation")
                _SCHEMA_READY.add((str(path), committed))
        return conn
    except BaseException:
        # r0b2 95875695-1fa: a failed setup must not leak a live connection
        # (or the write transaction _init_schema already rolled back).
        conn.close()
        raise


#: How long a first open keeps retrying a contended WAL switch before going on
#: without it (a later open establishes it).
_WAL_SWITCH_BUDGET_SECONDS = 2.0


def _ensure_wal(conn: sqlite3.Connection) -> None:
    """Put the file in WAL mode without ever failing the open over it.

    The switch needs every other connection out of the file for a moment, and
    SQLite answers a contended switch at once with "database is locked" (no busy
    wait), so concurrent first opens of a fresh store used to fail here. The
    shared connect (_sqlite_connect.apply_pragmas) already treats this pragma as
    performance-class; this matches it: an already-WAL file is left alone, a
    contended switch is retried with a bounded backoff, and if it is still
    contended the setup goes on and a later open switches it. Any other error is
    raised as before."""
    if str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower() == "wal":
        return
    deadline = time.monotonic() + _WAL_SWITCH_BUDGET_SECONDS
    delay = 0.005
    while True:
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            return
        except sqlite3.OperationalError as exc:
            if "locked" not in str(exc).lower() and "busy" not in str(exc).lower():
                raise
            if time.monotonic() + delay > deadline:
                logger.warning("conductor_comms: journal_mode=WAL still contended; opening without it this time")
                return
        time.sleep(delay)
        delay = min(delay * 2, 0.1)


def _init_schema(conn: sqlite3.Connection) -> None:
    """The one-time schema + migration pass for this database incarnation, in
    ONE IMMEDIATE transaction (another process's first open waits for it).
    FAILURE-ATOMIC (r0b2 95875695-1fa): any error inside rolls the whole
    transaction back before it propagates, so a failed migration never holds
    the write lock it took; the next connection retries from scratch."""
    _ensure_wal(conn)  # cannot run inside a transaction
    conn.execute("BEGIN IMMEDIATE")
    try:
        _schema_and_migrations(conn)
        conn.commit()
    except BaseException:
        try:
            conn.rollback()
        except sqlite3.Error:
            pass
        raise


def _schema_and_migrations(conn: sqlite3.Connection) -> None:
    """Every DDL statement and legacy migration of the store, plus the
    incarnation id. Runs inside _init_schema's transaction; never commits."""
    conn.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id TEXT PRIMARY KEY,
            lane_id TEXT NOT NULL,
            session_id TEXT NOT NULL DEFAULT '',
            direction TEXT NOT NULL,
            category TEXT NOT NULL DEFAULT 'general',
            content TEXT NOT NULL,
            response TEXT,
            status TEXT NOT NULL DEFAULT 'pending',
            created_at REAL NOT NULL,
            answered_at REAL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS lane_control (
            lane_id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL DEFAULT '',
            state TEXT NOT NULL DEFAULT 'active',
            reason TEXT,
            updated_at REAL NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS lane_scopes (
            lane_id TEXT NOT NULL,
            session_id TEXT NOT NULL DEFAULT '',
            file_path TEXT NOT NULL,
            PRIMARY KEY (lane_id, session_id, file_path)
        )
    """)
    existing_cols = {
        row[1] for row in conn.execute("PRAGMA table_info(messages)").fetchall()
    }
    additive_columns = {
        "from_role": "TEXT NOT NULL DEFAULT ''",
        "to_roles_json": "TEXT NOT NULL DEFAULT '[]'",
        "thread_id": "TEXT NOT NULL DEFAULT ''",
        "protocol": "TEXT NOT NULL DEFAULT ''",
        "message_kind": "TEXT NOT NULL DEFAULT ''",
        "sender_actor_id": "TEXT NOT NULL DEFAULT ''",
        "target_actor_id": "TEXT NOT NULL DEFAULT ''",
        "correlation_id": "TEXT NOT NULL DEFAULT ''",
        "reply_to_id": "TEXT NOT NULL DEFAULT ''",
        "decision_status": "TEXT NOT NULL DEFAULT ''",
        # DRT-12 — RECEIPT IS NOT OUTCOME. `decision_status` holds a TERMINAL
        # fact, so before these three columns existed the protocol had no way to
        # say "I have this and I own the answer" without ALSO saying the work had
        # concluded. ACK lives in its own columns precisely so it can never be
        # mistaken for a decision: nothing reads them as a status, and a terminal
        # decision lands on the same row afterwards without touching them.
        #
        # `acked_at IS NULL` IS THE ONE TEST FOR "not yet acked" (there is no
        # sentinel 0.0 to disagree with), which is what makes the fire-once
        # UPDATE guard below a single statement instead of a read-then-write.
        "acked_at": "REAL",
        "acked_by": "TEXT NOT NULL DEFAULT ''",
        "ack_body": "TEXT NOT NULL DEFAULT ''",
        "metadata_json": "TEXT NOT NULL DEFAULT '{}'",
        "wake_requested": "INTEGER NOT NULL DEFAULT 0",
        "expires_at": "REAL",
        # 8d84fdea-4e9 phase 1: the SOURCE address of an XAACP message.
        # `session_id` is the TARGET session (the mailbox the row belongs to);
        # this is the session the sender was bound to when it sent. Empty means
        # "same as session_id" so every row written before this column existed
        # reads as a same-session message, which is what it was. Server-set
        # from the derived caller route -- never a caller value.
        "source_session_id": "TEXT NOT NULL DEFAULT ''",
        # 8d84 phase 2B: the canonical ProjectBinding.project_id of each end,
        # from project_binding_resolver -- the ONE identity authority. '' means
        # UNRESOLVED (e.g. a local project nothing has linked), never "same".
        # Never a root path, repo key, slug, URL or hash. Server-derived.
        "source_project_id": "TEXT NOT NULL DEFAULT ''",
        "target_project_id": "TEXT NOT NULL DEFAULT ''",
        # 8d84 phase 3: delivery state of a SOURCE-side receipt row
        # (direction='xaacp_out'): pending_delivery | delivered | failed. ''
        # on every ordinary row. See _XAACP_OUT_DIRECTION.
        "delivery": "TEXT NOT NULL DEFAULT ''",
        # 8d84 phase 3: canonical digest of the caller-controlled EFFECT of a
        # cross-project message (kind, body, reply-to, metadata, wake, TTL),
        # carried on the source receipt AND the target row so reconciliation
        # proves the SAME message arrived, not merely the same id. '' on
        # every non-cross-project row. See _xaacp_effect_digest.
        "effect_digest": "TEXT NOT NULL DEFAULT ''",
        # The message's SUBJECT (operator: "a title aka subject ... enforce
        # schema"). '' on every row written before subjects existed; those
        # read back with a derived subject and are never rewritten.
        "subject": "TEXT NOT NULL DEFAULT ''",
        # Why a SOURCE receipt was settled `failed` (e.g. the target store's
        # refusal reason, nickname_holder_changed); '' on every other row.
        "delivery_reason": "TEXT NOT NULL DEFAULT ''",
    }
    for column, ddl in additive_columns.items():
        if column not in existing_cols:
            conn.execute(f"ALTER TABLE messages ADD COLUMN {column} {ddl}")
    # The bounded subject list's "what I sent" keyset (r0b2 P1-1).
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_messages_sender_time ON messages (sender_actor_id, created_at, id)"
    )
    # 8d84 phase 3 (r0b2 644959cc-d65 Q2): a decision / ack / expiry on a
    # cross-project message must reach the sender's receipt in ANOTHER store.
    # Two stores cannot share a transaction, so the OBLIGATION is written here,
    # in the same transaction as the decision, and discharged afterwards --
    # retried until it lands, idempotent on (message_id, kind). A best-effort
    # append after committing the decision would lose it on any failure between
    # the two commits.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS xaacp_projection_outbox (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message_id TEXT NOT NULL,
            kind TEXT NOT NULL,
            source_project_id TEXT NOT NULL,
            state TEXT NOT NULL,
            body TEXT NOT NULL DEFAULT '',
            actor_id TEXT NOT NULL DEFAULT '',
            at REAL NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            attempts INTEGER NOT NULL DEFAULT 0,
            last_error TEXT NOT NULL DEFAULT '',
            UNIQUE (message_id, kind)
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS msg_role_map (
            host_session_id TEXT PRIMARY KEY,
            role TEXT NOT NULL,
            actor_id TEXT NOT NULL DEFAULT '',
            session_id TEXT NOT NULL DEFAULT '',
            host_kind TEXT NOT NULL DEFAULT '',
            updated_at REAL NOT NULL DEFAULT 0
        )
    """)
    role_map_cols = {
        row[1] for row in conn.execute("PRAGMA table_info(msg_role_map)").fetchall()
    }
    for column, ddl in {
        "actor_id": "TEXT NOT NULL DEFAULT ''",
        "session_id": "TEXT NOT NULL DEFAULT ''",
        "host_kind": "TEXT NOT NULL DEFAULT ''",
        "updated_at": "REAL NOT NULL DEFAULT 0",
        # WHERE THIS SEAT CAME FROM. The project rule is that every value names
        # its origin, so a later reader never has to say "we cannot tell from
        # where". Measured 2026-08-24: four rows with a blank scope and
        # updated_at=0.0, and the only way to attribute them to the legacy
        # migration below was to reason about that zero.
        "source": "TEXT NOT NULL DEFAULT ''",
    }.items():
        if column not in role_map_cols:
            conn.execute(f"ALTER TABLE msg_role_map ADD COLUMN {column} {ddl}")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS xaacp_actors (
            actor_id TEXT PRIMARY KEY,
            host_session_id TEXT NOT NULL,
            host_kind TEXT NOT NULL DEFAULT '',
            session_id TEXT NOT NULL,
            actor_kind TEXT NOT NULL DEFAULT 'agent',
            role TEXT NOT NULL DEFAULT '',
            source TEXT NOT NULL DEFAULT '',
            last_seen_boot_token TEXT NOT NULL DEFAULT '',
            updated_at REAL NOT NULL
        )
    """)
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_xaacp_actors_session "
        "ON xaacp_actors (session_id, actor_kind, updated_at)"
    )
    xaacp_actor_cols = {
        row[1] for row in conn.execute("PRAGMA table_info(xaacp_actors)").fetchall()
    }
    if "role" not in xaacp_actor_cols:
        conn.execute("ALTER TABLE xaacp_actors ADD COLUMN role TEXT NOT NULL DEFAULT ''")
    if "last_seen_boot_token" not in xaacp_actor_cols:
        conn.execute(
            "ALTER TABLE xaacp_actors "
            "ADD COLUMN last_seen_boot_token TEXT NOT NULL DEFAULT ''"
        )
    # #1007: ONE registry, extended — never a parallel one. An actor row names
    # (aidocs_actor_id == actor_id, actor_kind conductor|subagent|lane_worker,
    # host_session_id, host_agent_id, worker_id, lane_id, session_id).
    # host_agent_id is the HOST-issued per-subagent id (CC `agent_id`), stored
    # under this name and never as bare `agent_id`, so a reader can never
    # mistake it for our own actor address.
    for column, ddl in {
        "host_agent_id": "TEXT NOT NULL DEFAULT ''",
        "worker_id": "TEXT NOT NULL DEFAULT ''",
        "lane_id": "TEXT NOT NULL DEFAULT ''",
    }.items():
        if column not in xaacp_actor_cols:
            conn.execute(f"ALTER TABLE xaacp_actors ADD COLUMN {column} {ddl}")
    # #1007 transport channel: a one-shot CALL CLAIM written by the in-subagent
    # PreToolUse hook (which holds CC's agent_id) and TAKEN by the daemon when
    # the matching MCP request arrives. See xaacp_record_call_claim.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS xaacp_call_claims (
            claim_id TEXT PRIMARY KEY,
            host_session_id TEXT NOT NULL,
            tool_name TEXT NOT NULL,
            args_hash TEXT NOT NULL,
            host_agent_id TEXT NOT NULL,
            created_at REAL NOT NULL
        )
    """)
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_xaacp_call_claims_key "
        "ON xaacp_call_claims (host_session_id, tool_name, args_hash, created_at)"
    )
    # #1015 CLAIM CHANNEL WATERMARK. Claim rows expire (TTL); the PROOF that a
    # conversation's PreToolUse hook reaches this daemon must not, because that
    # proof is the only thing that tells "a host which never claims" (lane
    # workers, the Outer Gate, any non-Claude-Code surface -- unaffected) from
    # "a call this conversation's gate never saw" (fail closed). Sticky for the
    # life of the host session on purpose: an expiring watermark would re-open
    # the hole after an idle window.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS xaacp_claim_channel (
            host_session_id TEXT PRIMARY KEY,
            first_seen_at REAL NOT NULL,
            last_seen_at REAL NOT NULL
        )
    """)
    conn.execute(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_xaacp_actors_one_seat "
        "ON xaacp_actors (session_id, role) WHERE role != ''"
    )
    conn.execute("""
        CREATE TABLE IF NOT EXISTS msg_reads (
            message_id TEXT NOT NULL,
            role TEXT NOT NULL,
            read_at REAL NOT NULL,
            PRIMARY KEY (message_id, role)
        )
    """)
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_messages_xaacp_route "
        "ON messages (direction, session_id, target_actor_id, lane_id, status, created_at)"
    )
    legacy_role_map = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' "
        "AND name='cerberus_role_map'"
    ).fetchone()
    if legacy_role_map is not None:
        # AN UNSCOPED SEAT, NAMED AS SUCH. `cerberus_role_map` predates the
        # session scope and carries only (host_session_id, role), so this
        # migration CANNOT produce a scoped row -- and it must not invent one.
        # What it can do is say where the row came from, so an unscoped
        # conductor row found years later is explainable rather than a
        # mystery. `seat_scope_matches` is what makes the blank scope safe:
        # such a row is a conductor of NO session, never of every session.
        conn.execute(
            "INSERT OR IGNORE INTO msg_role_map "
            "(host_session_id, role, source) "
            "SELECT host_session_id, role, ? FROM cerberus_role_map",
            (MSG_SEAT_SOURCE_LEGACY,),
        )
        conn.execute("DROP TABLE cerberus_role_map")
    legacy_reads = conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' "
        "AND name='cerberus_reads'"
    ).fetchone()
    if legacy_reads is not None:
        conn.execute(
            "INSERT OR IGNORE INTO msg_reads (message_id, role, read_at) "
            "SELECT message_id, role, read_at FROM cerberus_reads"
        )
        conn.execute("DROP TABLE cerberus_reads")
    conn.execute("UPDATE messages SET direction = 'msg' WHERE direction = 'cerberus'")
    # #1061: THE ONE ORDERED ACTOR-MESSAGE STREAM lives beside `messages`, in
    # the same store and transaction; its first open migrates every pre-stream
    # XAACP row into it (empire XVIII -- nothing orphaned).
    from .xaacp_stream import ensure_schema as _ensure_stream_schema

    _ensure_stream_schema(conn)
    # XAACP ranks (operator-assigned, with history) and nicknames (self-set):
    # labels on an actor, never a permission. Additive tables in this store.
    from .xaacp_ranks import ensure_schema as _ensure_rank_schema

    _ensure_rank_schema(conn)
    # #1226 Lane 1: MCP Events wake bindings, subscriptions and outbox live beside
    # `messages`, so a wake is recorded in the same transaction as its message. The
    # wake is OPTIONAL (r0b1 74ca81ac-796): a failure to import or create it rolls
    # back only its own savepoint and is logged; the message store still opens.
    try:
        conn.execute("SAVEPOINT wake_schema")
    except sqlite3.Error:
        logger.warning("conductor_comms: no savepoint for the MCP Events wake schema; wake disabled")
    else:
        try:
            from .mcp_events_store import ensure_schema as _ensure_wake_schema

            _ensure_wake_schema(conn)
            conn.execute("RELEASE wake_schema")
        except Exception as exc:  # noqa: BLE001 - an optional feature never blocks the store
            try:
                conn.execute("ROLLBACK TO wake_schema")
                conn.execute("RELEASE wake_schema")
            except sqlite3.Error:
                pass
            logger.warning("conductor_comms: MCP Events wake schema unavailable (%s); wake disabled", type(exc).__name__)
    # The incarnation id the per-process memo is keyed by (see _connect).
    conn.execute("CREATE TABLE IF NOT EXISTS comms_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    conn.execute(
        "INSERT OR IGNORE INTO comms_meta (key, value) VALUES ('incarnation', ?)", (uuid4().hex,),
    )



def register_lane_scope(
    project_root: Path,
    lane_id: str,
    files: list[str],
    *,
    session_id: str = "",
) -> None:
    """Register a lane's file scope. Called when conductor dispatches a lane."""
    normalized = [f.replace("\\", "/").strip() for f in files if f.strip()]
    with _connect(project_root) as conn:
        # Clear old scope for this lane
        conn.execute(
            "DELETE FROM lane_scopes WHERE lane_id = ? AND session_id = ?",
            (lane_id, session_id),
        )
        for f in normalized:
            conn.execute(
                "INSERT OR IGNORE INTO lane_scopes (lane_id, session_id, file_path) VALUES (?, ?, ?)",
                (lane_id, session_id, f),
            )
        conn.commit()


def get_lane_scope(project_root: Path, lane_id: str, session_id: str = "") -> list[str]:
    """Get a lane's registered file scope."""
    with _connect(project_root) as conn:
        rows = conn.execute(
            "SELECT file_path FROM lane_scopes WHERE lane_id = ? AND session_id = ?",
            (lane_id, session_id),
        ).fetchall()
    return [r["file_path"] for r in rows]


def check_scope_conflict(
    project_root: Path,
    lane_id: str,
    file_path: str,
    session_id: str = "",
) -> str | None:
    """Check if any OTHER lane has this file in scope. Returns conflicting lane_id or None."""
    normalized = file_path.replace("\\", "/").strip()
    with _connect(project_root) as conn:
        row = conn.execute(
            "SELECT lane_id FROM lane_scopes WHERE file_path = ? AND session_id = ? AND lane_id != ?",
            (normalized, session_id, lane_id),
        ).fetchone()
    return row["lane_id"] if row else None


# ── Agent → Conductor/Operator ──


def agent_ask(
    project_root: Path,
    lane_id: str,
    question: str,
    *,
    category: str = "question",
    session_id: str = "",
    wait: bool = False,
    timeout: float = 120.0,
    poll_interval: float = 2.0,
) -> dict:
    """Agent submits a question. If wait=True, polls until answered or timeout."""
    msg_id = str(uuid4())[:12]
    with _connect(project_root) as conn:
        conn.execute(
            "INSERT INTO messages (id, lane_id, session_id, direction, category, content, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                msg_id,
                lane_id,
                session_id,
                "agent_to_conductor",
                category,
                question,
                "pending",
                time.time(),
            ),
        )
        conn.commit()

    if not wait:
        return {
            "id": msg_id,
            "status": "pending",
            "message": "Question submitted to conductor. Continue with other work — the answer will appear as a conductor message on your next tool call once answered.",
        }

    # Poll for answer
    deadline = time.time() + timeout
    while time.time() < deadline:
        with _connect(project_root) as conn:
            row = conn.execute("SELECT * FROM messages WHERE id = ?", (msg_id,)).fetchone()
            if row and row["status"] == "answered":
                return {"id": msg_id, "status": "answered", "response": row["response"]}
        time.sleep(poll_interval)

    return {
        "id": msg_id,
        "status": "timeout",
        "message": f"No response within {timeout}s. Continue with your best judgment.",
    }


def check_response(project_root: Path, message_id: str) -> dict:
    """Check if a previously submitted question has been answered."""
    with _connect(project_root) as conn:
        row = conn.execute("SELECT * FROM messages WHERE id = ?", (message_id,)).fetchone()
        if not row:
            return {"id": message_id, "status": "not_found"}
        if row["status"] == "answered":
            return {"id": message_id, "status": "answered", "response": row["response"]}
        return {"id": message_id, "status": row["status"]}


# ── Conductor/Operator → Agent ──


def send_guidance(
    project_root: Path,
    lane_id: str,
    message: str,
    *,
    session_id: str = "",
) -> dict:
    """Conductor/operator sends guidance to a lane agent. Agent sees it on next tool call."""
    msg_id = str(uuid4())[:12]
    with _connect(project_root) as conn:
        conn.execute(
            "INSERT INTO messages (id, lane_id, session_id, direction, category, content, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                msg_id,
                lane_id,
                session_id,
                "conductor_to_agent",
                "guidance",
                message,
                "pending",
                time.time(),
            ),
        )
        conn.commit()
    return {"id": msg_id, "sent": True}


def answer_question(project_root: Path, message_id: str, response: str) -> dict:
    """Conductor/operator answers an agent's question.

    Also creates a conductor→agent guidance message so the answer
    is automatically injected into the agent's next tool call via hook.
    """
    with _connect(project_root) as conn:
        # Get the original question's lane_id and session_id
        original = conn.execute(
            "SELECT lane_id, session_id FROM messages WHERE id = ?",
            (message_id,),
        ).fetchone()
        if not original:
            return {"answered": False, "reason": "Message not found"}

        cursor = conn.execute(
            "UPDATE messages SET response = ?, status = 'answered', answered_at = ? WHERE id = ? AND status = 'pending'",
            (response, time.time(), message_id),
        )
        conn.commit()
        if cursor.rowcount == 0:
            return {"answered": False, "reason": "Already answered"}

        # Auto-create a guidance message so agent sees the answer on next tool call
        reply_id = str(uuid4())[:12]
        conn.execute(
            "INSERT INTO messages (id, lane_id, session_id, direction, category, content, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                reply_id,
                original["lane_id"],
                original["session_id"],
                "conductor_to_agent",
                "answer",
                f"Re: your question — {response}",
                "pending",
                time.time(),
            ),
        )
        conn.commit()

        return {"answered": True, "id": message_id, "reply_id": reply_id}


def get_pending_for_agent(project_root: Path, lane_id: str) -> list[dict]:
    """Get unread conductor→agent messages for a lane. Marks them as read."""
    with _connect(project_root) as conn:
        rows = conn.execute(
            "SELECT * FROM messages WHERE lane_id = ? AND direction = 'conductor_to_agent' AND status = 'pending' ORDER BY created_at",
            (lane_id,),
        ).fetchall()
        if rows:
            ids = [row["id"] for row in rows]
            conn.execute(
                f"UPDATE messages SET status = 'read' WHERE id IN ({','.join('?' * len(ids))})",
                ids,
            )
            conn.commit()
        return [
            {"id": row["id"], "category": row["category"], "content": row["content"]}
            for row in rows
        ]


def get_pending_questions(project_root: Path, session_id: str = "") -> list[dict]:
    """Get all pending agent→conductor questions (for dashboard display)."""
    with _connect(project_root) as conn:
        if session_id:
            rows = conn.execute(
                "SELECT * FROM messages WHERE direction = 'agent_to_conductor' AND status = 'pending' AND session_id = ? ORDER BY created_at",
                (session_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM messages WHERE direction = 'agent_to_conductor' AND status = 'pending' ORDER BY created_at",
            ).fetchall()
        return [
            {
                "id": row["id"],
                "lane_id": row["lane_id"],
                "category": row["category"],
                "content": row["content"],
                "created_at": row["created_at"],
            }
            for row in rows
        ]


# ── Lane Control ──


def set_lane_state(
    project_root: Path,
    lane_id: str,
    state: str,
    *,
    reason: str = "",
    session_id: str = "",
) -> dict:
    """Set lane state: active, paused, canceled."""
    with _connect(project_root) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO lane_control (lane_id, session_id, state, reason, updated_at) VALUES (?, ?, ?, ?, ?)",
            (lane_id, session_id, state, reason, time.time()),
        )
        conn.commit()
    return {"lane_id": lane_id, "state": state, "reason": reason}


def get_lane_state(project_root: Path, lane_id: str) -> dict:
    """Check if a lane is paused/canceled."""
    with _connect(project_root) as conn:
        row = conn.execute("SELECT * FROM lane_control WHERE lane_id = ?", (lane_id,)).fetchone()
        if not row:
            return {"lane_id": lane_id, "state": "active"}
        return {
            "lane_id": row["lane_id"],
            "state": row["state"],
            "reason": row["reason"] or "",
        }


def check_lane_and_messages(project_root: Path, lane_id: str) -> dict:
    """Combined check for hook — lane state + pending messages in one call."""
    lane = get_lane_state(project_root, lane_id)
    messages = get_pending_for_agent(project_root, lane_id)
    return {
        "lane_state": lane["state"],
        "lane_reason": lane.get("reason", ""),
        "pending_messages": messages,
    }


# ── Conductor Situational Awareness ──


def get_all_lanes_status(project_root: Path, session_id: str = "") -> dict:
    """Full picture for conductor: all lanes, states, pending questions, recent activity.

    #54 — THE FALSE ZERO. This overview used to read ONLY ``lane_control``,
    whose sole writer is ``set_lane_state`` (the conductor's manual
    pause/resume/cancel override). The spawn path writes
    ``session_lane_agents`` and never touches ``lane_control``, so
    ``ai_seat(mode='overview')`` reported zero live lanes while six were
    running — a directory that was not being written to. The lane roster is
    now sourced from ``session_lane_agents`` (the table the spawn path
    writes), with ``lane_control`` merged back in as what it actually is: a
    manual OVERRIDE. An override rules the displayed state only while the
    registry says the worker is live; a terminal registry state
    (done/failed/crashed/killed) is the stronger truth. Control-only rows
    (no registry twin) still surface — the merge widens, never narrows.
    """
    sid = str(session_id or "").strip()

    registry_rows: list[dict] = []
    try:
        from .session_lane_agents_store import SessionLaneAgentsStore

        registry_rows = [
            row
            for row in SessionLaneAgentsStore().get_all_lane_agents(project_root)
            if not sid or str(row.get("session_id") or "").strip() == sid
        ]
    except Exception:
        logger.exception(
            "lane registry read failed; overview degrades to lane_control only",
        )

    with _connect(project_root) as conn:
        # Manual overrides (pause/cancel) — merged over the registry below.
        if sid:
            control = conn.execute(
                "SELECT * FROM lane_control WHERE session_id = ? ORDER BY lane_id",
                (sid,),
            ).fetchall()
        else:
            control = conn.execute("SELECT * FROM lane_control ORDER BY lane_id").fetchall()

        # Pending questions
        if sid:
            questions = conn.execute(
                "SELECT * FROM messages WHERE direction = 'agent_to_conductor' AND status = 'pending' AND session_id = ? ORDER BY created_at",
                (sid,),
            ).fetchall()
        else:
            questions = conn.execute(
                "SELECT * FROM messages WHERE direction = 'agent_to_conductor' AND status = 'pending' ORDER BY created_at",
            ).fetchall()

        # Recent messages (last 20)
        recent = conn.execute("SELECT * FROM messages ORDER BY created_at DESC LIMIT 20").fetchall()

    control_by_lane = {str(r["lane_id"] or ""): r for r in control}
    lanes: list[dict] = []
    seen: set[str] = set()
    for row in registry_rows:
        lane_id = str(row.get("lane_id") or "")
        seen.add(lane_id)
        registry_state = str(row.get("state") or "")
        override = control_by_lane.get(lane_id)
        override_state = str(override["state"] or "") if override is not None else ""
        if (
            override is not None
            and registry_state == "running"
            and override_state not in ("", "active")
        ):
            state = override_state
            reason = str(override["reason"] or "")
            updated_at = override["updated_at"]
        else:
            state = registry_state
            reason = ""
            updated_at = row.get("updated_at")
        lanes.append(
            {
                "lane_id": lane_id,
                "state": state,
                "reason": reason,
                "updated_at": updated_at,
                "worker_id": str(row.get("worker_id") or ""),
                "backend": str(row.get("backend") or ""),
                "session_id": str(row.get("session_id") or ""),
                "registry_state": registry_state,
                "control_state": override_state,
                "source": "registry",
            },
        )
    for r in control:
        lane_id = str(r["lane_id"] or "")
        if lane_id in seen:
            continue
        lanes.append(
            {
                "lane_id": lane_id,
                "state": str(r["state"] or ""),
                "reason": str(r["reason"] or ""),
                "updated_at": r["updated_at"],
                "worker_id": "",
                "backend": "",
                "session_id": str(r["session_id"] or ""),
                "registry_state": "",
                "control_state": str(r["state"] or ""),
                "source": "control",
            },
        )

    return {
        "lanes": lanes,
        "pending_questions": [
            {
                "id": r["id"],
                "lane_id": r["lane_id"],
                "category": r["category"],
                "content": r["content"],
                "created_at": r["created_at"],
            }
            for r in questions
        ],
        "recent_messages": [
            {
                "id": r["id"],
                "lane_id": r["lane_id"],
                "direction": r["direction"],
                "category": r["category"],
                "content": r["content"][:100],
                "status": r["status"],
                "created_at": r["created_at"],
            }
            for r in recent
        ],
    }


# ── Auto-Resolution Policies ──


def auto_resolve_scope_request(
    project_root: Path,
    message_id: str,
    lane_id: str,
    requested_path: str,
    session_id: str = "",
) -> dict:
    """Auto-resolve a scope request if no conflict exists.

    Checks if any other lane has the requested file in its scope.
    If no conflict → auto-approve and expand scope.
    If conflict → leave pending for conductor/operator.
    """
    try:
        conflicting_lane = check_scope_conflict(project_root, lane_id, requested_path, session_id)

        if conflicting_lane:
            return {
                "auto_resolved": False,
                "reason": f"Conflict: lane '{conflicting_lane}' also has '{requested_path}' in scope",
                "message_id": message_id,
            }

        # No conflict — auto-approve
        # Add to lane's registered scope
        normalized = requested_path.replace("\\", "/").strip()
        with _connect(project_root) as conn:
            conn.execute(
                "INSERT OR IGNORE INTO lane_scopes (lane_id, session_id, file_path) VALUES (?, ?, ?)",
                (lane_id, session_id, normalized),
            )
            conn.commit()

        # Also add to gate's known_exact_paths so the read gate allows it
        try:
            from .query_gate import QueryGateStore

            store = QueryGateStore()
            state = store.get(project_root, session_id)
            known = list(state.get("known_exact_paths") or [])
            if normalized not in known:
                known.append(normalized)
                store.set(project_root, session_id, known_exact_paths=known)
        except Exception:
            pass

        # Answer the question automatically
        answer_question(
            project_root,
            message_id,
            f"Auto-approved: '{requested_path}' added to your scope. No conflicts with other lanes.",
        )

        return {
            "auto_resolved": True,
            "path": requested_path,
            "message_id": message_id,
        }

    except Exception as exc:
        return {
            "auto_resolved": False,
            "reason": f"Auto-resolution failed: {exc}",
            "message_id": message_id,
        }


def get_message_history(project_root: Path, lane_id: str = "", limit: int = 50) -> list[dict]:
    """Get message history for a lane or all lanes."""
    with _connect(project_root) as conn:
        if lane_id:
            rows = conn.execute(
                "SELECT * FROM messages WHERE lane_id = ? ORDER BY created_at DESC LIMIT ?",
                (lane_id, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM messages ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
    return [
        {
            "id": r["id"],
            "lane_id": r["lane_id"],
            "direction": r["direction"],
            "category": r["category"],
            "content": r["content"],
            "response": r["response"],
            "status": r["status"],
            "created_at": r["created_at"],
            "answered_at": r["answered_at"],
        }
        for r in rows
    ]


# ── Task Routing ──


def _normalize_logical_think_mode(value: object) -> str:
    mode = str(value or "").strip().lower()
    if mode not in _THINK_MODES:
        raise ValueError(f"Invalid think_mode '{value}'. Expected one of: {sorted(_THINK_MODES)}")
    return mode


def _strip_reasoning_variant(model: str) -> str:
    cleaned = str(model or "").strip()
    lower = cleaned.lower()
    for suffix in _REASONING_VARIANT_SUFFIXES:
        if lower.endswith(suffix):
            return cleaned[: -len(suffix)]
    return cleaned


def _provider_from_backend_model(backend: str, model: str) -> str:
    if backend == "claude":
        return "anthropic"
    if backend == "codex":
        return "openai"
    if backend == "opencode":
        parts = str(model or "").split("/", 1)
        if len(parts) == 2 and parts[0].strip():
            return parts[0].strip().lower()
        return "opencode"
    return backend


def resolve_backend_for_task(
    project_root: Path,
    task_type: str,
    session_id: str | None = None,
) -> dict:
    """Resolve host + model + think_mode for a task type from conductor.task_routing."""
    try:
        from .config import get_setting

        routing_raw = get_setting(
            "conductor.task_routing",
            project_root=project_root,
            session_id=session_id,
            default="{}",
        )
        routing = json.loads(routing_raw) if isinstance(routing_raw, str) else (routing_raw or {})
        if not isinstance(routing, dict):
            raise ValueError(
                "conductor.task_routing must be a JSON object mapping tasks to routing objects",
            )

        route = routing.get(task_type)
        if route is not None and not isinstance(route, dict):
            raise ValueError(
                f"conductor.task_routing.{task_type} must be an object with host/model/think_mode",
            )

        default_backend = str(
            get_setting(
                "conductor.backend",
                project_root=project_root,
                session_id=session_id,
                default="claude",
            ),
        )
        backend = str((route or {}).get("host") or default_backend).strip()
        if backend not in ("claude", "codex", "opencode"):
            raise ValueError(f"Invalid conductor host '{backend}' for task '{task_type}'")
        model_setting = {
            "claude": "conductor.claude_model",
            "codex": "conductor.codex_model",
            "opencode": "conductor.opencode_model",
        }.get(backend, "")
        default_model = (
            str(
                get_setting(
                    model_setting,
                    project_root=project_root,
                    session_id=session_id,
                    default="",
                )
                or "",
            )
            if model_setting
            else ""
        )
        explicit_think_mode = (
            _normalize_logical_think_mode((route or {}).get("think_mode"))
            if route and str((route or {}).get("think_mode") or "").strip()
            else None
        )
        model = str((route or {}).get("model") or default_model or "").strip()
        if explicit_think_mode and model:
            model = _strip_reasoning_variant(model)
        think_mode = explicit_think_mode or _normalize_logical_think_mode(
            get_setting(
                "conductor.think_mode",
                project_root=project_root,
                session_id=session_id,
                default=_TASK_DEFAULT_THINK_MODE.get(task_type, "medium"),
            ),
        )
        provider = _provider_from_backend_model(backend, model)
        native_param = "reasoning_effort"
        native_mode = think_mode
        fallback_used = False
        cache_key = (backend, provider, model)
        capability = _CAPABILITY_CACHE.get(cache_key)
        if capability is None:
            native_modes = ["off", "low", "medium", "high"]
            if backend == "opencode" and provider == "openrouter":
                native_modes = ["minimal", "low", "medium", "high"]
                native_param = "reasoning.effort"
            elif backend == "opencode" and provider in {"google", "lmstudio"}:
                native_modes = ["off", "low", "high"]
                native_param = "thinking"
            elif backend == "codex":
                native_modes = ["low", "medium", "high"]
            capability = {"native_modes": native_modes, "native_param": native_param}
            _CAPABILITY_CACHE[cache_key] = capability
        native_modes = (
            capability.get("native_modes")
            if isinstance(capability, dict)
            else ["off", "low", "medium", "high"]
        )
        native_param = (
            str(capability.get("native_param") or native_param)
            if isinstance(capability, dict)
            else native_param
        )
        if think_mode not in native_modes:
            fallback_used = True
            if backend == "opencode" and provider in {"google", "lmstudio"}:
                native_mode = {"medium": "high", "high": "high", "low": "low", "off": "off"}[
                    think_mode
                ]
            elif backend == "codex" and think_mode == "off":
                native_mode = "low"
            else:
                raise ValueError(
                    f"No deterministic think_mode translation for host={backend} provider={provider} model={model} logical_mode={think_mode}",
                )
            log_key = (session_id or "", backend, provider, model, think_mode)
            if log_key not in _FALLBACK_LOG_CACHE:
                logger.warning(
                    "think_mode fallback session=%s host=%s provider=%s model=%s logical=%s native=%s",
                    session_id or "",
                    backend,
                    provider,
                    model,
                    think_mode,
                    native_mode,
                )
                _FALLBACK_LOG_CACHE.add(log_key)
        return {
            "backend": backend,
            "model": model,
            "think_mode": think_mode,
            "think_mode_source": "task_route" if explicit_think_mode else "conductor_default",
            "native_think_mode": native_mode,
            "native_params": {native_param: native_mode},
            "fallback_used": fallback_used,
        }

    except Exception:
        return {
            "backend": "claude",
            "model": "",
            "think_mode": "medium",
            "think_mode_source": "conductor_default",
            "native_think_mode": "medium",
            "native_params": {"reasoning_effort": "medium"},
            "fallback_used": False,
        }


# ── Message Substrate (slice A) ──
# Role-addressed messaging available to all agents. Targets are
# predefined via MSG_ROLES (conductor / co_conductor / king today).
# Reuses `messages` table; adds from_role / to_roles_json / thread_id.
# Phoenix 2026-05-12: renamed from cerberus_* (design rule — one
# canonical name end-to-end, no internal-vs-external split).

MSG_ROLES = ("conductor", "co_conductor", "king")
# Fail-closed role for a caller whose host_session_id is NOT registered in
# msg_role_map (#215). It is deliberately NOT in MSG_ROLES, so msg_send rejects
# it (cannot post AS a seat) and msg_inbox for it matches no seat-addressed
# message (cannot drain a seat inbox). Identity is never a default.
MSG_ROLE_UNMAPPED = "unmapped"

#: `source` for a seat taken through `ai_seat enter` / `co-enter`.
MSG_SEAT_SOURCE_ENTER = "seat_enter"
#: `source` for a row carried over from the pre-scope `cerberus_role_map`.
MSG_SEAT_SOURCE_LEGACY = "legacy_cerberus_role_map"

def seat_scope_matches(row_session_id: object, session_id: object) -> bool:
    """Does a seat row scoped to *row_session_id* seat *session_id*?

    A SEAT IS A FACT ABOUT A SESSION. The rule is that at most one conductor and
    one co-conductor are ACTIVE ON AN AIDOCS SESSION, so `msg_role_map`'s
    `session_id` column is not decoration -- it is half the identity of the
    seat. Two readers threw it away (`agent_audit._roles_by_host` selected
    only `(host_session_id, role)`), which made every row answer for whatever
    session the agent happened to be bound to.

    A BLANK SCOPE IS A CONDUCTOR OF NO SESSION. Measured 2026-08-24: four of
    the nine live rows carry a blank scope, all from the legacy
    `cerberus_role_map` migration which copies `(host_session_id, role)` and
    nothing else. They are real rows and they are not deleted -- what they
    cannot do is answer a question they were never scoped to answer.

    BLANK NEVER MATCHES BLANK. The tempting one-liner is ``row == want``,
    which seats an unscoped row on an agent whose own session is also
    unknown -- two absences of information compared and called a match. The
    absence of a session is not a session, and it is not equal to itself, for
    the same reason `conversation_is_bound` refuses to collapse ``None`` into
    ``False``: a missing fact must never look like an affirmative one.
    """
    row = str(row_session_id or "").strip()
    want = str(session_id or "").strip()
    if not row or not want:
        return False
    return row == want


# ── WHAT A SEAT MAY BE KEYED ON (#880) ────────────────────────────────────
#
# #880 lists among the identity chain's measured defects: "append-only with
# NO FORMAT VALIDATION -- which is how `auth-truth-614`, a synthetic test id,
# is seated permanently in an authority structure." `msg_role_map` had no
# validation of any kind beyond a non-blank check.
#
# AT THE WRITER, NOT ONLY AT THE READER, for the reason
# `record_window_conversation` spells out for the lease: refusing a malformed
# key when you RESOLVE one protects the reader and not the TABLE. A seated
# junk row still occupies a PRIMARY KEY, is still counted and migrated and
# reported by a dashboard, and still cannot have its provenance explained by
# whoever finds it later -- "we cannot tell from where" under another name.
#
# TWO LAYERS, AND THE SPLIT IS THE DESIGN. AIDOCS MINTS a window key, so
# `WINDOW_KEY_SHAPE` can be exact. It does NOT mint a host_session_id -- the
# host does. One global shape for a value another program issues is the guess
# `window_key` refuses to make, and here the guess costs a LOCKOUT: no seat,
# no conducting, and no call the refused agent may still make can heal it.

#: LAYER 1 -- the floor, true for every host because it rests on nothing a
#: host is free to choose: an identity is ONE PRINTABLE TOKEN. Refuses the
#: blank, the whitespace-bearing, the control-character-bearing and the
#: absurd. `"  ..  "` is one of the four values #880 measured the lease
#: writer accepting before it was given a shape.
#:
#: AT LEAST ONE ALPHANUMERIC, and that clause is not cosmetic: the writer
#: `.strip()`s its input, so `"  ..  "` arrives here as `".."`, which a plain
#: printable-token rule ACCEPTS. An identity carrying no letter and no digit
#: encodes nothing at all, and `".."` in particular is a path token that has
#: no business keying an authority row.
HOST_SESSION_ID_FLOOR = re.compile(r"(?![!-~]{201})[!-~]*[0-9A-Za-z][!-~]*")

#: LAYER 2 -- the MEASURED shape, per host kind, for hosts AIDOCS has looked
#: at. `claude_code` mints a uuid4; measured 2026-08-24 on the operator's box,
#: every real row in `msg_role_map` is one of its two spellings (5 undashed,
#: 4 dashed). A host kind absent from this table gets the floor and NOTHING
#: MORE -- an unmeasured host is an honest limitation with a name, never a
#: licence to invent a pattern and lock that host out of its own seat.
HOST_SESSION_ID_SHAPES: dict[str, re.Pattern[str]] = {
    "claude_code": re.compile(
        r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
        r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|[0-9a-fA-F]{32}",
    ),
}

#: The WORK-SESSION scope. This half AIDOCS really does own -- the shape is
#: already declared where the connector mints one
#: (`outer_gate_transport._ogt_pt_session_create`), so reusing it is not a
#: guess. Blank is legal and separately meaningful: see `seat_scope_matches`.
SEAT_SESSION_SCOPE_SHAPE = re.compile(r"[A-Za-z0-9._-]{1,128}")


def host_session_id_is_well_formed(
    host_session_id: object,
    host_kind: object = "",
) -> bool:
    """Could *host_session_id* be a real identity from *host_kind*?

    ONE DEFINITION, used by the writer. A private copy inside
    `msg_register_role` and a public constant for tests would drift an edit at
    a time, and the drift only ever shows up as rows the table holds that the
    declared shape says are impossible -- which is precisely the state #880
    found the identity chain in.
    """
    value = str(host_session_id or "")
    if not HOST_SESSION_ID_FLOOR.fullmatch(value):
        return False
    shape = HOST_SESSION_ID_SHAPES.get(str(host_kind or "").strip().lower())
    if shape is None:
        return True
    return bool(shape.fullmatch(value))


def _normalize_to_roles(to_roles: object) -> list[str]:
    """Accept str ('conductor'|'co_conductor'|'king'|'both' or comma-list)
    or list of strings. Returns a deduped, validated role list.
    """
    if isinstance(to_roles, str):
        token = to_roles.strip().lower()
        if token == "both":
            return ["conductor", "co_conductor"]
        if "," in token:
            parts = [p.strip().lower() for p in token.split(",") if p.strip()]
        else:
            parts = [token] if token else []
    elif isinstance(to_roles, (list, tuple)):
        parts = [str(p).strip().lower() for p in to_roles if str(p).strip()]
    else:
        raise ValueError("to_roles must be a string or a list of strings")
    out: list[str] = []
    for r in parts:
        if r not in MSG_ROLES:
            raise ValueError(f"Invalid role '{r}'. Expected one of: {list(MSG_ROLES)}")
        if r not in out:
            out.append(r)
    if not out:
        raise ValueError("to_roles must resolve to at least one role")
    return out


def msg_register_role(
    project_root: Path,
    host_session_id: str,
    role: str,
    *,
    session_id: str = "",
    actor_id: str = "",
    host_kind: str = "",
) -> dict:
    """Register one host-bound seat actor for legacy messages and XAACP.

    ``role`` remains the human seat label used by legacy send/inbox/reply.
    XAACP identity is the unique ``actor_id`` plus the exact work-session
    binding; two hosts may occupy the same role without collapsing into one
    actor. Existing rows self-heal when the current caller re-enters a seat.
    """
    role = str(role or "").strip().lower()
    host_session_id = str(host_session_id or "").strip()
    session_id = str(session_id or "").strip()
    actor_id = str(actor_id or "").strip()
    host_kind = str(host_kind or "").strip()
    if role not in MSG_ROLES:
        raise ValueError(f"Invalid role '{role}'. Expected one of: {list(MSG_ROLES)}")
    if not host_session_id:
        raise ValueError("host_session_id is required")

    with _connect(project_root) as conn:
        existing = conn.execute(
            "SELECT actor_id, session_id, host_kind FROM msg_role_map "
            "WHERE host_session_id=?",
            (host_session_id,),
        ).fetchone()
    if existing is not None:
        actor_id = actor_id or str(existing["actor_id"] or "").strip()
        session_id = session_id or str(existing["session_id"] or "").strip()
        host_kind = host_kind or str(existing["host_kind"] or "").strip()
    if not host_kind:
        try:
            from .mcp_server_runtime_helpers import current_calling_host_kind

            host_kind = str(current_calling_host_kind() or "").strip()
        except Exception:
            host_kind = ""
    # ── THE VALIDATION, AT THE WRITER, IN ONE PLACE ───────────────────────
    #
    # AND IT HAS TO BE HERE, not earlier. The per-host shape can only be
    # applied once `host_kind` is known, and `host_kind` is resolved just
    # above (argument, then the existing row, then the calling context).
    # Checking before that resolves would silently mean "floor only" for
    # every seat that lets the writer derive its host kind -- which is every
    # seat `ai_seat enter` takes on the real path.
    #
    # ONE SITE, DELIBERATELY. An early floor check plus this one reads like
    # defence in depth, but it means no single change can express "the writer
    # stopped validating" -- and that is the exact mutant this has to die to.
    # A gate that cannot state the failure it is guarding against is not
    # guarding against it.
    #
    # NON-DESTRUCTIVE. Everything executed before this point is a READ, so a
    # refusal here writes nothing and displaces nothing -- the same rule
    # `record_window_conversation` states for its own refusals ("The refusal
    # LEAVES ANY EXISTING ROW UNTOUCHED"). A validation that unseated the
    # sitting conductor on its way to rejecting somebody else's bad id would
    # be a worse bug than the one it fixes.
    if not host_session_id_is_well_formed(host_session_id, host_kind):
        raise ValueError(
            f"host_session_id {host_session_id!r} is not a well-formed "
            f"identity for host_kind {host_kind!r}. A seat may only be keyed "
            f"on one printable alphanumeric-bearing token, and on a host "
            f"AIDOCS has MEASURED it must additionally match what that host "
            f"mints. Seating anything else puts a row in an authority "
            f"structure that nobody can later explain (#880)",
        )
    # The scope. Blank stays legal -- it means "seats no session"
    # (`seat_scope_matches`), which is what the legacy migration's rows
    # honestly are. A NON-blank scope must be a work-session id AIDOCS could
    # have minted; that shape is already declared where the connector mints
    # one (`outer_gate_transport._ogt_pt_session_create`), so reusing it is
    # not a guess about somebody else's format.
    if session_id and not SEAT_SESSION_SCOPE_SHAPE.fullmatch(session_id):
        raise ValueError(
            f"session_id {session_id!r} is not a well-formed work-session "
            f"scope (expected [A-Za-z0-9._-]{{1,128}})",
        )
    if not actor_id:
        try:
            from .mcp_server_runtime_helpers import (
                current_calling_agent_context_id,
                current_calling_host_session_id,
            )

            if str(current_calling_host_session_id() or "").strip() == host_session_id:
                actor_id = str(
                    current_calling_agent_context_id(project_root) or ""
                ).strip()
        except Exception:
            actor_id = ""
    if not actor_id and host_kind:
        try:
            from .agent_memory_epoch import derive_agent_context_id

            actor_id = derive_agent_context_id(
                host_kind=host_kind,
                project_root=project_root,
                host_session_id=host_session_id,
            )
        except Exception:
            actor_id = ""
    if not session_id:
        try:
            # A NAMED-HOST lookup (identity recut 2026-09-29): this records the
            # role of the host it is TOLD about, which need not be the request's
            # caller; the row stores that host's own bound session.
            from .managed_mode_service import (
                ManagedModeService,
                resolve_named_host_session,
            )

            session_id = resolve_named_host_session(
                ManagedModeService(),
                project_root,
                host_session_id=host_session_id,
            )
        except Exception:
            session_id = ""

    now = time.time()
    with _connect(project_root) as conn:
        conn.execute(
            "INSERT INTO msg_role_map "
            "(host_session_id, role, actor_id, session_id, host_kind, "
            "updated_at, source) "
            "VALUES (?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(host_session_id) DO UPDATE SET "
            "role=excluded.role, "
            "source=excluded.source, "
            "actor_id=CASE WHEN excluded.actor_id != '' "
            "THEN excluded.actor_id ELSE msg_role_map.actor_id END, "
            "session_id=CASE WHEN excluded.session_id != '' "
            "THEN excluded.session_id ELSE msg_role_map.session_id END, "
            "host_kind=CASE WHEN excluded.host_kind != '' "
            "THEN excluded.host_kind ELSE msg_role_map.host_kind END, "
            "updated_at=excluded.updated_at",
            (
                host_session_id,
                role,
                actor_id,
                session_id,
                host_kind,
                now,
                MSG_SEAT_SOURCE_ENTER,
            ),
        )
        row = conn.execute(
            "SELECT role, actor_id, session_id, host_kind "
            "FROM msg_role_map WHERE host_session_id=?",
            (host_session_id,),
        ).fetchone()
        conn.commit()
    return {
        "host_session_id": host_session_id,
        "role": str(row["role"] or "") if row else role,
        "actor_id": str(row["actor_id"] or "") if row else actor_id,
        "session_id": str(row["session_id"] or "") if row else session_id,
        "host_kind": str(row["host_kind"] or "") if row else host_kind,
    }


def msg_resolve_caller_role(project_root: Path) -> str:
    """Resolve the calling agent's role — FAIL CLOSED (#215).

    Reads host_session_id from the current MCP context and looks it up in
    msg_role_map. A seat is MAPPED explicitly when it binds (the conductor via
    ai_seat(enter) → msg_register_role). An UNMAPPED caller — a lane worker, an
    unregistered agent, or a fresh project with an empty map — resolves to the
    non-privileged MSG_ROLE_UNMAPPED, NOT 'conductor'. Previously this defaulted
    to 'conductor', letting any unmapped caller drain the conductor's inbox and
    post as the conductor (seat-identity spoof). Identity is not a default.
    """
    try:
        from .mcp_server_runtime_helpers import current_calling_host_session_id

        host_sid = (current_calling_host_session_id() or "").strip()
    except Exception:
        host_sid = ""
    if host_sid:
        try:
            with _connect(project_root) as conn:
                row = conn.execute(
                    "SELECT role FROM msg_role_map WHERE host_session_id = ?",
                    (host_sid,),
                ).fetchone()
                if row and row["role"] in MSG_ROLES:
                    return row["role"]
        except Exception:
            pass
    return MSG_ROLE_UNMAPPED


def msg_role_for_host(project_root: Path, host_session_id: str) -> str:
    """Resolve the role mapped to an EXPLICIT host_session_id — FAIL CLOSED.

    Same contract as msg_resolve_caller_role, minus the MCP-context lookup:
    hook subprocesses (claude_hook Stop/UPS) carry the host session id in the
    hook payload, not in an MCP call context, so they must pass it explicitly.
    Unmapped / empty / broken read → MSG_ROLE_UNMAPPED, never 'conductor'.
    """
    sid = str(host_session_id or "").strip()
    if not sid:
        return MSG_ROLE_UNMAPPED
    try:
        with _connect(project_root) as conn:
            row = conn.execute(
                "SELECT role FROM msg_role_map WHERE host_session_id = ?",
                (sid,),
            ).fetchone()
            if row and row["role"] in MSG_ROLES:
                return row["role"]
    except Exception:
        pass
    return MSG_ROLE_UNMAPPED


# ── SEAT LIFECYCLE (#880, seat rule 2026-08-24) ──────────────────────────
#
# The seat rule: at most one conductor and one co-conductor are active on an
# AIDOCS session, with any number of sub-agents arranged in a parent-child tree
# that carries responsibility (e.g. freeze/strikes).
#
# `msg_role_map` had NO LIFECYCLE. A seat was TAKEN (`ai_seat enter` /
# `co-enter` -> `msg_register_role`) and NOTHING ever released one. Measured on
# the operator's box 2026-08-24: 9 rows, every one `role='conductor'`, TWO of
# them scoped to session `phoenix`, and rows going back to 2026-07-25. The law
# was violated in the data.
#
# THE LEASE TABLE HAD THIS EXACT GAP and it is closed the same way
# (`window_binding_store.reap_dead_windows`). The guards below are that
# function's guards, kept because each was learned by measurement.


def _seat_windows_for(project_root: Path, host_session_id: str) -> list[str]:
    """Which windows hold this conversation? The lease is the only answer.

    `msg_role_map` is keyed by host_session_id -- a CONVERSATION -- and a
    conversation has no pid. The window lease is the one structure that maps a
    conversation to a process, so it is the only route from a seat to a
    liveness question.
    """
    from .window_binding_store import WindowBindingStore

    return WindowBindingStore().conversation_windows(project_root, host_session_id)


def _seat_liveness(windows: list[str], checker) -> bool | None:
    """Grade ONE seat from its windows: ``True`` / ``False`` / ``None``.

    ``None`` -- UNPROVABLE, and it is the default. Three separate routes lead
    here and none of them is death:

      * NO WINDOW ROW AT ALL. This is the honest difference from the lease's
        own reaper, and it is not a detail. `conversation_windows` documents
        that absence from that table is evidence BECAUSE the table evicts
        nothing -- but it also only knows windows that fired SessionStart
        since it began recording (2026-08-23). Measured 2026-08-24: 8 of the
        9 live seats map to no window row, and every one of them was real.
        Grading that absence as death would have deleted eight real seats on
        the first run. So an empty list is UNPROVABLE here, deliberately, even
        though the lease reads its own absence differently.
      * A WINDOW WHOSE LIVENESS IS UNKNOWN -- a non-win32 host, an unreadable
        creation time. `_window_process_is_alive` returns None and it must not
        be collapsed into a denial: this feeds a DELETE.
      * A RAISE. An exception proves nothing.

    ``False`` only when the seat HAS windows and EVERY one is provably gone.
    ``True`` when any one of them is provably up -- one conversation
    legitimately appears on two windows at once (measured 2026-08-23), so one
    live holder is enough.
    """
    if not windows:
        return None
    verdicts: list[bool | None] = []
    for window in windows:
        pid_part, _, created_part = str(window or "").partition(":")
        try:
            pid = int(pid_part)
            created = int(created_part)
        except (TypeError, ValueError):
            verdicts.append(None)
            continue
        try:
            verdicts.append(checker(pid, created))
        except Exception:  # noqa: BLE001 -- a raise proves nothing
            verdicts.append(None)
    if any(v is True for v in verdicts):
        return True
    if verdicts and all(v is False for v in verdicts):
        return False
    return None


def msg_reap_dead_seats(
    project_root: Path,
    *,
    is_alive=None,
    windows_for=None,
) -> dict:
    """Release seats whose window is PROVABLY gone. Returns a report.

    POSITIVE PROOF ONLY. A row is deleted only on a ``False`` verdict from
    `_seat_liveness`. Everything else keeps its seat. Releasing on doubt would
    strip a live conductor of the seat it needs to conduct, and the seat cannot
    be re-taken by any call the stripped agent is still allowed to make -- the
    same lockout shape #880 items 3 and 4 spell out for the lease.

    BOTH HALVES, always: the default checker is the lease's
    `_window_process_is_alive`, which checks pid AND creation filetime. A live
    pid alone is not the same window -- Windows recycles pids, and a recycled
    pid whose creation time is unchecked lets a NEW process inherit a dead
    agent's SEAT, which since #215 is a privilege (post as the conductor, drain
    the conductor's inbox). That is the one-way door.

    THE PID-NAMESPACE GUARD. If NOT ONE seat can be confirmed alive, nothing is
    released. On the VPS gate the daemon shares no pid namespace with the
    windows, so its liveness answers are about unrelated processes; a reaper
    that believed them would clear every tenant's seat and look like it was
    working. "Wrong namespace" and "every window really is closed" are
    indistinguishable from here, so the safe reading is chosen -- the same
    completeness rule the lease reaper and #892's per-session classifier use.

    ``is_alive(pid, created_filetime)`` and ``windows_for(root, host_session)``
    are injected for tests; the defaults are the real lease.
    """
    checker = is_alive if is_alive is not None else _seat_window_is_alive
    lookup = windows_for if windows_for is not None else _seat_windows_for

    # NEVER ADOPT A FOLDER BY LOOKING AT IT. `_connect` does
    # `path.parent.mkdir(parents=True, exist_ok=True)`, so merely READING the
    # seat map CREATES `.MEMORY/` — and since this reaper runs on every
    # SessionStart, opening a Claude session in any unadopted directory would
    # silently adopt it. Measured by test_no_adoption_by_side_effect:
    # "SessionStart adopted an unadopted folder by creating .MEMORY".
    #
    # A store that was never created holds no seats to release, so the honest
    # answer is "nothing here", not a freshly minted empty table. This is the
    # same posture as the rest of the reaper: it reports what it can PROVE and
    # invents nothing -- including, now, the store itself.
    if not _db_path(project_root).exists():
        return {"released": [], "skipped": "no_seat_store"}

    try:
        with _connect(project_root) as conn:
            rows = conn.execute(
                "SELECT host_session_id, role, session_id, actor_id FROM msg_role_map",
            ).fetchall()
    except Exception:  # noqa: BLE001 -- an unreadable map releases nothing
        return {"released": [], "skipped": "seat_map_unreadable"}

    verdicts: list[tuple[str, str, str, str, bool | None]] = []
    any_alive = False
    for row in rows or []:
        host = str(row["host_session_id"] or "")
        try:
            windows = lookup(project_root, host)
        except Exception:  # noqa: BLE001 -- a raise proves nothing
            windows = None
        verdict = None if windows is None else _seat_liveness(list(windows), checker)
        if verdict is True:
            any_alive = True
        verdicts.append(
            (
                host,
                str(row["role"] or ""),
                str(row["session_id"] or ""),
                str(row["actor_id"] or ""),
                verdict,
            ),
        )

    if not any_alive:
        return {"released": [], "skipped": "no_seat_confirmed_alive"}

    released: list[dict] = []
    for host, role, session, actor, verdict in verdicts:
        if verdict is not False:
            continue
        try:
            with _connect(project_root) as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "DELETE FROM msg_role_map WHERE host_session_id = ?",
                    (host,),
                )
                # ONE REAPER, BOTH STORES (DRT-10). This released the legacy
                # projection and left the AUTHORITATIVE `xaacp_actors` seat held
                # by the dead conversation -- so the window was proven gone, the
                # row was gone, and the seat still refused every successor
                # `occupied`. A second reaper for the authoritative half would be
                # a rival with its own death rule; this is the SAME positive
                # proof, applied to both halves in one transaction.
                #
                # SCOPED TO THE ACTOR THIS ROW NAMES. The clear fires only when
                # the authoritative seat still belongs to the same actor on the
                # same session -- never "whoever holds this role now". An
                # unattributed legacy row (blank actor or session, the pre-scope
                # migration's shape) names nobody, so it releases nothing here.
                if actor and session and role:
                    conn.execute(
                        "UPDATE xaacp_actors SET role='', updated_at=? "
                        "WHERE actor_id=? AND session_id=? AND role=?",
                        (time.time(), actor, session, role),
                    )
                conn.commit()
        except Exception:  # noqa: BLE001 -- a row we could not delete is not released
            continue
        released.append(
            {"host_session_id": host, "role": role, "session_id": session},
        )
    return {"released": released, "skipped": ""}


def reap_dead_seats_on_session_start(
    project_root: Path,
    *,
    is_alive=None,
    windows_for=None,
) -> dict:
    """Release provably-dead seats. Best-effort, NEVER raises.

    Called from SessionStart for the reason the lease reaper states for
    itself: the daemon is long-lived (measured ~18h uptime), so a boot-time
    reap on a process that does not restart is a reap that does not happen.

    ORDER MATTERS, AND IT IS THE OPPOSITE OF THE OBVIOUS ONE. This must run
    BEFORE `reap_dead_windows_on_session_start`. The seat reaper's ONLY route
    from a seat to a pid is the lease row; if the lease reaps that row first,
    every seat it would have graded DEAD becomes UNPROVABLE instead and the
    seat survives forever. The window reap would silently destroy the evidence
    the seat reap depends on.

    SESSIONSTART AVAILABILITY IS NOT NEGOTIABLE -- every failure degrades to
    "nothing released".
    """
    try:
        return msg_reap_dead_seats(
            project_root, is_alive=is_alive, windows_for=windows_for
        )
    except Exception as exc:  # noqa: BLE001
        try:
            logger.warning(
                "[aidocs seat] seat reap skipped: %s: %s", type(exc).__name__, exc
            )
        except Exception:
            pass
        return {"released": [], "skipped": "reaper_failed"}


def msg_inbox(
    project_root: Path,
    *,
    role: str,
    unread_only: bool = True,
    mark_read: bool = True,
) -> list[dict]:
    """Return messages addressed to `role`, oldest-first.

    Read-state is per-recipient (msg_reads table) so a broadcast
    drained by one role stays visible to the other targets until each
    has fetched it.
    """
    role = str(role or "").strip().lower()
    if role not in MSG_ROLES:
        raise ValueError(f"Invalid role '{role}'. Expected one of: {list(MSG_ROLES)}")
    out: list[dict] = []
    with _connect(project_root) as conn:
        rows = conn.execute(
            "SELECT id, from_role, to_roles_json, content, thread_id, "
            "       created_at "
            "FROM messages WHERE direction = 'msg' "
            "ORDER BY created_at",
        ).fetchall()
        read_ids = {
            r["message_id"]
            for r in conn.execute(
                "SELECT message_id FROM msg_reads WHERE role = ?",
                (role,),
            ).fetchall()
        }
        matched_ids: list[str] = []
        for r in rows:
            try:
                targets = json.loads(r["to_roles_json"] or "[]")
            except Exception:
                targets = []
            if role not in targets:
                continue
            already_read = r["id"] in read_ids
            if unread_only and already_read:
                continue
            matched_ids.append(r["id"])
            out.append(
                {
                    "id": r["id"],
                    "from_role": r["from_role"],
                    "to_roles": targets,
                    "body": r["content"],
                    "thread_id": r["thread_id"],
                    "created_at": r["created_at"],
                    "status": "read" if already_read else "pending",
                },
            )
        if mark_read and matched_ids:
            now = time.time()
            conn.executemany(
                "INSERT OR IGNORE INTO msg_reads (message_id, role, read_at) VALUES (?, ?, ?)",
                [(mid, role, now) for mid in matched_ids],
            )
            conn.commit()
    return out


def msg_thread(project_root: Path, *, thread_id: str) -> list[dict]:
    """Return the full message thread, ordered by created_at."""
    thread_id = str(thread_id or "").strip()
    if not thread_id:
        return []
    with _connect(project_root) as conn:
        rows = conn.execute(
            "SELECT id, from_role, to_roles_json, content, thread_id, "
            "       created_at, status "
            "FROM messages WHERE direction = 'msg' AND thread_id = ? "
            "ORDER BY created_at",
            (thread_id,),
        ).fetchall()
    out: list[dict] = []
    for r in rows:
        try:
            targets = json.loads(r["to_roles_json"] or "[]")
        except Exception:
            targets = []
        out.append(
            {
                "id": r["id"],
                "from_role": r["from_role"],
                "to_roles": targets,
                "body": r["content"],
                "thread_id": r["thread_id"],
                "created_at": r["created_at"],
                "status": r["status"],
            },
        )
    return out


def msg_format_block(messages: list[dict]) -> str:
    """Format pending messages for UPS-hook surface. Mirrors
    run_notifications.format_block — leads with 📨, oldest-first.
    """
    if not messages:
        return ""
    lines = ["📨 Messages:"]
    for m in messages:
        targets = ",".join(m.get("to_roles") or [])
        lines.append(
            f"  • [{m.get('id', '')}] {m.get('from_role', '?')} → {targets}: "
            f"{(m.get('body', '') or '').strip()}",
        )
    lines.append("Reply with msg_reply(message_id, body) or msg_send(...).")
    return "\n".join(lines)


def _xaacp_rendered_stamp(created_at: object) -> str:
    """" When was this AUTHORED?" -- rendered, not merely stored.

    The rail used to print id/sender/target/kind/body and NOTHING ELSE, so a
    reader could not tell an hour-old message from a fresh one. Measured
    2026-09-10: the conductor received a Consul's review stapled to an
    unrelated tool result and answered it as though it replied to the message
    it had JUST sent -- it did not; it predated it. `created_at` was on the row
    the whole time. The store had the fact and the SURFACE DROPPED IT, which is
    this codebase's most-repeated defect shape.

    Fail-OPEN to the empty string on any bad value: this runs on the
    notification rail, so raising here would cost every actor its delivery to
    save a timestamp. An absent stamp is a missing convenience; a raised
    exception is a silenced rail.
    """
    try:
        secs = float(created_at)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return ""
    try:
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(secs))
    except (ValueError, OSError, OverflowError):
        return ""


def xaacp_format_block(messages: list[dict]) -> str:
    """Format actor-routed messages for the universal next-tool delivery rail.

    An AIOS SYSTEM notice (notice_bus) is rendered as the notice it is -- its
    own text, first, never as a peer message with a sender arrow and never
    with the ack/reply instructions a message from a peer gets."""
    if not messages:
        return ""
    from .notice_bus import render as _render_system

    notices = [_render_system(m) for m in messages if m.get("entry_kind") == "system"]
    messages = [m for m in messages if m.get("entry_kind") != "system"]
    if not messages:
        return "\n".join(n for n in notices if n)
    lines = [n for n in notices if n] + ["📨 XAACP messages:"]
    incoming = [m for m in messages if m.get("entry_kind", "incoming") != "outcome"]
    for m in messages:
        if m.get("entry_kind") == "outcome":
            # #1059: the other side's answer to something I SENT, rendered on
            # its thread, so an agent never needs to know where replies live.
            state = str(m.get("outcome_state") or m.get("status") or "")
            parts = [f"  • [{m.get('id', '')}]"]
            stamp = _xaacp_rendered_stamp(m.get("state_at"))
            if stamp:
                parts.append(stamp)
            parts.append(
                f"outcome from {m.get('target_actor_id', '?')} on your "
                f"{m.get('message_kind', 'message')} (thread {m.get('thread_id', '')}): {state}"
            )
            if m.get("ack_body"):
                parts.append(f"| ack: {str(m['ack_body']).strip()}")
            if state != "acked" and m.get("response"):
                parts.append(f"| response: {str(m['response']).strip()}")
            lines.append(" ".join(parts))
            continue
        # AUTHORING TIME and CAUSAL PARENT, both rendered (#1057). Delivery
        # order is NOT authoring order on this rail -- the rail surfaces
        # whatever is outstanding on the next tool call, so a reader with only
        # a body cannot place a message in the conversation. `in_reply_to` is
        # the stronger of the two: two Consuls on different hosts share no
        # clock, so the reply chain -- not wall-clock -- is what establishes
        # what answers what. Both are omitted when absent rather than printed
        # as "?" or "None", because an empty field reads as unknown while a
        # fabricated one reads as fact.
        stamp = _xaacp_rendered_stamp(m.get("created_at"))
        parts = [f"  • [{m.get('id', '')}]"]
        if stamp:
            parts.append(stamp)
        parts.append(
            f"{m.get('sender_actor_id', '?')} → {m.get('target_actor_id', '?')}"
        )
        kind = m.get("message_kind", "message")
        reply_to = str(m.get("reply_to_id") or m.get("in_reply_to") or "").strip()
        parts.append(f"({kind}, re: {reply_to}):" if reply_to else f"({kind}):")
        warning = m.get("content_warning")
        if isinstance(warning, dict) and str(warning.get("notice") or "").strip():
            # The ingress judge's verdict travels WITH the full text it judged.
            lines.append(f"    ⚠ {str(warning['notice']).strip()}")
        lines.append(
            " ".join(parts) + f" {(m.get('body', '') or '').strip()}"
        )
    # #1309 RECIPIENT-CONFIRMED PICKUP: a rendered entry is in flight until
    # the reader proves it got it. The claim id IS the receipt to echo.
    receipts = [
        str(m.get("claim_id") or "") for m in messages if m.get("claim_id") and m.get("recipient_confirmed")
    ]
    if receipts:
        lines.append(
            f"Got these? Echo receipt='{','.join(receipts)}' on your next ai_msg call -- until then "
            "they stay in flight and wait_next hands them out again."
        )
    if not incoming:
        return "\n".join(lines)
    # DRT-12: the ACK is offered FIRST because it is the cheap honest answer.
    # Naming only xaacp_reply pushed an agent that had merely received the
    # message into picking a TERMINAL decision for it.
    lines.append("Acknowledge receipt with ai_msg(mode='xaacp_ack', message_id=..., session_id=..., body=...) -- this does NOT decide it.")
    lines.append("Reply with ai_msg(mode='xaacp_reply', message_id=..., session_id=..., decision=..., body=...).")
    return "\n".join(lines)


# ── Read Gate (#217) ──
# Unread seat messages / unread lane mailbox prompts are BLOCKERS: the
# addressee may not run other tools until the message is read/consumed.
# These are the STORE + CHECK primitives; the admit-time enforcement
# hook lives in the tool-gate layer (host-agnostic UPS path) and calls
# read_gate_check() per tool call. Fail-safe: past TTL a stale message
# auto-clears the block with an audit line, so a stuck/oversized
# message can never permanently brick the agent.

# Mirror of LaneMailboxStore.DEFAULT_TTL_SECONDS (#217 fail-safe).
MSG_READ_GATE_TTL_SECONDS = 15 * 60

# The drain/bind surfaces must never be blocked by the gate, or the
# agent could not read the very message that blocks it. ADDITIVE-only:
# read/drain/bind tools only — never mutation tools.
MSG_GATE_EXEMPT_TOOLS = frozenset(
    {
        "ai_msg",
        "ai_session",
        "session_connect",
        "ai_lane_inbox",
        "ai_notifications_clear",
        "ai_gate_msg",
    },
)


def _normalize_tool_name(tool_name: str) -> str:
    """Strip host MCP prefixes (mcp__aidocs__ai_msg → ai_msg)."""
    name = str(tool_name or "").strip()
    if name.startswith("mcp__"):
        parts = name.split("__")
        if len(parts) >= 3:
            return parts[-1]
    return name


def _audit_event(
    project_root: Path,
    session_id: str,
    *,
    action_kind: str,
    target_entity: str,
    payload: dict,
    event_kind: str = "conductor_comms",
    event_id: str | None = None,
) -> None:
    """Best-effort write to execution_events. Never raises.

    ``event_id``: an optional caller-chosen STABLE id. The ledger inserts
    ``ON CONFLICT(event_id) DO NOTHING``, so repeated writes of one id land
    one row (the XAACP hostile-ingress audit relies on this). None keeps the
    ledger's own content-addressed id, unchanged."""
    try:
        from .execution_index_store import ExecutionIndexStore

        if event_kind == "conductor_comms":
            ExecutionIndexStore().record_event(
                project_root,
                event_kind="conductor_comms",
                source_kind="mcp",
                session_id=session_id,
                action_kind=action_kind,
                target_entity=target_entity,
                status="ok",
                payload=payload,
                event_id=event_id,
            )
            return
        ExecutionIndexStore().record_event(
            project_root,
            event_kind=event_kind,
            source_kind="mcp",
            session_id=session_id,
            action_kind=action_kind,
            target_entity=target_entity,
            status="ok",
            payload=payload,
            event_id=event_id,
        )
    except Exception:
        pass


def msg_read_gate_check(
    project_root: Path,
    *,
    role: str,
    tool_name: str = "",
    ttl_seconds: int | None = None,
) -> dict:
    """Admit-time read-gate for seat messages (#217).

    Returns {"blocked": bool, ...}. BLOCKED when `role` has unread
    role-addressed messages younger than the TTL and `tool_name` is not
    an exempt drain surface. Non-consuming: only an explicit inbox
    drain (msg_inbox / ai_msg) clears the block — the check itself
    never marks a live message read. Messages older than the TTL are
    expired FOR THIS ROLE (msg_reads row + audit line) so a stale
    message cannot brick the agent forever.

    Fail-open only for callers with no seat: the msg gate blocks seat
    inboxes; identity itself is gated fail-closed elsewhere (#215).
    """
    role = str(role or "").strip().lower()
    if role not in MSG_ROLES:
        return {"blocked": False, "reason": "no_seat", "role": role}
    if _normalize_tool_name(tool_name) in MSG_GATE_EXEMPT_TOOLS:
        return {"blocked": False, "reason": "exempt_tool", "role": role}

    ttl = ttl_seconds if ttl_seconds is not None else MSG_READ_GATE_TTL_SECONDS
    cutoff = time.time() - ttl
    live: list[dict] = []
    expired_ids: list[str] = []
    with _connect(project_root) as conn:
        rows = conn.execute(
            "SELECT id, to_roles_json, created_at FROM messages "
            "WHERE direction = 'msg' ORDER BY created_at",
        ).fetchall()
        read_ids = {
            r["message_id"]
            for r in conn.execute(
                "SELECT message_id FROM msg_reads WHERE role = ?",
                (role,),
            ).fetchall()
        }
        for r in rows:
            try:
                targets = json.loads(r["to_roles_json"] or "[]")
            except Exception:
                targets = []
            if role not in targets or r["id"] in read_ids:
                continue
            if float(r["created_at"] or 0) < cutoff:
                expired_ids.append(r["id"])
            else:
                live.append({"id": r["id"], "created_at": r["created_at"]})
        if expired_ids:
            now = time.time()
            conn.executemany(
                "INSERT OR IGNORE INTO msg_reads (message_id, role, read_at) "
                "VALUES (?, ?, ?)",
                [(mid, role, now) for mid in expired_ids],
            )
            conn.commit()
    if expired_ids:
        _audit_event(
            project_root,
            "",
            action_kind="msg_read_gate_expire",
            target_entity=role,
            payload={
                "expired_count": len(expired_ids),
                "message_ids": expired_ids,
                "ttl_seconds": ttl,
            },
        )
    if live:
        return {
            "blocked": True,
            "blocked_by": "unread_messages",
            "role": role,
            "unread_count": len(live),
            "oldest_id": live[0]["id"],
            "expired_count": len(expired_ids),
            "refusal": (
                f"BLOCKED: {len(live)} unread message(s) addressed to your "
                f"seat '{role}'. Read your inbox first: ai_msg(mode='inbox') "
                f"— no other action is permitted until the inbox is drained."
            ),
        }
    return {
        "blocked": False,
        "role": role,
        "expired_count": len(expired_ids),
    }


def lane_read_gate_check(
    project_root: Path,
    *,
    worker_id: str,
    tool_name: str = "",
) -> dict:
    """Admit-time read-gate for the lane mailbox (#217).

    BLOCKED when `worker_id` has a pending (non-expired) mailbox prompt
    and `tool_name` is not an exempt drain/bind surface. Reuses the
    mailbox's own TTL sweep as the fail-safe: stale rows flip to
    'expired' (with the store's audit line) and stop blocking.
    """
    wid = str(worker_id or "").strip()
    if not wid:
        return {"blocked": False, "reason": "no_worker_id"}
    if _normalize_tool_name(tool_name) in MSG_GATE_EXEMPT_TOOLS:
        return {"blocked": False, "reason": "exempt_tool"}
    from .lane_mailbox_store import LaneMailboxStore

    store = LaneMailboxStore()
    store.expire_stale(project_root)
    pending = store.peek(project_root, worker_id=wid)
    if pending is None:
        return {"blocked": False, "worker_id": wid}
    return {
        "blocked": True,
        "blocked_by": "unread_lane_mailbox",
        "worker_id": wid,
        "mailbox_id": pending["mailbox_id"],
        "refusal": (
            f"BLOCKED: an unread lane mailbox prompt (mailbox_id="
            f"{pending['mailbox_id']}) is pending for worker '{wid}'. "
            f"Consume it first — it is injected on your next turn "
            f"(session_connect / ai_lane_inbox drains it); no other "
            f"action is permitted until then."
        ),
    }


def read_gate_check(
    project_root: Path,
    *,
    role: str = "",
    worker_id: str = "",
    tool_name: str = "",
) -> dict:
    """Combined #217 blocker check — seat inbox first, then lane
    mailbox. One call for the admit-time gate.
    """
    if role:
        seat = msg_read_gate_check(project_root, role=role, tool_name=tool_name)
        if seat["blocked"]:
            return seat
    if worker_id:
        lane = lane_read_gate_check(
            project_root, worker_id=worker_id, tool_name=tool_name
        )
        if lane["blocked"]:
            return lane
    return {"blocked": False}


# ── Lane Scope Ask/Grant (#218) ──
# Worker-asks-conductor -> conductor-grants. A lane worker that hits a
# scope wall submits a STRUCTURED ask (it may not self-expand — that
# would be self-escalation); a seat role grants (additive-only, subset
# of the ask) or denies. Delivery: the grant extends lane_scopes AND
# queues a lane-mailbox resume prompt, so it reaches the worker via
# grant+resume today and via live per-worker rows after the
# session-lane-agents-table migration.


def lane_scope_ask(
    project_root: Path,
    *,
    lane_id: str,
    requested_paths: list[str],
    reason: str = "",
    session_id: str = "",
    worker_id: str = "",
    kind: str = "files",
) -> dict:
    """Worker submits a structured scope-expansion ask. BLOCKING per
    #217 — the pending ask is answered by the conductor, not by the
    worker, and the worker waits rather than self-serving.

    WAR D (#452/#218): ``kind`` ∈ {'files', 'tools'} — the same ask
    channel carries request_scope_extension for tool grants; items
    ride in ``requested_paths`` either way (tool names are not
    slash-normalized).
    """
    kind = str(kind or "files").strip().lower()
    if kind not in ("files", "tools"):
        raise ValueError(f"kind must be 'files' or 'tools', got {kind!r}")
    if kind == "files":
        normalized = [
            p.replace("\\", "/").strip()
            for p in (requested_paths or [])
            if str(p).strip()
        ]
    else:
        normalized = [str(p).strip() for p in (requested_paths or []) if str(p).strip()]
    if not normalized:
        raise ValueError("requested_paths must contain at least one item")
    msg_id = str(uuid4())[:12]
    content = json.dumps(
        {
            "requested_paths": normalized,
            "reason": str(reason or ""),
            "worker_id": str(worker_id or ""),
            "kind": kind,
        },
    )
    with _connect(project_root) as conn:
        conn.execute(
            "INSERT INTO messages (id, lane_id, session_id, direction, "
            "category, content, status, created_at) "
            "VALUES (?, ?, ?, 'agent_to_conductor', 'scope_request', ?, "
            "'pending', ?)",
            (msg_id, lane_id, session_id, content, time.time()),
        )
        conn.commit()
    _audit_event(
        project_root,
        session_id,
        action_kind="lane_scope_ask",
        target_entity=lane_id,
        payload={
            "ask_id": msg_id,
            "requested_paths": normalized,
            "worker_id": worker_id,
            "kind": kind,
        },
    )
    return {
        "id": msg_id,
        "status": "pending",
        "lane_id": lane_id,
        "requested_paths": normalized,
        "kind": kind,
    }


def get_pending_scope_asks(project_root: Path, session_id: str = "") -> list[dict]:
    """Conductor-visible list of pending structured scope asks."""
    with _connect(project_root) as conn:
        if session_id:
            rows = conn.execute(
                "SELECT * FROM messages WHERE direction = 'agent_to_conductor' "
                "AND category = 'scope_request' AND status = 'pending' "
                "AND session_id = ? ORDER BY created_at",
                (session_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM messages WHERE direction = 'agent_to_conductor' "
                "AND category = 'scope_request' AND status = 'pending' "
                "ORDER BY created_at",
            ).fetchall()
    out: list[dict] = []
    for r in rows:
        try:
            body = json.loads(r["content"])
        except Exception:
            continue  # legacy free-text scope_request — not structured
        if not isinstance(body, dict) or "requested_paths" not in body:
            continue
        out.append(
            {
                "id": r["id"],
                "lane_id": r["lane_id"],
                "session_id": r["session_id"],
                "requested_paths": list(body.get("requested_paths") or []),
                "reason": str(body.get("reason") or ""),
                "worker_id": str(body.get("worker_id") or ""),
                "kind": str(body.get("kind") or "files"),
                "created_at": r["created_at"],
            },
        )
    return out


def lane_scope_grant(
    project_root: Path,
    ask_id: str,
    *,
    granter_role: str,
    grant: bool = True,
    granted_paths: list[str] | None = None,
    reason: str = "",
) -> dict:
    """Seat-only resolution of a structured scope ask (#218).

    Fail-closed: only a seat role (MSG_ROLES) may grant — a worker
    granting its own ask is self-escalation and is refused. Grants are
    additive-only and must be a subset of the requested paths (a grant
    can narrow the ask, never smuggle extra scope). On grant:
    lane_scopes is extended, the gate's known_exact_paths gets the
    paths (best-effort), the ask is answered, and a resume prompt is
    queued in the worker's lane mailbox for delivery.
    """
    granter = str(granter_role or "").strip().lower()
    if granter not in MSG_ROLES:
        return {
            "granted": False,
            "blocked_by": "not_a_seat",
            "reason": (
                f"granter_role '{granter_role}' is not a seat "
                f"({list(MSG_ROLES)}); workers may not grant their own "
                f"scope — route the ask to the conductor."
            ),
            "ask_id": ask_id,
        }
    with _connect(project_root) as conn:
        row = conn.execute(
            "SELECT * FROM messages WHERE id = ? AND category = 'scope_request'",
            (ask_id,),
        ).fetchone()
    if row is None:
        return {"granted": False, "blocked_by": "ask_not_found", "ask_id": ask_id}
    if row["status"] != "pending":
        return {
            "granted": False,
            "blocked_by": "already_resolved",
            "ask_id": ask_id,
            "status": row["status"],
        }
    try:
        body = json.loads(row["content"])
        requested = [str(p) for p in (body.get("requested_paths") or [])]
    except Exception:
        return {"granted": False, "blocked_by": "malformed_ask", "ask_id": ask_id}
    lane_id = row["lane_id"]
    session_id = row["session_id"]
    worker_id = str(body.get("worker_id") or "")

    if not grant:
        answer_question(
            project_root,
            ask_id,
            f"SCOPE DENIED by {granter}: {reason or 'no reason given'}",
        )
        _audit_event(
            project_root,
            session_id,
            action_kind="lane_scope_deny",
            target_entity=lane_id,
            payload={"ask_id": ask_id, "granted_by": granter, "reason": reason},
        )
        return {
            "granted": False,
            "denied": True,
            "ask_id": ask_id,
            "lane_id": lane_id,
            "granted_by": granter,
        }

    to_grant = [
        p.replace("\\", "/").strip()
        for p in (granted_paths if granted_paths is not None else requested)
        if str(p).strip()
    ]
    outside = [p for p in to_grant if p not in requested]
    if outside:
        # Refuse WITHOUT consuming the ask — a corrected grant may follow.
        return {
            "granted": False,
            "blocked_by": "paths_outside_ask",
            "ask_id": ask_id,
            "outside_paths": outside,
            "reason": "granted_paths must be a subset of the requested paths",
        }
    if not to_grant:
        return {
            "granted": False,
            "blocked_by": "empty_grant",
            "ask_id": ask_id,
            "reason": "nothing to grant — use grant=False to deny",
        }

    # Additive-only scope extension for this lane.
    with _connect(project_root) as conn:
        for p in to_grant:
            conn.execute(
                "INSERT OR IGNORE INTO lane_scopes "
                "(lane_id, session_id, file_path) VALUES (?, ?, ?)",
                (lane_id, session_id, p),
            )
        conn.commit()

    # Best-effort: unblock the read gate's known_exact_paths too.
    try:
        from .query_gate import QueryGateStore

        store = QueryGateStore()
        state = store.get(project_root, session_id)
        known = list(state.get("known_exact_paths") or [])
        changed = False
        for p in to_grant:
            if p not in known:
                known.append(p)
                changed = True
        if changed:
            store.set(project_root, session_id, known_exact_paths=known)
    except Exception:
        pass

    answer_question(
        project_root,
        ask_id,
        f"SCOPE GRANTED by {granter}: {', '.join(to_grant)} added to lane "
        f"'{lane_id}' scope.",
    )

    # Delivery: env scope is frozen at spawn, so land a resume prompt.
    if worker_id:
        try:
            from .lane_mailbox_store import LaneMailboxStore

            LaneMailboxStore().put(
                project_root,
                worker_id=worker_id,
                session_id=session_id,
                prompt=(
                    f"SCOPE GRANTED by {granter}: {', '.join(to_grant)} "
                    f"added to lane '{lane_id}' scope (ask {ask_id}). "
                    f"Resume your task with the expanded scope."
                ),
                author_session_id=session_id or None,
            )
        except Exception:
            pass

    _audit_event(
        project_root,
        session_id,
        action_kind="lane_scope_grant",
        target_entity=lane_id,
        payload={
            "ask_id": ask_id,
            "granted_paths": to_grant,
            "granted_by": granter,
            "worker_id": worker_id,
        },
    )
    return {
        "granted": True,
        "ask_id": ask_id,
        "lane_id": lane_id,
        "granted_paths": to_grant,
        "granted_by": granter,
        "worker_id": worker_id,
    }

def lane_grant_scope(
    project_root: Path,
    *,
    session_id: str,
    lane_id: str,
    kind: str,
    items: list[str],
    granted_by: str = "conductor",
    reason: str = "",
) -> dict:
    """WAR D (#452/#218): conductor-side additive widening of a lane's
    query-gate columns — the SAME columns the spawn path stamps.

    kind='files' → lane_exact_paths (+ lane_scopes registration for
    cross-lane conflict detection); kind='tools' → lane_extra_tools
    (EXTENSION of the declared toolset, never a replacement). Deny is
    a reply message with no state change — callers that deny simply
    do not call this. Audited as lane_grant_scope with attribution.
    """
    kind = str(kind or "").strip().lower()
    if kind not in ("files", "tools"):
        return {
            "granted": False,
            "blocked_by": "invalid_kind",
            "reason": f"kind must be 'files' or 'tools', got {kind!r}",
        }
    if kind == "files":
        clean = [str(p).replace("\\", "/").strip() for p in (items or []) if str(p).strip()]
    else:
        clean = [str(p).strip() for p in (items or []) if str(p).strip()]
    if not clean:
        return {
            "granted": False,
            "blocked_by": "empty_grant",
            "reason": "items must contain at least one entry",
        }
    if not str(lane_id or "").strip():
        return {"granted": False, "blocked_by": "missing_lane_id", "reason": "lane_id required"}

    from .query_gate import QueryGateStore

    store = QueryGateStore()
    state = store.get(project_root, session_id)
    if kind == "files":
        current = list(state.get("lane_exact_paths") or [])
        added = [p for p in clean if p not in current]
        if added:
            store.set(
                project_root,
                session_id,
                lane_exact_paths=[*current, *added],
            )
        # Keep the cross-lane conflict registry in sync (additive).
        with _connect(project_root) as conn:
            for p in clean:
                conn.execute(
                    "INSERT OR IGNORE INTO lane_scopes "
                    "(lane_id, session_id, file_path) VALUES (?, ?, ?)",
                    (lane_id, session_id, p),
                )
            conn.commit()
        column = "lane_exact_paths"
    else:
        current = list(state.get("lane_extra_tools") or [])
        added = [t for t in clean if t not in current]
        if added:
            store.set(
                project_root,
                session_id,
                lane_extra_tools=[*current, *added],
            )
        column = "lane_extra_tools"

    _audit_event(
        project_root,
        session_id,
        action_kind="lane_grant_scope",
        target_entity=lane_id,
        payload={
            "kind": kind,
            "items": clean,
            "added": added,
            "column": column,
            "granted_by": granted_by,
            "reason": str(reason or ""),
        },
    )
    return {
        "granted": True,
        "lane_id": lane_id,
        "session_id": session_id,
        "kind": kind,
        "items": clean,
        "added": added,
        "column": column,
    }


_XAACP_PROTOCOL = "xaacp/1"
# #1104: ONE AUTHORITY for decision / terminal / ack states, owned by the
# stream that delivers them. The writer here and the reader in xaacp_stream
# used to keep two hand-written lists.
from . import xaacp_stream as _xaacp_stream_states  # noqa: E402 -- stdlib-only module, no cycle

_XAACP_DECISIONS = _xaacp_stream_states.DECISIONS
_XAACP_TERMINAL = _xaacp_stream_states.TERMINAL
#: DRT-12 — ACK IS DELIBERATELY ABSENT FROM BOTH SETS ABOVE. Every member of
#: `_XAACP_DECISIONS` is terminal, which is the whole defect: `accepted` could
#: not mean "received, I own this", because the same message could then never
#: reach `completed` or `blocked`. Acknowledgement is therefore NOT a decision
#: and NOT a status -- it is its own non-terminal fact in its own columns
#: (`acked_at` / `acked_by` / `ack_body`). Adding "acked" to either set would
#: re-conflate exactly the three facts this separates:
#:
#:     delivered/read  !=  acknowledged responsibility  !=  eventual outcome
#:
#: The status returned by the ack surface, so nothing has to re-type it.
XAACP_ACK_STATUS = _xaacp_stream_states.ACKED

# ── ONE DELIVERY TRUTH ──
#
# "IS THIS MESSAGE STILL OUTSTANDING FOR ITS ADDRESSEE" had THREE rival
# definitions over one table, and they disagreed about whether a message
# existed:
#
#   xaacp_inbox(unread_only=True)   no `msg_reads` row  (read flag)
#   xaacp_wait_next(after_cursor=0) no `msg_reads` row, then baseline the
#                                   cursor to MAX(rowid) if none was found
#   xaacp_reply                     `decision_status or status` not terminal
#
# The notification rail (notification_injector.py) is a REPORTER: it surfaces
# routed traffic on an unrelated tool result as the portable delivery floor.
# It read the inbox with `mark_read=True`, so merely ANNOUNCING a message
# stamped the read flag -- and the two surfaces whose whole job is delivery
# both went quiet, while `xaacp_reply` still answered it. Worse, wait_next
# then baselined its durable cursor PAST the message's rowid, so the delivery
# became permanently unreachable for that waiter. A reporting surface had
# consumed a delivery.
#
# This is the DRT-12 defect class on the transport side: READ-TRACKING AND
# DECISION-TRACKING ARE NOT THE SAME FACT. A message that has been seen is
# not a message that has been answered.
#
# So delivery keys off OUTSTANDING, defined once, here, and derived from
# `_XAACP_TERMINAL` so a new terminal state can never be forgotten by one
# surface and honoured by another. `msg_reads` survives as what it actually
# is -- an audit trail of who looked -- and no longer decides visibility.
_XAACP_OUTSTANDING_SQL = (
    "COALESCE(NULLIF(m.decision_status, ''), NULLIF(m.status, ''), 'pending') "
    "NOT IN (" + ",".join("?" * len(_XAACP_TERMINAL)) + ")"
)
#: Bind params for :data:`_XAACP_OUTSTANDING_SQL`. Sorted so the SQL text is
#: stable across processes (statement-cache friendly, and diffable in a log).
_XAACP_OUTSTANDING_PARAMS: tuple[str, ...] = tuple(sorted(_XAACP_TERMINAL))


# `xaacp_is_outstanding` USED TO LIVE HERE as "the Python twin of
# _XAACP_OUTSTANDING_SQL", justified as stopping a row-holding caller from
# re-deriving the rule. It was removed 2026-09-12 because it had ZERO
# references of any kind -- not one production caller, not one test -- so it
# prevented nothing. A twin nobody consults is not a second definition being
# kept honest; it is a second definition free to drift.
#
# The rule still has exactly one home per question it answers:
#   * the ROW-level question (COALESCE over decision_status / status /
#     'pending') is `_XAACP_OUTSTANDING_SQL`, used at the three query sites;
#   * the SCALAR question ("is this one already-resolved value terminal?") is
#     `_XAACP_TERMINAL` membership, used directly at the four call sites below.
# Both read the SAME frozenset, which is what makes a new terminal state
# impossible for one of them to forget.


_XAACP_MODES = frozenset({
    "xaacp_send", "xaacp_inbox", "xaacp_reply", "xaacp_wait", "xaacp_cancel",
    "xaacp_directory", "xaacp_ack", "wait_next",
    # #1095 step 4 (r0b2 804329fc-66d): the ONE explicit attach act.
    "xaacp_attach",
    # The exact-ID full read a tool-result pointer names.
    "xaacp_read",
    # The pure, paged subject list (id/created_at/sender/subject/state).
    "xaacp_subjects",
    # #1226 Lane 1: the caller's durable MCP Events wake binding.
    "wake_enroll",
    # Q1, operator decision: the agent may pause, unpause or deactivate its OWN wake.
    "wake_pause", "wake_unpause", "wake_deactivate",
    # The caller sets/clears its OWN cosmetic nickname. (Ranks have no mode:
    # they are operator-assigned through xaacp_ranks.apply_operator_rank.)
    "xaacp_nickname",
})


def _xaacp_current_host_session_id() -> str:
    try:
        from .mcp_server_runtime_helpers import current_calling_host_session_id

        return str(current_calling_host_session_id() or "").strip()
    except Exception:
        return ""


def _xaacp_role_route_for_host(
    project_root: Path,
    host_session_id: str,
) -> dict[str, str]:
    """Resolve one seat actor's XAACP route -- IF that seat applies here.

    THE SEAT ROW IS SCOPE, NEVER THE CALLER'S SESSION (#880 phase 5, fixed
    2026-09-02). Until then this read the caller's work session STRAIGHT OFF
    ``msg_role_map.session_id`` and consulted the canonical per-conductor
    binding only when that column was EMPTY. A non-empty STALE scope was
    therefore never re-checked, and it outranked an explicit
    ``ai_session(connect)`` for as long as the row existed:

        seat entered on phoenix  ->  msg_role_map[H].session_id = phoenix
        connect H -> ubermega    ->  canonical binding is ubermega
        XAACP caller route       ->  still answered phoenix, forever

    MEASURED 2026-09-01: ``ai_whoami`` reported ``ubermega`` while ``ai_msg``
    refused with ``bound_session_id: phoenix`` -- and ``ai_seat(enter)``, the
    one tool that rewrites this very row, was itself refused by the stale row
    it would have rewritten. The remedy sat downstream of the defect.

    SO THE SESSION NOW COMES FROM THE ONE AUTHORITY, unconditionally, exactly
    as the unseated sibling ``_xaacp_bound_agent_route`` already resolves it.
    The row is then asked only what it is entitled to answer -- WHICH SESSION
    THIS SEAT IS FOR -- through ``seat_scope_matches``, whose docstring
    already stated this rule for two earlier readers that threw the scope
    away. This one did the inverse; same column, third misreading.

    A SCOPED SEAT IS NEVER MOVED. When the caller is on another session the
    seat simply does not apply: the caller is UNSEATED there (falling through
    to the bound-agent route) and may take a seat explicitly. Silently
    re-pointing the row would make a phoenix conductor materialise in
    ubermega without anyone ever entering that seat.

    A BLANK SCOPE IS NOT A SEAT, and this function no longer treats it as one.
    Legacy ``cerberus_role_map`` rows copied ``(host_session_id, role)`` and
    nothing else; ``seat_scope_matches`` calls them "a CONDUCTOR OF NO SESSION"
    that "cannot answer a question they were never scoped to answer". The first
    cut of this fix let such a row adopt the caller's session and stamped it
    back -- READ-TIME AUTHORITY CREATION, a read that mints a seat nobody
    entered. Those rows stay stored and stay UNSEATED; only
    ``ai_seat(enter/co-enter)`` scopes a seat. THIS FUNCTION NEVER WRITES THAT
    COLUMN.
    """
    hsid = str(host_session_id or "").strip()
    if not hsid:
        return {}
    with _connect(project_root) as conn:
        row = conn.execute(
            "SELECT host_session_id, role, actor_id, session_id, host_kind "
            "FROM msg_role_map WHERE host_session_id = ?",
            (hsid,),
        ).fetchone()
    if row is None or str(row["role"] or "") not in MSG_ROLES:
        return {}

    role = str(row["role"] or "").strip()
    actor_id = str(row["actor_id"] or "").strip()
    # NOT `session_id`. Naming it for what it is was half the bug: the column
    # is the seat's scope, and calling it the session invited every reader to
    # treat it as the caller's.
    seat_scope = str(row["session_id"] or "").strip()
    host_kind = str(row["host_kind"] or "").strip()
    if not host_kind:
        try:
            from .mcp_server_runtime_helpers import current_calling_host_kind

            host_kind = str(current_calling_host_kind() or "").strip()
        except Exception:
            host_kind = ""
    if not actor_id:
        try:
            from .mcp_server_runtime_helpers import current_calling_agent_context_id

            actor_id = str(
                current_calling_agent_context_id(project_root) or ""
            ).strip()
        except Exception:
            actor_id = ""
    if not actor_id and host_kind:
        try:
            from .agent_memory_epoch import derive_agent_context_id

            actor_id = derive_agent_context_id(
                host_kind=host_kind,
                project_root=project_root,
                host_session_id=hsid,
            )
        except Exception:
            actor_id = ""

    # THE CALLER'S SESSION FROM THE MANAGED BINDING -- always, never from the
    # row. An unresolvable binding stays unresolved: identity has no fallback
    # (project rule 2026-08-23), so a stranger resolves to nothing rather than
    # to whatever a seat row happens to remember.
    #
    # THE ONE CANONICAL AUTHORITY, since #1001 (Landing 2 of #880, 2026-09-03).
    # For a known host id `get_mode` resolves the per-conductor row and
    # nothing else: the `_heal_chain_attested_binding` path that could
    # manufacture a missing row from the project singleton is retired, so a
    # caller with no row resolves to nothing here and the dispatcher names
    # the missing binding and ai_session(mode='connect') as the remedy.
    session_id = ""
    try:
        from .managed_mode_service import ManagedModeService, resolve_managed_session

        session_id = resolve_managed_session(
            ManagedModeService(),
            project_root,
            host_session_id=hsid,
        )
    except Exception:
        logger.exception("XAACP seat session resolution failed")
        return {}

    # A SEAT MAY CONFIRM A BINDING, NEVER SUPPLY ONE (#1014, law
    # promoted-cc6c4ac686ee: "no layer may invent, inherit, heal, or
    # substitute identity from a broader layer"). fefb1f96f kept a second arm
    # here -- "binding absent -> an explicitly entered seat answers for its
    # own scope" -- to keep four suites green whose hosts never ran
    # ai_session(connect). That arm read `msg_role_map.session_id` AS the
    # caller's session: a substitution. A seat is a ROLE fact about a
    # session; a caller with no managed binding has selected NO session, and
    # nothing a role row remembers can select one for it. Those suites now
    # write the binding in their setup, which is what a real host does.
    #
    # So there is exactly ONE question left for the row: does this seat's
    # scope match the session the binding proves? No binding -> {} and the
    # dispatcher names the missing binding and ai_session(mode='connect').
    # Mismatch -> {} and the caller is UNSEATED there (bound-agent route,
    # #732). A BLANK SCOPE SEATS NOBODY: `seat_scope_matches` refuses it, so
    # a legacy `cerberus_role_map` row stays stored and stays unseated.
    if not session_id or not seat_scope_matches(seat_scope, session_id):
        return {}

    # The scope is now provably EQUAL to session_id, so the UPDATE below cannot
    # move it -- it only heals actor_id / host_kind. There is deliberately no
    # branch that writes a scope this function derived.
    if actor_id and (
        actor_id != str(row["actor_id"] or "").strip()
        or host_kind != str(row["host_kind"] or "").strip()
    ):
        with _connect(project_root) as conn:
            conn.execute(
                "UPDATE msg_role_map SET actor_id=?, session_id=?, host_kind=?, "
                "updated_at=? WHERE host_session_id=?",
                (actor_id, session_id, host_kind, time.time(), hsid),
            )
            conn.commit()
    if not actor_id:
        return {}
    return {
        "actor_id": actor_id,
        "session_id": session_id,
        "lane_id": "",
        "actor_kind": "seat",
        "role": role,
        "host_session_id": hsid,
    }


def _xaacp_bound_agent_route(
    project_root: Path,
    host_session_id: str,
    *,
    host_agent_id: str | None = None,
) -> dict[str, str]:
    """Route for a BOUND caller that holds no seat (#732).

    THE CLOSED LOOP THIS OPENS. `msg_send` refuses an unseated caller and names
    `ai_msg(mode='xaacp_send', ...)` as the way to reach its own conductor. That
    call resolved non-worker callers through `_xaacp_role_route_for_host`, which
    returns {} with no `msg_role_map` row -- and `msg_role_map` is written by
    exactly one thing, ai_seat(mode='enter'), which the SAME refusal explicitly
    forbids ("taking it would evict the sitting conductor"). Escape hatch and
    locked door, one key, and the caller told not to pick it up. Law 311bf3e6.

    NO AUTHORITY IS CONFERRED, which is why this is safe:
      * `role` stays EMPTY and actor_kind is 'agent', never 'seat' -- an
        unseated caller still cannot post AS a seat, and that refusal is correct
        and untouched. xaacp_directory documents this shape itself: "handles
        only, no authority conferred".
      * the actor id is DERIVED from the caller's own host session, never
        supplied by the caller, so no actor can be impersonated.
      * an ACTIVE managed-mode binding is required, so a stranger with no
        canonical session still resolves to nothing and stays fail-closed.

    `_xaacp_role_route_for_host` already derives both halves this way; it just
    discarded them when the row was missing instead of when the IDENTITY was.
    """
    hsid = str(host_session_id or "").strip()
    if not hsid:
        return {}
    session_id = ""
    try:
        from .managed_mode_service import ManagedModeService, resolve_managed_session

        session_id = resolve_managed_session(
            ManagedModeService(), project_root, host_session_id=hsid
        )
    except Exception:
        logger.exception("XAACP bound-agent session resolution failed")
        return {}
    if not session_id:
        return {}
    actor_id = ""
    try:
        from .mcp_server_runtime_helpers import current_calling_agent_context_id
        actor_id = str(current_calling_agent_context_id(project_root) or "").strip()
    except Exception:
        actor_id = ""
    if not actor_id:
        try:
            from .agent_memory_epoch import derive_agent_context_id
            from .mcp_server_runtime_helpers import current_calling_host_kind

            host_kind = str(current_calling_host_kind() or "").strip()
            if host_kind:
                actor_id = derive_agent_context_id(
                    host_kind=host_kind,
                    project_root=project_root,
                    host_session_id=hsid,
                )
        except Exception:
            actor_id = ""
    if not actor_id:
        return {}
    # #1007: THE SUBAGENT AXIS. A request that proved a host_agent_id (the CC
    # per-subagent `agent_id`, delivered by the hook stamp or the call claim
    # the daemon took) is a DIFFERENT actor from the conductor whose
    # host_session_id it inherits. Its aidocs_actor_id is the stable
    # agent_context_id derived WITH agent_id -- second-layer, unforgeable from
    # host_session_id (agent_memory_epoch). No host_agent_id ⇒ the conductor's
    # actor, byte for byte as before.
    # #1307: `host_agent_id=""` asks for the MAIN-thread route of this host
    # session explicitly (the parent of a subagent); None reads this request.
    if host_agent_id is None:
        host_agent_id = _xaacp_current_host_agent_id()
    if host_agent_id:
        try:
            from .agent_memory_epoch import derive_agent_context_id as _derive
            from .agent_memory_epoch import resolve_host_identity as _resolve

            host_kind, _ = _resolve(project_root=project_root)
            child = _derive(
                host_kind=host_kind,
                project_root=project_root,
                host_session_id=hsid,
                agent_id=host_agent_id,
            )
        except Exception:
            child = ""
        if not child:
            return {}
        sub_route = {
            "actor_id": child,
            "session_id": session_id,
            "lane_id": "",
            "actor_kind": "subagent",
            "role": "",
            "host_session_id": hsid,
            "host_agent_id": host_agent_id,
        }
        # #1236: only a window-derived axis is labelled, so every route that
        # existed before (hostAgent, hook stamp) stays byte-identical.
        if _xaacp_host_agent_provenance() == _XAACP_AXIS_WINDOW:
            sub_route["host_agent_provenance"] = _XAACP_AXIS_WINDOW
        return sub_route
    return {
        "actor_id": actor_id,
        "session_id": session_id,
        "lane_id": "",
        "actor_kind": "agent",
        "role": "",
        "host_session_id": hsid,
    }


def _xaacp_current_host_agent_id() -> str:
    """The CC per-subagent id THIS request proved, or "" (no fallback rung)."""
    try:
        from .mcp_server_runtime_helpers import current_calling_agent_id

        return str(current_calling_agent_id() or "").strip()
    except Exception:
        return ""


#: #1236 provenance labels (mirrors the gate's; "host_hook" is the local
#: CC hook stamp, which never crosses the WebMCP boundary).
_XAACP_AXIS_WINDOW = "windowId"
_XAACP_AXIS_HOST_HOOK = "host_hook"
#: Values that switch the web run-axis flag on (the same set the gate reads).
_RUN_AXIS_FLAG_ON = frozenset({"1", "true", "yes", "on"})


def _xaacp_host_agent_provenance() -> str:
    """Where THIS request's host-agent axis came from, or "" when it has none.

    On the gate the attribution stamped at the capture point carries it (the
    same ``derive_host_agent_axis`` call that produced the agent id); with no
    web attribution the axis can only be the local hook stamp.
    """
    if not _xaacp_current_host_agent_id():
        return ""
    try:
        from .mcp_server_runtime_helpers import current_request_web_attribution

        att = current_request_web_attribution()
    except Exception:
        att = None
    if isinstance(att, dict):
        return str(att.get("host_agent_axis_provenance") or "").strip() or "unattributed"
    return _XAACP_AXIS_HOST_HOOK


def xaacp_web_run_axis_unavailable(project_root: Path, host_session_id: str = "") -> bool:
    """#1236 FAIL CLOSED: a web run whose window axis is unusable.

    True only with the run-axis flag ON, on a ``web_mcp`` request that carries
    NO host-agent axis, when EITHER
      * this request CLAIMED a windowId that could not be classified
        (sessionId missing/blank, windowId malformed) -- refused even before
        any window actor exists, so it never reaches the legacy mailbox; or
      * this host session already holds a window-derived subagent actor (a
        run that lost its axis mid-run would otherwise get the parent's or a
        sibling's mailbox).
    Flag off, or no windowId and no prior window actor: False, so today's
    behaviour is untouched. The guarantee is limited to HONEST host-supplied
    runs: the claims are client-asserted, so this is namespace separation,
    not adversarial isolation between runs of one user. Read-only.
    """
    if _xaacp_current_host_agent_id():
        return False
    # The axis is the gate's (webmcp_identity, private), reached through the
    # gate-hooks seam. NEVER FAIL OPEN: "unavailable" (True) is the refusal.
    #   * no hook, no boot marker, flag off  -> a public build: axis off, False;
    #   * no hook on a BOOTED gate, or with the flag on -> the guard cannot be
    #     answered, so it refuses (True), never allows;
    #   * a hook that raises or returns a malformed answer -> refuses (True).
    try:
        from .mcp_server_runtime_helpers import (
            current_calling_host_kind,
            current_request_web_attribution,
        )
        from . import gate_hooks
        from .host_identity_wire import WEB_RUN_AXIS_ENV

        flag_on = str(os.environ.get(WEB_RUN_AXIS_ENV) or "").strip().lower() in _RUN_AXIS_FLAG_ON
        _axis_hook = gate_hooks.get(gate_hooks.WEB_RUN_AXIS)
        if _axis_hook is None:
            if gate_hooks.gate_booted() or flag_on:
                logger.error(
                    "XAACP web run-axis guard unavailable (no %s hook; booted=%s, flag=%s); "
                    "failing closed", gate_hooks.WEB_RUN_AXIS, gate_hooks.gate_booted(), flag_on,
                )
                return True
            return False
        axis = _axis_hook()
    except Exception:
        logger.exception("XAACP web run-axis guard failed; failing closed")
        return True
    if axis is None:
        # The hook says the axis is off. With the flag ON that contradicts the
        # configuration, so the guard refuses rather than allow.
        if flag_on:
            logger.error(
                "XAACP web run-axis guard: %s hook answered off while %s is on; failing closed",
                gate_hooks.WEB_RUN_AXIS, WEB_RUN_AXIS_ENV,
            )
            return True
        return False
    if not isinstance(axis, dict) or any(
        not isinstance(axis.get(k), str) or not axis.get(k)
        for k in ("host_kind", "primary", "unclassified", "agent_prefix")
    ):
        logger.error("XAACP web run-axis hook returned a malformed answer; failing closed")
        return True
    AXIS_PROVENANCE_PRIMARY = axis["primary"]
    AXIS_PROVENANCE_UNCLASSIFIED = axis["unclassified"]
    WEB_RUN_AGENT_PREFIX = axis["agent_prefix"]
    if str(current_calling_host_kind() or "").strip() != axis["host_kind"]:
        return False
    att = current_request_web_attribution()
    provenance = str((att or {}).get("host_agent_axis_provenance") or "") if isinstance(att, dict) else ""
    if provenance == AXIS_PROVENANCE_UNCLASSIFIED:
        return True
    # The PROVEN primary-window shape (windowId == <sessionId>:0, classified
    # at the capture point) is the main chat: exempt from the lost-axis guard
    # below, so it keeps its legacy actor after children attach. ONLY that
    # shape -- a missing or malformed claim never reaches this exemption.
    if provenance == AXIS_PROVENANCE_PRIMARY:
        return False
    hsid = str(host_session_id or "").strip() or _xaacp_current_host_session_id()
    if not hsid or not _db_path(project_root).exists():
        return False
    try:
        with _connect(project_root) as conn:
            row = conn.execute(
                "SELECT 1 FROM xaacp_actors WHERE host_session_id = ? "
                "AND substr(host_agent_id, 1, ?) = ? LIMIT 1",
                (hsid, len(WEB_RUN_AGENT_PREFIX), WEB_RUN_AGENT_PREFIX),
            ).fetchone()
    except Exception:
        logger.exception("XAACP web run-axis check failed; failing closed")
        return True
    return row is not None


def _xaacp_run_axis_audit(
    project_root: Path,
    session_id: str,
    *,
    action_kind: str,
    actor_id: str = "",
    actor_kind: str = "",
    host_session_id: str = "",
    host_agent_id: str = "",
    axis_provenance: str = "",
) -> None:
    """#1236 audit: the DERIVED actor and its claim provenance, recorded apart
    from the VERIFIED principal. Never the raw window claim. Best-effort."""
    import hashlib as _hashlib

    try:
        from .mcp_server_runtime_helpers import current_request_web_attribution

        att = current_request_web_attribution() or {}
    except Exception:
        att = {}
    payload = {
        "actor_id": actor_id,
        "actor_kind": actor_kind,
        "host_session_id": host_session_id,
        "host_agent_id": host_agent_id,
        "axis_provenance": axis_provenance,
        "verified_principal": str(att.get("principal") or ""),
        "claims_are_unauthenticated": True,
    }
    event_id = None
    if actor_id:
        event_id = "xaacp-webrun-" + _hashlib.sha256(
            f"{action_kind}\x00{session_id}\x00{actor_id}".encode("utf-8")
        ).hexdigest()[:32]
    _audit_event(
        project_root,
        session_id,
        action_kind=action_kind,
        target_entity=actor_id or host_session_id,
        payload=payload,
        event_id=event_id,
    )


def xaacp_web_run_axis_audit_rows(project_root: Path, *, session_id: str) -> list[dict]:
    """Read back the #1236 attach audit payloads for one session (newest first)."""
    try:
        from .execution_index_store import ExecutionIndexStore

        events = ExecutionIndexStore().list_events(
            project_root, query="xaacp_web_run_axis_attach", session_id=session_id, limit=200
        )
    except Exception:
        return []
    return [
        dict(e.get("payload") or {})
        for e in events
        if str(e.get("action_kind") or "") == "xaacp_web_run_axis_attach"
    ]


def xaacp_describe_caller(project_root: Path) -> dict:
    """READ-ONLY observability (#1236): the host-agent axis and the effective
    XAACP actor THIS request resolves to, with a resolution status. Registers,
    binds and grants nothing; ai_whoami (gate and local) renders it."""
    agent = _xaacp_current_host_agent_id()
    hsid = _xaacp_current_host_session_id()
    out: dict = {
        "host_agent_axis": {
            "present": bool(agent),
            "provenance": _xaacp_host_agent_provenance(),
            "host_agent_id": agent,
        },
        "actor": {},
        "status": "",
        "source": (
            "xaacp_resolve_caller_route(project_root) for THIS request -- the "
            "same resolver every XAACP surface uses; host_agent_id is the derived "
            "axis (aidocs/hostAgent claim, local host hook, or a principal-"
            "composed digest of the windowId claim), never a raw claim."
        ),
    }
    if not hsid:
        out["status"] = "no_host_session"
        return out
    if xaacp_web_run_axis_unavailable(project_root, hsid):
        out["status"] = "subagent_identity_unavailable"
        return out
    try:
        route = xaacp_resolve_caller_route(project_root)
    except Exception as exc:  # noqa: BLE001 -- a diagnostic must never raise
        out["status"] = f"error:{type(exc).__name__}"
        return out
    actor_id = str(route.get("actor_id") or "").strip()
    session_id = str(route.get("session_id") or "").strip()
    if not actor_id:
        out["status"] = "unresolved"
        return out
    attached = False
    if _db_path(project_root).exists():
        try:
            attached = _xaacp_actor_attached(project_root, actor_id, session_id)
        except Exception:
            attached = False
    out["actor"] = {
        "actor_id": actor_id,
        "actor_kind": str(route.get("actor_kind") or ""),
        "session_id": session_id,
        "lane_id": str(route.get("lane_id") or ""),
        "attached": attached,
    }
    out["status"] = "resolved"
    return out


def xaacp_resolve_caller_route(project_root: Path) -> dict[str, str]:
    """Resolve one canonical actor + session/lane route; fail closed."""
    host_session_id = _xaacp_current_host_session_id()
    if not host_session_id:
        return {}
    # #1236: a web run that lost its window axis mid-run resolves to NOTHING --
    # never to the host session's legacy (parent/sibling-shared) actor.
    if xaacp_web_run_axis_unavailable(project_root, host_session_id):
        return {}
    # #1007: a subagent shares its parent's host_session_id, which is the key
    # of the worker rows and of msg_role_map. It holds no lane and NO SEAT of
    # its own -- the parent's seat must not be inherited by the accident of a
    # shared key -- so it resolves ONLY through the bound-agent route.
    if _xaacp_current_host_agent_id():
        return _xaacp_bound_agent_route(project_root, host_session_id)
    return _xaacp_main_thread_route(project_root, host_session_id)


def _xaacp_main_thread_route(project_root: Path, host_session_id: str) -> dict[str, str]:
    """The route a host session's MAIN thread resolves to (no subagent axis).

    Extracted from `xaacp_resolve_caller_route` unchanged, so the caller ladder
    (lane worker -> seat -> bound agent) and #1307's `parent` alias are ONE
    rule: the parent of a subagent is exactly the actor its host session's main
    thread parks and reads as. Never reached with a caller-supplied host.
    """
    try:
        from .session_lane_agents_store import SessionLaneAgentsStore

        matches = [
            row
            for row in SessionLaneAgentsStore().get_all_lane_agents(project_root)
            if str(row.get("host_session_id") or "").strip() == host_session_id
        ]
        if len(matches) == 1:
            row = matches[0]
            actor_id = str(row.get("worker_id") or "").strip()
            session_id = str(row.get("session_id") or "").strip()
            lane_id = str(row.get("lane_id") or "").strip()
            if actor_id and session_id and lane_id:
                return {
                    "actor_id": actor_id,
                    "session_id": session_id,
                    "lane_id": lane_id,
                    "actor_kind": "worker",
                    "role": "",
                    "host_session_id": host_session_id,
                    "agent_context_id": str(
                        row.get("agent_context_id") or ""
                    ).strip(),
                }
        if len(matches) > 1:
            return {}
    except Exception:
        logger.exception("XAACP worker route resolution failed")
        return {}
    seat_route = _xaacp_role_route_for_host(project_root, host_session_id)
    if seat_route:
        return seat_route
    # #732: a caller bound to a session but holding no seat is EXACTLY who the
    # seat refusal routes here. Falling through to {} made the named remedy
    # refuse identically to the channel it was substituting for.
    return _xaacp_bound_agent_route(project_root, host_session_id, host_agent_id="")


#: #1307: the ONE spelling of the derived parent address. Any decorated form
#: (`parent:<id>`, `parent@<id>`, `parent/<id>`) is an attempt to SUPPLY the
#: parent's identity and is refused; identity is never an argument.
XAACP_PARENT_ALIAS = "parent"
_XAACP_PARENT_DECORATIONS = (":", "@", "/", "#", "=")
#: #1309 r2: the message kinds that ASK the parent for something (an answer,
#: a decision, a review). Only these, sent by a subagent through the resolved
#: `parent` alias, are stored receipt_required; an info / status / report to
#: the parent -- and every sibling or direct-id send -- stays read-on-render.
_XAACP_PARENT_REQUEST_KINDS = frozenset({"request", "question", "ask", "review", "approval", "proposal"})


def _xaacp_send_delivery_class(*, parent_alias: bool, sender_actor_kind: str, message_kind: str) -> str:
    """#1309 r2: the AUTHORIZED delivery class of an agent send, decided ONCE
    at send time from server-proven facts and stored on the stream row.

    ``receipt_required`` ONLY for a subagent's REQUEST addressed via the
    resolved `parent` alias (#1307: the asker is blocked on the answer, so a
    render the parent never read must come back). Everything else is
    ``read_on_render`` (operator 2026-11-16). Outcomes are receipt-required by
    kind in xaacp_stream and need no class."""
    from . import xaacp_stream as _xs

    if (
        parent_alias
        and str(sender_actor_kind or "").strip().lower() == "subagent"
        and str(message_kind or "").strip().lower() in _XAACP_PARENT_REQUEST_KINDS
    ):
        return _xs.DELIVERY_RECEIPT_REQUIRED
    return _xs.DELIVERY_READ_ON_RENDER
#: Metadata keys that would name an identity on a `parent` send. Refused, never
#: read: the sender and the parent both come from the authenticated route.
_XAACP_PARENT_IDENTITY_KEYS = frozenset({
    "parent", "parent_actor_id", "parent_session_id", "parent_host_session_id",
    "host_session_id", "host_agent_id", "agent_id", "sender_actor_id",
    "actor_id", "target_actor_id",
})


def _xaacp_parent_refusal(status: str, error: str, **extra) -> dict:
    return {"ok": False, "status": status, "error": error, **extra}


def xaacp_resolve_parent_route(project_root: Path) -> dict:
    """#1307 link 1: resolve the calling SUBAGENT's parent, or say why not.

    IDENTITY IS DERIVED, NEVER SUPPLIED. The caller must be a host subagent:
    its route came from the request's proven host-agent axis (#1007: the
    PreToolUse call claim the daemon took on a leased host session). Its parent
    is the route the SAME host session resolves to on its main thread, through
    `_xaacp_main_thread_route` -- the identical ladder the parent itself
    resolves through, so the address is the actor the parent parks and reads
    as. Same session by construction, asserted anyway.

    A caller that is not a subagent has NO parent in link 1 (`no_parent`). The
    later lane link answers a worker with its R0 seat in this same function.
    Read-only: resolves, registers nothing, grants nothing.
    """
    caller = xaacp_resolve_caller_route(project_root)
    if str(caller.get("actor_kind") or "") != "subagent" or not str(
        caller.get("host_agent_id") or ""
    ).strip():
        return _xaacp_parent_refusal(
            "no_parent",
            "the 'parent' address is defined only for a host subagent (a call "
            "carrying a proven host agent id); this caller is not one, so "
            "nothing was queued",
            actor_kind=str(caller.get("actor_kind") or ""),
            remedy=(
                "address a seat by role alias (target_actor_id='conductor') or an "
                "actor by its id from xaacp_directory"
            ),
        )
    hsid = str(caller.get("host_session_id") or "").strip()
    caller_session = str(caller.get("session_id") or "").strip()
    parent = _xaacp_main_thread_route(project_root, hsid) if hsid else {}
    parent_actor = str(parent.get("actor_id") or "").strip()
    if (
        not parent_actor
        or parent_actor == str(caller.get("actor_id") or "").strip()
        or str(parent.get("session_id") or "").strip() != caller_session
    ):
        return _xaacp_parent_refusal(
            "parent_unresolvable",
            "this subagent's parent could not be resolved to an actor of its own "
            "session; nothing was queued",
            session_id=caller_session,
        )
    return {"ok": True, "route": parent, "caller": caller}


def _xaacp_parent_send_target(
    project_root: Path,
    *,
    caller_route: dict,
    requested_session_id: str,
    metadata: dict | None,
) -> dict:
    """The send-time half of the `parent` alias: refusals, then the target.

    Returns {"ok": True, "session_id", "target_actor_id"} or a refusal. The
    target is then resolved by the ORDINARY send resolver, so the parent must
    already be a durable actor of the session (no phantom mailbox)."""
    caller_session = str(caller_route.get("session_id") or "").strip()
    if isinstance(metadata, dict) and _XAACP_PARENT_IDENTITY_KEYS & {
        str(k).strip().lower() for k in metadata
    }:
        return _xaacp_parent_refusal(
            "forbidden",
            "a 'parent' send may not carry identity in metadata; the parent and "
            "the sender are derived from the authenticated caller",
            reason="parent_is_derived",
        )
    if requested_session_id and requested_session_id != caller_session:
        return _xaacp_parent_refusal(
            "forbidden",
            "'parent' resolves only within the caller's own bound session",
            reason="parent_cross_session",
            bound_session_id=caller_session,
        )
    resolved = xaacp_resolve_parent_route(project_root)
    if not resolved.get("ok"):
        return resolved
    parent_actor = str(resolved["route"].get("actor_id") or "").strip()
    session_id = caller_session
    if not _xaacp_actor_attached(project_root, parent_actor, session_id) and str(
        resolved["route"].get("actor_kind") or ""
    ) != "worker":
        return _xaacp_parent_refusal(
            "parent_unresolvable",
            "this subagent's parent is not attached as an XAACP actor of the "
            "session; nothing was queued",
            session_id=session_id,
        )
    return {"ok": True, "session_id": session_id, "target_actor_id": parent_actor}


def _xaacp_parent_decorated(target: str) -> bool:
    """`parent:<id>` and friends: an attempt to name the parent's identity."""
    low = str(target or "").strip().lower()
    return low != XAACP_PARENT_ALIAS and any(
        low.startswith(XAACP_PARENT_ALIAS + sep) for sep in _XAACP_PARENT_DECORATIONS
    )


def xaacp_resolve_caller_actor(project_root: Path) -> str:
    """Compatibility read of the canonical actor from the full route."""
    route = xaacp_resolve_caller_route(project_root)
    return str(route.get("actor_id") or "").strip() or MSG_ROLE_UNMAPPED


def _xaacp_resolve_target_route(
    project_root: Path,
    *,
    session_id: str,
    target_actor_id: str,
) -> dict[str, str]:
    """Resolve an exact durable target route; never create phantom mailboxes.

    A lane is never an input: a worker resolves by its actor id and its route
    carries the lane from its own row.

    #640 specimen 3 — TWO defects, one resolver:

      * it required a non-empty ``lane_id`` before it would look ANYTHING up.
        Seats have no lane, so the ``msg_role_map`` branch at the bottom of
        this function was unreachable: there was no ``target_actor_id`` value,
        resolvable or not, that let a caller address the conductor.
      * a lane cannot know the conductor's ``actor_id`` (a sha of project +
        host_kind + host_session_id). It knows the word "conductor". So a
        ``target_actor_id`` naming a SEAT ROLE resolves through
        ``msg_role_map`` for the caller's OWN session.

    NO NEW PRIVILEGE. Role-name addressing is a TARGET resolver only: the
    caller still sends AS its own canonical actor (``xaacp_dispatch`` passes
    ``sender_actor_id`` from the caller's own route), the seat row must already
    exist durably (a role with no registered seat resolves to ``{}``, so
    phantom mailboxes stay impossible), an ambiguous role resolves to ``{}``,
    and the match is scoped to the caller's bound ``session_id``. A lane may
    REPORT upward; it still cannot post AS a seat — that path is ``msg_send``,
    guarded by ``msg_resolve_caller_role``, and untouched here.
    """
    sid = str(session_id or "").strip()
    target = str(target_actor_id or "").strip()
    if not sid or not target:
        return {}

    def _routable(route: dict[str, str]) -> dict[str, str]:
        """Gate a resolved route on the SAME liveness truth the directory shows.

        LOCAL BACKLOG 987 — THE HALF THAT IS NOT PRESENTATION. Grading the
        directory alone would leave the capability fully intact: anyone who had
        RETAINED an old actor_id from a previous generation could still resolve
        a route the directory correctly calls non-addressable, and send into a
        mailbox nobody will ever read. An un-advertised address is not a closed
        one, and a refusal that only stops being suggested is not a refusal.

        Workers are exempt because they are graded by their OWN reported
        lifecycle (`state`) rather than by a binding stamped by whichever server
        generation happened to write it — that is first-hand evidence, and the
        worker branch above already refuses a non-running lane agent.
        """
        if not route or str(route.get("actor_kind") or "") == "worker":
            return route
        hsid = str(route.get("host_session_id") or "").strip()
        liveness = _xaacp_liveness(project_root, session_id=sid)
        if not liveness.get("usable"):
            # Cannot verify => cannot admit (#589). The same fail-closed rule the
            # directory applies, so the two surfaces never disagree even when
            # the oracle itself is down.
            return {}
        verdict = liveness["by_host"].get(hsid)
        # PRESENT AND UNPROVEN is the ghost, and the only thing refused here.
        # ABSENT is not-yet-bound (seat entry precedes managed mode) and is
        # ALLOWED — see `_grade` in `xaacp_directory` for why a ghost can never
        # reach that state. Routing and presentation must agree, so this
        # condition is deliberately the same one, stated once in each place
        # rather than each inventing a rule.
        if verdict is not None and not verdict.get("live"):
            return {}
        return route
    try:
        from .session_lane_agents_store import SessionLaneAgentsStore

        workers = [
            row
            for row in SessionLaneAgentsStore().get_all_lane_agents(project_root)
            if str(row.get("session_id") or "").strip() == sid
            and target
            in {
                str(row.get("worker_id") or "").strip(),
                str(row.get("agent_context_id") or "").strip(),
            }
        ]
        if len(workers) == 1:
            row = workers[0]
            # Same truth as the directory: a worker that is not running reads
            # nothing, so a send to it would land in a mailbox nobody opens.
            if str(row.get("state") or "").strip() != "running":
                return {}
            return {
                "actor_id": str(row.get("worker_id") or "").strip(),
                "session_id": sid,
                "lane_id": str(row.get("lane_id") or "").strip(),
                "actor_kind": "worker",
                "host_session_id": str(
                    row.get("host_session_id") or ""
                ).strip(),
            }
        if len(workers) > 1:
            return {}
    except Exception:
        logger.exception("XAACP target worker route resolution failed")
        return {}

    # Generic bound-agent lookup. Unlike a seat, this grants no role; it merely
    # makes an authenticated session participant addressable by its actor handle.
    if target.lower() not in MSG_ROLES:
        try:
            with _connect(project_root) as conn:
                agent_rows = conn.execute(
                    "SELECT actor_id, host_session_id, host_kind, actor_kind, role "
                    "FROM xaacp_actors WHERE actor_id=? AND session_id=? "
                    # #1007: a lane worker's row exists for the directory; it
                    # is ROUTED only through the worker branch above.
                    "AND actor_kind != 'lane_worker'",
                    (target, sid),
                ).fetchall()
            if len(agent_rows) == 1:
                row = agent_rows[0]
                return _routable(
                    {
                        "actor_id": str(row["actor_id"] or "").strip(),
                        "session_id": sid,
                        "lane_id": "",
                        "actor_kind": "seat" if str(row["role"] or "").strip() else (str(row["actor_kind"] or "agent").strip() or "agent"),
                        "role": str(row["role"] or "").strip(),
                        "host_session_id": str(row["host_session_id"] or "").strip(),
                    }
                )
            if len(agent_rows) > 1:
                return {}
        except Exception:
            logger.exception("XAACP target agent route resolution failed")
            return {}

    # Seat lookup. `target` is either the seat's canonical actor_id (what a
    # XAACP seat authority lives in xaacp_actors. Role names are unique per
    # session there, so cross-surface routing cannot observe two different
    # seat maps. The legacy msg_role_map remains a local compatibility
    # projection only; gate execution never falls back to it.
    is_role_name = target.lower() in MSG_ROLES
    with _connect(project_root) as conn:
        if is_role_name:
            rows = conn.execute(
                "SELECT actor_id, host_session_id, host_kind, actor_kind, role "
                "FROM xaacp_actors WHERE role=? AND session_id=?",
                (target.lower(), sid),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT actor_id, host_session_id, host_kind, actor_kind, role "
                "FROM xaacp_actors WHERE actor_id=? AND session_id=? AND role != ''",
                (target, sid),
            ).fetchall()
    if len(rows) == 1:
        row = rows[0]
        return _routable(
            {
                "actor_id": str(row["actor_id"] or "").strip(),
                "session_id": sid,
                "lane_id": "",
                "actor_kind": "seat",
                "role": str(row["role"] or "").strip(),
                "host_session_id": str(row["host_session_id"] or "").strip(),
            }
        )
    if len(rows) > 1:
        return {}

    # Unbound/local compatibility only. A gate request is already on the
    # canonical XAACP authority, so consulting msg_role_map there would create
    # the rival-seat authority this cutover removes.
    try:
        from .mcp_server_runtime_helpers import current_gate_principal

        on_gate = bool(current_gate_principal())
    except Exception:
        on_gate = False
    if on_gate:
        return {}
    with _connect(project_root) as conn:
        if is_role_name:
            legacy_rows = conn.execute(
                "SELECT host_session_id, role, actor_id, session_id, host_kind "
                "FROM msg_role_map WHERE role=? AND session_id=? AND actor_id != ''",
                (target.lower(), sid),
            ).fetchall()
        else:
            legacy_rows = conn.execute(
                "SELECT host_session_id, role, actor_id, session_id, host_kind "
                "FROM msg_role_map WHERE actor_id=? AND session_id=?",
                (target, sid),
            ).fetchall()
    if len(legacy_rows) != 1:
        return {}
    row = legacy_rows[0]
    return _routable(
        {
            "actor_id": str(row["actor_id"] or "").strip(),
            "session_id": sid,
            "lane_id": "",
            "actor_kind": "seat",
            "role": str(row["role"] or "").strip(),
            "host_session_id": str(row["host_session_id"] or "").strip(),
        }
    )


@dataclass(frozen=True)
class XaacpAddress:
    """ONE typed XAACP endpoint (r0b ruling 8d84fdea-4e9).

    Every message has two of these: a SOURCE, derived from the authenticated
    caller's route and never claimable, and a TARGET, named by the request and
    authorized per request. `project_id` is carried for the phase-3
    cross-project generalisation; in phase 1 both addresses share the bound
    project and the field is informational. `lane_id` is part of a worker's
    address and empty by type for seats and agents.

    SCOPE, as accepted by r0b (4ce0409e-5c0): typed REPLY endpoints, plus
    (phase 2B) the write floor in xaacp_send. Send-target resolution does not
    carry this type, so do not call XAACP routing "end-to-end typed" yet.

    `project_id` (phase 2B) is exactly ProjectBinding.project_id from
    project_binding_resolver -- never a root path, repo key, slug, URL or hash
    -- persisted on every message as source_project_id / target_project_id.
    '' means UNRESOLVED (e.g. a local project nothing has linked), never
    "same": compare projects only through same_project, which is
    three-valued. Equal ids are identity, not permission; this type is NOT
    the cross-project authority object -- phase 3 authorizes through
    require_cross_project_session.
    """

    project_id: str
    session_id: str
    actor_id: str
    lane_id: str = ""

    def same_project(self, other: "XaacpAddress") -> bool | None:
        """Is `other` in the same project as `self`? THREE answers, not two
        (8d84 phase 2, done-when 4): True/False only when BOTH ids are
        canonical ProjectBinding ids; None -- UNPROVEN -- when either is blank.
        A blank id is never proof of sameness. A caller may still act on None
        only where something else scopes the question (the per-project
        mailbox does, for same-project messaging); nothing may treat None as
        True to open a path across projects."""
        if not self.project_id or not other.project_id:
            return None
        return self.project_id == other.project_id

    def route_key(self) -> tuple[str, str, str]:
        """(session, actor, lane) -- the endpoint WITHIN a project. Project
        sameness is judged separately by same_project, so a blank id and a
        canonical one are never compared as if they were values."""
        return (self.session_id, self.actor_id, self.lane_id)

    def same_endpoint(self, other: "XaacpAddress") -> bool:
        """The VISIBILITY question for a reply: is this caller one of the
        parent's two ends at all? (r0b2 7f9bc8df-779.)

          * session + actor must match -- a different actor is a stranger;
          * then project, THREE-valued: same_project False (both canonical,
            different) means NOT this endpoint, however the session and actor
            strings collide -- a canonical project mismatch is never
            visibility, or an outsider could tell a real thread from a
            phantom; True means this endpoint; None (either id unresolved) is
            the legacy / unregistered compatibility state, scoped by the
            per-project mailbox, and stays visible.

        Lane is deliberately left out, so a real participant on the wrong lane
        is told `forbidden`, not handed the not_found reserved for outsiders."""
        if self.session_id != other.session_id or self.actor_id != other.actor_id:
            return False
        return self.same_project(other) is not False


def _xaacp_project_identity(project_root: Path) -> dict:
    """The canonical project identity of a same-project XAACP dispatch, as
    xaacp_send keyword arguments (8d84 phase 2B).

    Reads project_binding_resolver.resolve -- THE one identity authority (gate:
    the authenticated selection; local: the #988 registration). It is not
    re-implemented and nothing here derives an id from the root, a repo key or
    a path. An unresolvable binding yields '' plus the resolver's
    discriminated reason, which the send audit records; a resolver fault is
    reported as its own reason rather than guessed around.
    """
    try:
        from . import project_binding_resolver as _pbr

        binding = _pbr.resolve(project_root)
        pid, reason = str(binding.project_id or ""), str(binding.reason or "")
    except Exception as exc:  # noqa: BLE001 -- unknown is recorded, not guessed
        pid, reason = "", f"resolver_error:{type(exc).__name__}"
    return {"source_project_id": pid, "target_project_id": pid, "source_project_reason": reason}


#: 8d84 phase 3: the SOURCE-side receipt of a cross-project message. A row in
#: the sender's own `messages` table, keyed by the SAME message id the target's
#: mailbox row carries, with `delivery` set. It is not a second copy of the
#: message's authority -- the target row is where the addressee acts -- it is
#: what lets the sender still xaacp_wait / xaacp_cancel / read outcomes on a
#: message whose mailbox lives in another project's store. Every XAACP mailbox
#: query filters direction='xaacp', so a receipt is never mistaken for mail;
#: the stream joins by id, so a projected outcome renders from it.
_XAACP_OUT_DIRECTION = "xaacp_out"
#: 8d84 phase 3: a TARGET-side marker that claims a message id so it can never
#: be admitted -- written by receipt reconciliation before it declares a send
#: undelivered. It shares the mailbox table only for its primary key, which is
#: what makes the claim and a late writer's insert mutually exclusive.
_XAACP_VOID_DIRECTION = "xaacp_void"

#: Source-side reconciliation (r0b2 a89699c0-52d, blocker B) runs on the
#: sender's own XAACP entry points; this bounds how often ONE store walks its
#: outstanding cross-project receipts, so a busy caller does not re-locate
#: every target on every call. xaacp_wait on a specific receipt is not
#: throttled -- the waiter is asking about exactly that message.
_XAACP_RECONCILE_MIN_INTERVAL_SECONDS = 10.0
#: A receipt still `pending_delivery` younger than this may be a send IN
#: FLIGHT (between its receipt commit and its target write); it is never
#: judged absent-hence-failed before this age.
_XAACP_PENDING_DELIVERY_GRACE_SECONDS = 60.0


_GRANT_SEAL = object()


@dataclass(frozen=True)
class CrossProjectGrant:
    """INTERNAL proof that the canonical cross-project authority said yes for
    EXACTLY this pair, in this invocation (8d84 phase 3, r0b2 D4).

    What it is: an accidental-bypass guard. xaacp_send's phase-2 floor refuses
    a cross-project pair unless a grant matching the exact source project,
    target project, target session and target root is presented. The only
    minting site is the dispatcher, immediately after require_cross_project_
    session returned ok. It appears in no ai_msg schema, metadata, return
    payload or stored row.

    What it is NOT: a cryptographic or security boundary. Python privacy is
    not one; code running in this process could reach the seal. The security
    property is that no public or payload path can construct it.
    """

    source_project_id: str
    target_project_id: str
    target_root: str
    target_session_id: str
    host_session_id: str
    decision_reason: str
    _seal: object = None

    def __post_init__(self) -> None:
        if self._seal is not _GRANT_SEAL:
            raise TypeError("CrossProjectGrant is minted only by the XAACP dispatcher")

    def covers(self, *, source_project_id: str, target_project_id: str, target_session_id: str, target_root: Path) -> bool:
        from . import project_binding_resolver as _pbr

        return (
            bool(self.source_project_id)
            and bool(self.target_project_id)
            and self.source_project_id == source_project_id
            and self.target_project_id == target_project_id
            and self.target_session_id == target_session_id
            and _pbr.norm_root(self.target_root) == _pbr.norm_root(target_root)
        )


def _mint_cross_project_grant(**fields: str) -> CrossProjectGrant:
    """The ONE minting site. Called by the dispatcher after an ok authority
    decision; tests call it to prove the floor checks the exact pair."""
    return CrossProjectGrant(**fields, _seal=_GRANT_SEAL)


def _xaacp_unknown_target(
    *, session_id: str, target_actor_id: str, target_project_id: str = ""
) -> dict:
    """THE ONE non-enumerating refusal for a send target (8d84fdea-4e9 §5).

    A target the caller is not authorized to reach and a target that does not
    exist must be indistinguishable on the external surface, or the refusal
    itself enumerates sessions and actors. Both paths build their answer HERE,
    from the same inputs, so they cannot drift apart by wording.

    Phase 3: a cross-project target adds exactly one caller-supplied echo,
    `target_project_id`, on EVERY cross-project refusal alike -- an unknown
    project, a forbidden one, an unknown session and an unknown actor all
    answer with the same keys and wording.
    """
    project = str(target_project_id or "")
    out = {
        "ok": False,
        "status": "not_found",
        "reason": "unknown_actor",
        "error": (
            f"no durable XAACP actor {target_actor_id!r} is known on session {session_id!r}"
            + (f" of project {project!r}" if project else "")
            + " (checked: lane workers, registered actors of this session, seat "
            "role aliases); nothing was queued"
        ),
        "session_id": session_id,
        "target_actor_id": target_actor_id,
    }
    if project:
        out["target_project_id"] = project
    return out


#: #1324: the ONE alias a seat uses to address THIS SESSION'S single bound
#: operator (the target must name one specific operator, never "any operator",
#: because a project has many users; general human-to-human messaging is a
#: later design). The identity is never
#: an argument: the alias (or the exact ``operator:<uid>`` of the RESOLVED
#: operator) names only the user ``xaacp_session_operator`` resolves.
XAACP_OPERATOR_ALIAS = "session_operator"
#: #1324: the seats that may START a message to the session's operator. A
#: worker, a subagent or a plain agent goes through its parent / its seat.
XAACP_OPERATOR_SENDER_SEATS = ("conductor", "co_conductor")


def _xaacp_is_operator_target(target: str) -> bool:
    t = str(target or "").strip()
    return t.lower() == XAACP_OPERATOR_ALIAS or t[: len("operator:")].lower() == "operator:"


#: The key a deferred refusal carries its audit record under (popped by the
#: caller once the critical section is released; never returned to a caller).
_XAACP_DEFERRED_AUDIT = "_deferred_operator_audit"


def _xaacp_audit_operator_refusal(project_root: Path, record: dict) -> None:
    _audit_event(
        project_root,
        str(record.get("session_id") or ""),
        action_kind="xaacp_operator_target_refused",
        target_entity=str(record.get("target") or ""),
        payload={
            "session_id": str(record.get("session_id") or ""),
            "sender_actor_id": str(record.get("sender_actor_id") or ""),
            "reason": str(record.get("reason") or ""),
            "stage": str(record.get("stage") or ""),
        },
        event_kind="stream_send",
    )


def _xaacp_operator_send_refusal(project_root: Path, *, session_id: str, reason: str, error: str,
                                 actor_id: str, target: str, stage: str, audit: bool = True,
                                 answer: dict | None = None) -> dict:
    record = {"session_id": session_id, "sender_actor_id": actor_id, "reason": reason, "stage": stage,
              "target": target}
    out = dict(answer) if answer is not None else {
        "ok": False, "status": "forbidden", "reason": reason, "error": error, "session_id": session_id,
    }
    if audit:
        _xaacp_audit_operator_refusal(project_root, record)
    else:
        out[_XAACP_DEFERRED_AUDIT] = record
    return out


def _xaacp_operator_authority_refusal(
    project_root: Path,
    *,
    session_id: str,
    sender_actor_id: str,
    target_actor_id: str,
    stage: str,
    conn: sqlite3.Connection | None = None,
    operators=None,
    audit: bool = True,
) -> dict | None:
    """#1324 r2 I4 / r3 I5: THE ONE authority check for an operator-reader entry.

    ``None`` when ``target_actor_id`` is not an ``operator:`` reader, or when
    the send is authorized. It runs at ADMISSION (the dispatcher's
    ``session_operator`` branch) and again at the AUTHORITATIVE APPEND inside
    ``xaacp_send`` -- there (I5) with ``conn`` = the append's own connection,
    already holding the seat registry write lock, and ``operators`` = the
    reader of the operator-bindings store under ITS write lock, so the answer
    cannot change before the INSERT commits. Checks, in this order:
      1. ``sender_actor_id`` holds a conductor / co_conductor seat of THIS
         session in the live seat registry -- else
         ``operator_target_requires_seat`` (a non-seat learns nothing more);
      2. the session's operators (seat-host bindings + session bindings, the
         ``xaacp_session_operator`` rule) are exactly one user -- else
         ``operator_unresolved:<status>``;
      3. the pinned ``operator:<uid>`` IS that user -- else the ONE
         non-enumerating unknown-target answer. A stale pin is refused, never
         retargeted to whoever is bound now.
    Every refusal is audited (``xaacp_operator_target_refused``, with stage);
    ``audit=False`` defers the audit to the caller (outside its locks)."""
    target = str(target_actor_id or "").strip()
    if target[: len(XAACP_OPERATOR_ACTOR_PREFIX)].lower() != XAACP_OPERATOR_ACTOR_PREFIX:
        return None
    sid = str(session_id or "").strip()
    sender = str(sender_actor_id or "").strip()
    seat = ""
    for role in XAACP_OPERATOR_SENDER_SEATS:
        held = xaacp_seat_incumbent(project_root, session_id=sid, role=role, conn=conn)
        if held.get("ok") and held.get("status") == "held" and sender and str(held.get("actor_id") or "") == sender:
            seat = role
            break
    if not seat:
        return _xaacp_operator_send_refusal(
            project_root, session_id=sid, reason="operator_target_requires_seat",
            error=("only a seat (conductor or co_conductor) of this session may message its operator; "
                   "a worker, subagent or agent reports to its parent or seat instead; nothing was queued"),
            actor_id=sender, target=target, stage=stage, audit=audit,
        )
    if operators is not None:
        # Under both locks: the same rule as xaacp_session_operator, read on
        # the locked connections.
        try:
            hosts = [h for _role, h in xaacp_session_seat_hosts(project_root, session_id=sid, conn=conn)]
            users = set(operators(sid, tuple(hosts)))
            if not users:
                bound = {"ok": False, "status": "unresolved"}
            elif len(users) > 1:
                bound = {"ok": False, "status": "ambiguous"}
            else:
                bound = {"ok": True, "operator_user_id": next(iter(users))}
        except Exception:  # noqa: BLE001 -- an unreadable binding is a refusal
            bound = {"ok": False, "status": "unavailable"}
    else:
        try:
            bound = xaacp_session_operator(project_root, session_id=sid)
        except Exception:  # noqa: BLE001 -- an unreadable binding is a refusal
            bound = {"ok": False, "status": "error"}
    if not bound.get("ok") or not str(bound.get("operator_user_id") or "").strip():
        status = str(bound.get("status") or "error")
        return _xaacp_operator_send_refusal(
            project_root, session_id=sid, reason=f"operator_unresolved:{status}",
            error=f"this session's operator is not resolvable ({status}); nothing was queued",
            actor_id=sender, target=target, stage=stage, audit=audit,
        )
    if target != f"{XAACP_OPERATOR_ACTOR_PREFIX}{str(bound['operator_user_id']).strip()}":
        return _xaacp_operator_send_refusal(
            project_root, session_id=sid, reason="unknown_actor", error="", actor_id=sender, target=target,
            stage=stage, audit=audit, answer=_xaacp_unknown_target(session_id=sid, target_actor_id=target),
        )
    return None


def _xaacp_is_operator_reader(target_actor_id: str) -> bool:
    t = str(target_actor_id or "").strip()
    return t[: len(XAACP_OPERATOR_ACTOR_PREFIX)].lower() == XAACP_OPERATOR_ACTOR_PREFIX


def _xaacp_operator_publication_hold(project_root: Path) -> tuple[contextlib.ExitStack, list[dict]]:
    """#1324 r3 I5: the stack that owns an operator append's bindings lock.

    Its FIRST entry writes the deferred refusal audits, so on exit it runs
    LAST: after the bindings lock is released (and the registry with the
    append connection's transaction). Nothing is audited inside the locks."""
    hold = contextlib.ExitStack()
    pending: list[dict] = []

    def _write_pending_audits() -> None:
        for record in pending:
            _xaacp_audit_operator_refusal(project_root, record)

    hold.callback(_write_pending_audits)
    return hold, pending


def _xaacp_operator_publication_check(
    project_root: Path,
    conn: sqlite3.Connection,
    hold: contextlib.ExitStack,
    pending: list[dict],
    *,
    session_id: str,
    sender_actor_id: str,
    target_actor_id: str,
) -> dict | None:
    """#1324 r3 I5: ENTER the operator append's critical section on ``conn``.

    LOCK ORDER (#1323): the seat registry FIRST -- ``BEGIN IMMEDIATE`` on the
    append's own comms connection, the very lock ``xaacp_seat_registry_locked``
    takes and every seat writer (claim, succession, release, reaper, prune)
    waits on -- then the operator-bindings store's write lock
    (``HostOperatorBindingStore.operators_locked``, entered into ``hold``),
    which every binding writer (approve, revoke, create, claim) waits on.
    The ONE check (``_xaacp_operator_authority_refusal``, stage
    ``publication``) is re-run holding both; the caller INSERTs and commits
    on ``conn`` before either is released. On a refusal the transaction is
    rolled back, nothing is written, and the audit is queued for after the
    locks. The pinned recipient is never changed here."""
    from .host_operator_binding_store import HostOperatorBindingStore

    if conn.in_transaction:
        conn.commit()
    conn.execute("BEGIN IMMEDIATE")
    operators = hold.enter_context(HostOperatorBindingStore().operators_locked(project_root))
    refused = _xaacp_operator_authority_refusal(
        project_root, session_id=session_id, sender_actor_id=sender_actor_id,
        target_actor_id=target_actor_id, stage="publication", conn=conn, operators=operators, audit=False,
    )
    if refused is None:
        return None
    conn.rollback()
    record = refused.pop(_XAACP_DEFERRED_AUDIT, None)
    if record:
        pending.append(record)
    return refused


def _xaacp_resolve_operator_target(
    project_root: Path,
    *,
    route: dict,
    actor_id: str,
    session_id: str,
    target: str,
    cross_project: bool,
) -> dict:
    """#1324: resolve ``session_operator`` / ``operator:<uid>`` for a SEND, fail closed.

    A spawned caller (worker, lane worker, subagent, or a call carrying a host
    agent id) and a cross-project target are refused
    ``operator_target_requires_seat`` here; everything else is the ONE shared
    check, ``_xaacp_operator_authority_refusal`` (stage ``admission``), which
    ``xaacp_send`` runs again at the append (stage ``publication``).
    Returns ``{ok: True, operator_actor_id}`` or the refusal."""
    kind = str(route.get("actor_kind") or "").strip().lower()
    if kind in XAACP_SPAWNED_ACTOR_KINDS or bool(_xaacp_current_host_agent_id()) or cross_project:
        return _xaacp_operator_send_refusal(
            project_root, session_id=session_id, reason="operator_target_requires_seat",
            error=("only a seat (conductor or co_conductor) of this session may message its operator; "
                   "a worker, subagent or agent reports to its parent or seat instead; nothing was queued"),
            actor_id=actor_id, target=target, stage="admission",
        )
    pinned = target
    if target.lower() == XAACP_OPERATOR_ALIAS:
        # The alias names whoever is bound NOW; an unresolved binding leaves the
        # bare prefix, which the shared check refuses as unresolved (after the
        # seat check, so a non-seat learns nothing).
        try:
            bound = xaacp_session_operator(project_root, session_id=session_id)
        except Exception:  # noqa: BLE001 -- an unreadable binding is a refusal
            bound = {"ok": False}
        uid = str(bound.get("operator_user_id") or "").strip() if bound.get("ok") else ""
        pinned = f"{XAACP_OPERATOR_ACTOR_PREFIX}{uid}"
    refused = _xaacp_operator_authority_refusal(
        project_root, session_id=session_id, sender_actor_id=actor_id, target_actor_id=pinned,
        stage="admission",
    )
    if refused is not None:
        return refused
    return {"ok": True, "operator_actor_id": pinned}


def xaacp_resolve_send_target(
    project_root: Path,
    *,
    session_id: str,
    target_actor_id: str,
) -> dict:
    """#1061: resolve a SEND target to a durable actor mailbox, or say why not.

    ROLE ADDRESSING IS AN ALIAS, resolved HERE, at send time, in the caller's
    own bound session, through `xaacp_seat_occupancy` -- the single occupancy
    authority. Nothing is stored against a role: the message row names the
    current holder's actor id. No holder refuses (`no_holder`); an occupancy
    read that fails refuses with its own reason.

    A DURABLE ACTOR WHOSE ROUTE IS STALE STILL RECEIVES. A server-generation
    restart may drop the route, never the mailbox, so a known actor of this
    session whose liveness is unproven QUEUES (`route_state` != 'live' ->
    `xaacp_send` reports `delivery='deferred'`). Only an actor this session
    has never known refuses (`unknown_actor`), with the axes it checked.
    `_xaacp_resolve_target_route` keeps its #987 live-only answer for every
    other caller; this function only widens what a SEND may queue to.
    """
    sid = str(session_id or "").strip()
    target = str(target_actor_id or "").strip()
    if not sid or not target:
        return {
            "ok": False,
            "status": "invalid",
            "error": "XAACP send requires session_id and target_actor_id",
        }
    if target.lower() in MSG_ROLES:
        seat = target.lower()
        occupancy = xaacp_seat_occupancy(project_root, session_id=sid, role=seat)
        if not occupancy.get("ok"):
            return {
                "ok": False,
                "status": "seat_unresolvable",
                "error": (
                    f"role alias {seat!r} could not be resolved on session {sid!r}: "
                    f"{occupancy.get('error') or occupancy.get('status')}"
                ),
                "session_id": sid,
                "role": seat,
            }
        holder = str(occupancy.get("actor_id") or "").strip()
        if occupancy.get("status") == "vacant" or not holder:
            # ONE-RELEASE COMPAT: an unbound local project may still carry its
            # seat only in the legacy msg_role_map projection. That branch of
            # the live resolver is local-only (never on the gate) and
            # liveness-gated, so it can never store against a dead binding.
            legacy = _xaacp_resolve_target_route(
                project_root, session_id=sid, target_actor_id=seat
            )
            if legacy.get("actor_id"):
                return {
                    "ok": True,
                    "route": legacy,
                    "route_state": "live",
                    "resolved_alias": seat,
                    "resolved_via": "legacy_msg_role_map",
                }
            return {
                "ok": False,
                "status": "no_holder",
                "error": (
                    f"no current holder of seat {seat!r} on session {sid!r}; a role "
                    "alias resolves only to the seat's current actor, so nothing was "
                    "queued (use xaacp_directory to address an actor directly)"
                ),
                "session_id": sid,
                "role": seat,
            }
        liveness = str(occupancy.get("liveness") or "")
        return {
            "ok": True,
            "route": {
                "actor_id": holder,
                "session_id": sid,
                "lane_id": "",
                "actor_kind": "seat",
                "role": seat,
                "host_session_id": str(occupancy.get("host_session_id") or ""),
            },
            "route_state": "live" if liveness == XAACP_SEAT_LIVE else (liveness or "unverified"),
            "resolved_alias": seat,
        }

    from . import xaacp_ranks as _ranks

    if _ranks.parse_rank(target) is not None:
        # RANK ADDRESSING IS AN ALIAS too, resolved here at send time: a base
        # rank names its CURRENT holder, an exact `base-gen` names that
        # generation's actor (historical included). Stored as the actor id.
        with _connect(project_root) as conn:
            hit = _ranks.resolve_alias(conn, sid, target, project_root=project_root) or {}
        holder = str(hit.get("actor_id") or "")
        if not holder:
            return {
                "ok": False,
                "status": "no_holder",
                "error": (
                    f"no actor holds rank {target!r} on session {sid!r}; nothing was "
                    "queued (use xaacp_directory to address an actor directly)"
                ),
                "session_id": sid,
                "rank": target,
            }
        return _xaacp_alias_resolution(
            project_root, session_id=sid, actor_id=holder, alias=target, via="rank"
        )
    live = _xaacp_resolve_target_route(
        project_root, session_id=sid, target_actor_id=target
    )
    if live.get("actor_id"):
        return {"ok": True, "route": live, "route_state": "live"}
    with _connect(project_root) as conn:
        rows = conn.execute(
            "SELECT actor_id, host_session_id, actor_kind, role FROM xaacp_actors "
            "WHERE actor_id=? AND session_id=? AND actor_kind != 'lane_worker'",
            (target, sid),
        ).fetchall()
    if len(rows) == 1:
        row = rows[0]
        role = str(row["role"] or "").strip()
        return {
            "ok": True,
            "route": {
                "actor_id": str(row["actor_id"]),
                "session_id": sid,
                "lane_id": "",
                "actor_kind": "seat" if role else (str(row["actor_kind"] or "agent") or "agent"),
                "role": role,
                "host_session_id": str(row["host_session_id"] or ""),
            },
            "route_state": "unverified",
        }
    # A NICKNAME is the last alias tried, so an exact actor id always wins --
    # and a target that names ANY actor of this session (a lane worker that
    # is not running, or an actor id in another case) is never read as a
    # nickname, so a nickname cannot capture mail meant for that actor.
    with _connect(project_root) as conn:
        hit = _ranks.resolve_alias(conn, sid, target, project_root=project_root) or {}
        holder = str(hit.get("actor_id") or "")
        if hit.get("via") == "nickname" and holder and holder.lower() != target.lower():
            try:
                reserved = _ranks.reserved_actor_keys(project_root, conn, sid)
            except Exception:  # noqa: BLE001 - cannot prove it is not an actor id
                logger.exception("XAACP nickname target: actor id set unreadable")
                reserved = {target.lower()}
            if target.lower() in reserved:
                return _xaacp_unknown_target(session_id=sid, target_actor_id=target)
    if hit.get("via") == "nickname" and hit.get("actor_id") and hit["actor_id"] != target:
        return _xaacp_alias_resolution(
            project_root, session_id=sid, actor_id=hit["actor_id"], alias=target, via="nickname"
        )
    return _xaacp_unknown_target(session_id=sid, target_actor_id=target)


def _with_nickname_notices(project_root: Path, actor_id: str, out: dict) -> dict:
    """Attach the caller's undelivered nickname notices (lost to a migration,
    reclaimed, or its project deleted) to a directory/nickname reply."""
    try:
        from .xaacp_nicknames import take_notices

        notices = take_notices(project_root, actor_id)
    except Exception:  # noqa: BLE001 - a notice never fails the reply
        logger.debug("xaacp nickname notices failed", exc_info=True)
        return out
    if notices and isinstance(out, dict):
        out = {**out, "nickname_notices": notices}
    return out


def _xaacp_alias_resolution(
    project_root: Path, *, session_id: str, actor_id: str, alias: str, via: str
) -> dict:
    """Resolve a rank/nickname's actor through the ordinary actor path and
    say which alias it came from (the message row stores the actor id)."""
    out = xaacp_resolve_send_target(
        project_root, session_id=session_id, target_actor_id=actor_id
    )
    if out.get("ok"):
        out = {**out, "resolved_alias": alias, "resolved_via": via}
    return out


# -- SEND BY NICKNAME, NO session_id (operator 2026-11-15) --------------------
#
# A nickname has ONE holder per org on the gate (one per project locally), so
# it can name the session -- and on the gate the project -- by itself. The
# resolver only CHOOSES the target session (and project); the send then runs
# the ordinary explicit-session path unchanged, so cross-session and
# cross-project authority, the send hold and the write floor all still apply
# and no grant is implied. It never guesses: several candidate sessions refuse.


def _xaacp_nickname_shaped(target: str) -> bool:
    """May ``target`` stand without a session_id: nickname-shaped, and not a
    rank, seat role alias or reserved name (those are session-scoped or
    never held)."""
    from . import xaacp_ranks as _ranks
    from .xaacp_nicknames import reserved_reason

    text = str(target or "").strip()
    return bool(_ranks.NICKNAME_RE.match(text)) and _ranks.parse_rank(text) is None and not reserved_reason(text)


def _xaacp_any_actor_keys(root: Path) -> set[str]:
    """Every id naming an actor on ANY session of ``root``, lowercased: bound
    actors, seat rows and lane workers (worker and agent-context id)."""
    from .session_lane_agents_store import SessionLaneAgentsStore

    keys: set[str] = set()
    with _connect(root) as conn:
        for sql in ("SELECT actor_id FROM xaacp_actors", "SELECT actor_id FROM msg_role_map WHERE actor_id != ''"):
            keys |= {str(r["actor_id"]).lower() for r in conn.execute(sql)}
    for row in SessionLaneAgentsStore().get_all_lane_agents(root):
        for field in ("worker_id", "agent_context_id"):
            value = str(row.get(field) or "").strip()
            if value:
                keys.add(value.lower())
    return keys


def _xaacp_holder_sessions(root: Path, actor_id: str) -> list[str]:
    """The sessions of ``root`` that know ``actor_id`` (its actor rows, and
    the lanes it runs as a worker), sorted."""
    from .session_lane_agents_store import SessionLaneAgentsStore

    with _connect(root) as conn:
        sids = {
            str(r["session_id"] or "")
            for r in conn.execute(
                "SELECT DISTINCT session_id FROM xaacp_actors WHERE actor_id=? AND actor_kind != 'lane_worker'",
                (actor_id,),
            )
        }
    for row in SessionLaneAgentsStore().get_all_lane_agents(root):
        if str(row.get("worker_id") or "").strip() == actor_id:
            sids.add(str(row.get("session_id") or "").strip())
    return sorted(s for s in sids if s)


def _xaacp_may_message(
    project_root: Path, *, route: dict, caller_session_id: str, target_root: Path, target_session_id: str,
    cross_project: bool,
) -> bool:
    """Could the caller message ``target_session_id``? The SAME authority the
    send itself asks (messaging permission at every stage); used only to decide
    which ambiguous candidates may be NAMED. A fault is a no."""
    from . import project_authority as _pa
    from .permission_catalog import PERM_XAACP_MESSAGE_SESSION as _MSG

    host = str(route.get("host_session_id") or "").strip()
    try:
        if cross_project:
            decision = _pa.require_cross_project_session(
                project_root, target_root, target_session_id, host_session_id=host,
                operation="xaacp_nickname_candidates", source_permission=_MSG,
                target_project_permission=_MSG, target_session_permission=_MSG,
            )
        elif target_session_id == caller_session_id:
            return True
        else:
            decision = _pa.require_session(
                project_root, target_session_id, host_session_id=host, project_permission=_MSG,
                session_permission=_MSG, operation="xaacp_nickname_candidates",
            )
    except Exception:  # noqa: BLE001 - cannot prove it, so it is not listed
        logger.exception("XAACP nickname candidate authority check failed")
        return False
    return bool(decision.ok)


def _xaacp_resolve_nickname_session(
    project_root: Path, *, route: dict, caller_session_id: str, target: str, target_project_id: str,
) -> dict:
    """xaacp_send with NO session_id: the nickname's holder picks the session.

    ``{"ok": True, "session_id", "target_project_id"}`` ('' = this project), or
    a refusal: ``invalid`` (not a nickname-shaped target), ``ambiguous_target``
    (several candidates; only those the caller may message are named), or the
    ONE non-enumerating unknown-target answer echoing nothing it resolved.

    One LIVE session of the holder wins; with no live route, exactly ONE known
    session is used and the send queues there (deferred, the existing durable
    path); several live, or several known and none live, refuse.
    """
    text = str(target or "").strip()
    requested_project = str(target_project_id or "").strip()
    if not _xaacp_nickname_shaped(text):
        return {
            "ok": False,
            "status": "invalid",
            "field": "session_id",
            "error": (
                "xaacp_send needs session_id unless target_actor_id is a nickname; an actor id, rank or "
                "seat role alias is addressed within an exact session"
            ),
        }

    def _refuse(stage: str, **why: object) -> dict:
        _audit_event(
            project_root,
            caller_session_id,
            action_kind="xaacp_nickname_session_refused",
            target_entity=text,
            payload={"stage": stage, "target_project_id": requested_project,
                     **{k: str(v)[:500] for k, v in why.items()}},
            event_kind="stream_send",
        )
        return _xaacp_unknown_target(session_id="", target_actor_id=text, target_project_id=requested_project)

    from .xaacp_nicknames import holder_anywhere

    holder = holder_anywhere(project_root, text)
    if holder is None:
        return _refuse("no_holder")
    own = str(_xaacp_project_identity(project_root).get("source_project_id") or "").strip()
    holder_project = holder.project_id or own
    cross = bool(holder.project_id) and holder.project_id != own
    if requested_project and requested_project != holder_project:
        return _refuse("project_mismatch", holder_project_id=holder_project)
    from contextlib import ExitStack

    target_root = Path(project_root)
    guard = ExitStack()
    if cross:
        from . import project_locator as _loc
        from .branch_transition_barrier import xaacp_root_guard

        located = _loc.locate_project(holder.project_id)
        if not located:
            return _refuse("locate", locator_reason=located.reason)
        target_root = Path(str(located.root))
        try:
            guard.enter_context(xaacp_root_guard(target_root))
        except RuntimeError as exc:
            return _refuse("target_transition", reason=str(exc))
    with guard:
        try:
            # NEVER SHADOW A REAL ACTOR ID: a target spelling any actor id of
            # either project (any session, any case) is not read as a nickname.
            shadowed = text.lower() in (_xaacp_any_actor_keys(Path(project_root)) | _xaacp_any_actor_keys(target_root))
        except Exception:  # noqa: BLE001 - cannot prove it is not an actor id
            logger.exception("XAACP nickname session: actor id set unreadable")
            shadowed = True
        if shadowed:
            return _refuse("names_an_actor_id")
        candidates: list[tuple[str, str]] = []
        for sid in _xaacp_holder_sessions(target_root, holder.actor_id):
            resolved = xaacp_resolve_send_target(target_root, session_id=sid, target_actor_id=holder.actor_id)
            if resolved.get("ok") and str(resolved["route"].get("actor_id") or "") == holder.actor_id:
                candidates.append((sid, str(resolved.get("route_state") or "live")))
        live = [sid for sid, state in candidates if state == "live"]
        if len(live) == 1:
            chosen = live[0]
        elif not live and len(candidates) == 1:
            chosen = candidates[0][0]
        elif not candidates:
            return _refuse("no_route")
        else:
            pool = live or [sid for sid, _state in candidates]
            allowed = sorted(
                sid for sid in pool
                if _xaacp_may_message(
                    project_root, route=route, caller_session_id=caller_session_id, target_root=target_root,
                    target_session_id=sid, cross_project=cross,
                )
            )
            if not allowed:
                return _refuse("ambiguous_unlisted", candidates=len(pool))
            out = {
                "ok": False,
                "status": "ambiguous_target",
                "error": (
                    f"nickname {text!r} names an actor reachable on several sessions; nothing was queued -- "
                    "name one of candidate_sessions as session_id"
                ),
                "target_actor_id": text,
                "candidate_sessions": allowed,
            }
            if cross:
                out["target_project_id"] = holder_project
            return out
    return {
        "ok": True,
        "session_id": chosen,
        "target_project_id": holder.project_id if cross else "",
        # THE CAPTURED HOLDER (Argus, 1fbb00f7b): the send goes to THIS actor
        # id; the nickname is provenance only and is never resolved again.
        "pin": _NicknamePin(nickname=text, actor_id=holder.actor_id, project_id=holder.project_id),
    }


@dataclass(frozen=True)
class _NicknamePin:
    """A nickname send's captured resolution: the holder it resolved to.
    ``project_id`` is the registry's raw value ('' in the local scope)."""

    nickname: str
    actor_id: str
    project_id: str


def _xaacp_nickname_pin_refusal(pin: "_NicknamePin | None", *, scope_root: Path, roots: tuple[Path, ...]) -> dict | None:
    """Revalidate a captured nickname resolution. The alias linearizes at
    this validated check; the recipient is always the CAPTURED canonical
    actor, never "the current holder at commit". The nickname must still name
    the SAME holder (same actor, same project) and must not have become an
    actor id of any root involved; otherwise ABORT -- never substitute.
    Non-enumerating: the answer names neither a new holder nor any session.

    Where an abort leaves the stores: at the send rail (xaacp_send) no target
    message is written. A cross-project send checks first BEFORE its source
    receipt (abort = nothing written anywhere) and again at the target write;
    an abort at that second check comes after the receipt exists, which is
    then settled failed (status 'undelivered', delivery_reason = the abort
    reason) with no target message. None = still valid."""
    if pin is None:
        return None
    from .xaacp_nicknames import holder_anywhere

    reason = ""
    holder = holder_anywhere(scope_root, pin.nickname)
    if holder is None or holder.actor_id != pin.actor_id or holder.project_id != pin.project_id:
        reason = "nickname_holder_changed"
    else:
        try:
            keys: set[str] = set()
            for root in roots:
                keys |= _xaacp_any_actor_keys(root)
        except Exception:  # noqa: BLE001 - cannot prove it is not an actor id
            logger.exception("XAACP nickname pin: actor id set unreadable")
            keys = {pin.nickname.lower()}
        if pin.nickname.lower() in keys:
            reason = "nickname_actor_id_collision"
    if not reason:
        return None
    return {
        "ok": False,
        "status": "aborted",
        "reason": reason,
        "error": (
            f"nickname {pin.nickname!r} no longer resolves to the actor it named when this send was resolved; "
            "no message was delivered -- send again to resolve it afresh"
        ),
        "target_actor_id": pin.nickname,
    }


def _xaacp_nickname_reply(out: dict, *, located: dict, target: str, requested_project: str) -> dict:
    """The reply of a send whose session a nickname chose: an ok send says
    where it went; a not_found answer never echoes the session or project the
    nickname resolved to (it is rebuilt from the caller's own inputs)."""
    if not isinstance(out, dict):
        return out
    if out.get("ok"):
        extra = {
            "resolved_session_id": located["session_id"],
            "resolved_via": "nickname",
            "resolved_alias": target,
            "resolved_nickname": target,
        }
        if located.get("target_project_id"):
            extra["resolved_project_id"] = located["target_project_id"]
        return {**out, **extra}
    if out.get("status") == "not_found":
        return _xaacp_unknown_target(session_id="", target_actor_id=target, target_project_id=requested_project)
    return out


#: The RETIRED spelling of the internal stream op (#1235, CRITICAL). It used to
#: ride in caller-supplied ``metadata`` -- and so any agent on the operator's
#: shared gate principal could select ``operator_append`` and forge
#: origin='operator' words. Caller metadata carrying this key is now REFUSED at
#: the public boundary (``_caller_stream_op_refusal``); it is never read.
_STREAM_OP_KEY = "_stream_op"
XAACP_REMOTE_CLAIM_MAX_ATTEMPTS = 3


class _InternalStreamOp:
    """An in-process sentinel carrying ONE internal stream op (#1235).

    JSON cannot produce an instance: it is set only by Python code -- the gate
    transport for a request it VERIFIED as a proven native edge
    (``outer_gate_transport._ogt_mcp_under_host_identity``), or a direct
    in-process caller -- through ``_internal_stream_op_scope``.
    """

    __slots__ = ("op",)

    def __init__(self, op: dict) -> None:
        if not isinstance(op, dict):
            raise TypeError("an internal stream op is a dict")
        self.op = dict(op)


_INTERNAL_STREAM_OP: "contextvars.ContextVar[_InternalStreamOp | None]" = contextvars.ContextVar(
    "_xaacp_internal_stream_op", default=None
)


@contextlib.contextmanager
def _internal_stream_op_scope(op: dict):
    """Run the enclosed dispatch with ``op`` as its internal stream op."""
    token = _INTERNAL_STREAM_OP.set(_InternalStreamOp(op))
    try:
        yield
    finally:
        _INTERNAL_STREAM_OP.reset(token)


def _internal_stream_op() -> dict | None:
    """The current request's internal stream op, or None. Never caller input."""
    held = _INTERNAL_STREAM_OP.get()
    return dict(held.op) if isinstance(held, _InternalStreamOp) else None


def _caller_stream_op_refusal(metadata) -> dict | None:
    """THE PUBLIC-BOUNDARY REFUSAL (#1235): caller metadata never selects an op."""
    if isinstance(metadata, dict) and _STREAM_OP_KEY in metadata:
        return {
            "ok": False,
            "status": "forbidden",
            "error": (
                f"metadata key {_STREAM_OP_KEY!r} is an internal XAACP transport op "
                "(operator_append, seat_of_host, turn_mirror, last_park, claim, "
                "confirm) and is never accepted from a tool call (#1235)"
            ),
            "field": f"metadata.{_STREAM_OP_KEY}",
        }
    return None


def _operator_metadata_refused(project_root: Path, session_id: str, metadata) -> dict | None:
    """The operator_* metadata namespace is server-only (xaacp_send_hold):
    an agent can never set operator_approved or any other operator_* key, at
    any depth. Refused and audited (key path only, never values)."""
    from .xaacp_send_hold import operator_metadata_refusal

    refused = operator_metadata_refusal(metadata)
    if refused is not None:
        _audit_event(
            project_root,
            str(session_id or ""),
            action_kind="xaacp_operator_metadata_refused",
            target_entity=str(refused.get("field") or ""),
            payload={"field": str(refused.get("field") or "")[:200]},
            event_kind="stream_send",
        )
    return refused


def _xaacp_send_preflight_hold(project_root: Path, *, route: dict, send: dict, target_label: str) -> dict | None:
    """The send-time judge for an AGENT's send (xaacp_send_hold.preflight_send).

    None = deliver as today. Internal producers call xaacp_send directly and
    never come here. The intent check is never open to a host subagent: it
    shares its parent's host session, and the operator spoke to the parent."""
    from .xaacp_send_hold import preflight_send

    host = str(route.get("host_session_id") or "").strip()
    subagent = bool(_xaacp_current_host_agent_id()) or str(route.get("actor_kind") or "") == "subagent"
    return preflight_send(
        project_root,
        send={**send, "target_label": str(target_label or "")},
        sender_host_session_id=host,
        intent_eligible=not subagent,
    )


def _stream_claim_local(
    project_root: Path,
    *,
    session_id: str,
    actor_id: str,
    lane_id: str,
    reader_actor_kind: str,
    surface: str,
    limit: int,
    lease_seconds: float | None = None,
) -> dict:
    from . import xaacp_stream

    # The receive rail is a SOURCE-side entry point too: owed cross-project
    # outcomes are pulled in before claiming, so they surface unsolicited
    # (r0b2 blocker B). Bounded and throttled; never raises.
    xaacp_reconcile_outbound(project_root)
    from .notification_injector import STREAM_NOTICE_SURFACE

    if lease_seconds is None:
        # The tool-result rail renders IN FULL and confirms once carried
        # (operator 2026-11-16), so it holds the full stream claim lease and
        # its unconfirmed claims are never stepped over.
        lease_seconds = xaacp_stream.CLAIM_LEASE_SECONDS
    full_text_rail = surface == STREAM_NOTICE_SURFACE
    span = _xaacp_spans_all_lanes(reader_actor_kind, lane_id)
    now = time.time()
    notes: list = []
    entries: list[dict] = []
    with _connect(project_root) as conn:
        _xaacp_expire_due(conn, now=now, session_id=session_id)
        _xaacp_stall_sweep(project_root, conn, session_id=session_id, actor_id=actor_id, now=now)
        floor = 0
        for _ in range(max(1, min(int(limit or 1), XAACP_WAIT_NEXT_BATCH))):
            event = xaacp_stream.claim_next(
                conn,
                session_id=session_id,
                actor_id=actor_id,
                lane_id=lane_id,
                span_all_lanes=span,
                after_cursor=floor,
                via=surface,
                now=now,
                lease_seconds=lease_seconds,
                audit=notes,
                rail_step_over=not full_text_rail,
            )
            if event is None:
                break
            entry = _xaacp_stream_entry(event, reader_actor_id=actor_id)
            # #1309: the renderer names the receipt of every entry that stays
            # in flight until the reader proves pickup.
            entry["recipient_confirmed"] = xaacp_stream.recipient_confirmed(
                str(event["event_kind"] or ""), xaacp_stream.delivery_class_of(conn, int(event["seq"]))
            )
            entries.append(entry)
            floor = int(event["seq"])
        conn.commit()
    _stream_transition_audit(project_root, session_id, actor_id, surface, notes)
    if full_text_rail and entries:
        # Full peer text goes out on this rail: judge it here, like every
        # other full-text door (r0b2 verdict B), before it is rendered.
        entries = _with_states(project_root, entries, actor_id)
    return {
        "ok": True,
        "status": "claimed" if entries else "empty",
        "stream_op": "claim",
        "reader_actor_id": actor_id,
        "surface": surface,
        "entries": entries,
        "claim_ids": [e["claim_id"] for e in entries],
    }


def _stream_confirm_local(
    project_root: Path, *, session_id: str, actor_id: str, claim_ids: list[str]
) -> dict:
    from . import xaacp_stream

    with _connect(project_root) as conn:
        confirmed = xaacp_stream.confirm_surfaced(
            conn, session_id=session_id, actor_id=actor_id, claim_ids=list(claim_ids or [])
        )
        # CONFIRMED SURFACING IS READING (design decision 2026-09-22, r0b
        # closure shape) for an ordinary INCOMING message: the notice text IS
        # in the result the actor received, so it gets this actor's read mark
        # here, and nowhere earlier. A claim without a confirm (render failed,
        # lease expired) marks nothing.
        # #1309 RECIPIENT-CONFIRMED PICKUP is the exception: an OUTCOME or an
        # ask whose STORED class is receipt_required -- a subagent's request
        # via `parent` (xaacp_stream.recipient_confirmed) -- stays IN FLIGHT
        # under its receipt lease and is read only on proof -- the echoed
        # receipt, an ack/decision, a by-id read -- because the result may
        # ride a call the client already abandoned.
        if confirmed:
            seqs = [int(seq) for seq, _ in confirmed]
            rows = conn.execute(
                "SELECT message_id, event_kind, seq FROM xaacp_stream WHERE seq IN (%s) AND event_kind=?"
                % ",".join("?" * len(seqs)),
                (*seqs, xaacp_stream.EVENT_INCOMING),
            ).fetchall()
            now = time.time()
            conn.executemany(
                "INSERT OR IGNORE INTO msg_reads (message_id, role, read_at) VALUES (?, ?, ?)",
                [
                    (str(r[0]), "xaacp:" + actor_id, now)
                    for r in rows
                    if not xaacp_stream.recipient_confirmed(
                        str(r[1]), xaacp_stream.delivery_class_of(conn, int(r[2]))
                    )
                ],
            )
        conn.commit()
    _stream_transition_audit(
        project_root, session_id, actor_id, "confirm",
        [("surfaced", seq, cid, None) for seq, cid in confirmed],
    )
    return {
        "ok": True,
        "status": "confirmed",
        "stream_op": "confirm",
        "reader_actor_id": actor_id,
        "confirmed_claim_ids": [cid for _, cid in confirmed],
        "unconfirmed_claim_ids": [
            c for c in dict.fromkeys(str(x or "").strip() for x in (claim_ids or []))
            if c and c not in {cid for _, cid in confirmed}
        ],
    }


def _stream_transition_audit(project_root, session_id, actor_id, surface, notes) -> None:
    """stream_deliver, with state claimed | reclaimed | surfaced | abandoned."""
    for state, seq, claim_id, reclaims in notes:
        if state == "cursor_healed":
            # (state, healed_to, "", stored_before) -- see xaacp_stream.receive_cursor
            payload = {
                "session_id": session_id,
                "reader_actor_id": actor_id,
                "state": state,
                "healed_to": seq,
                "stored_cursor_before": reclaims,
                "surface": surface,
                "contract": "#1104: a stored receive cursor past an undelivered event is healed down",
            }
        else:
            payload = {
                "session_id": session_id,
                "reader_actor_id": actor_id,
                "stream_cursor": seq,
                "claim_id": claim_id,
                "state": state,
                "reclaim_count": reclaims,
                "surface": surface,
            }
        _audit_event(
            project_root,
            session_id,
            action_kind=f"stream_{state}",
            target_entity=actor_id,
            payload=payload,
            event_kind="stream_deliver",
        )


def _stream_remote_op(
    project_root: Path,
    authority,
    *,
    session_id: str,
    op: dict,
    host_session_id: str = "",
) -> dict:
    """Forward one stream op to the authority; bounded retry, never a silent empty.

    ``host_session_id`` (Stop-hook callers, which hold the host payload but no
    request context) is stamped as this request's host identity so the edge
    carries it in _meta exactly as a tool call would; the gate derives the
    caller route from it.
    """
    last: dict = {}
    for attempt in range(1, XAACP_REMOTE_CLAIM_MAX_ATTEMPTS + 1):
        token = None
        if host_session_id:
            from .mcp_server_runtime_helpers import (
                current_calling_host_kind,
                reset_request_host_identity,
                set_request_host_identity,
            )

            kind = str(current_calling_host_kind() or "").strip()
            token = set_request_host_identity(
                host_session_id, host_kind=kind if kind and kind != "unknown" else "claude_code"
            )
        try:
            last = authority.dispatch(
                project_root,
                mode="wait_next",
                session_id=session_id,
                timeout_seconds=0.0,
                # #1235: a keyword the PUBLIC payload never has. The remote
                # authority carries it in MCP _meta (aidocs/streamOp), never in
                # the tool arguments an agent shapes.
                stream_op=dict(op),
            )
        finally:
            if token is not None:
                reset_request_host_identity(token)
        if not isinstance(last, dict):
            last = {"ok": False, "status": "unavailable", "error": "xaacp hub returned a non-object"}
            continue
        transport = last.get("ok") is False and last.get("status") == "unavailable" and (
            "unreachable" in str(last.get("error") or "")
        )
        if not transport:
            break
    else:
        return {**last, "ok": False, "status": "unavailable", "attempts": XAACP_REMOTE_CLAIM_MAX_ATTEMPTS}
    if last.get("ok") is False:
        return last
    if last.get("stream_op") != op.get("op"):
        # An authority that predates the op answered a plain wait_next: do not
        # treat its payload as a claim (it may have replayed or surfaced).
        return {
            "ok": False,
            "status": "unavailable",
            "error": "the XAACP authority does not support stream claim/confirm (older gate build)",
        }
    return last


def xaacp_stream_claim_next(
    project_root: Path,
    *,
    session_id: str,
    actor_id: str,
    lane_id: str = "",
    reader_actor_kind: str = "",
    surface: str,
    limit: int = 1,
) -> dict:
    """THE READ API for a surfacing rail (#1061): PHASE ONE, claim, non-blocking.

    Same cursor and compare-and-set as `xaacp_wait_next`, local or cloud-bound
    alike (a cloud-bound project forwards to the authority; the gate derives the
    reader itself). Returns `{ok, status: claimed|empty, entries, claim_ids}`;
    each entry carries `cursor` and `claim_id`. A claim is IN FLIGHT for
    `CLAIM_LEASE_SECONDS`: call `xaacp_stream_confirm_surfaced` once the notice
    is actually in the returned tool result. Unconfirmed + expired -> claimable
    by a rail once more; after that the rails step over it and it stays open
    for wait_next (#1104: never abandoned undelivered). Transport failure -> `ok: False,
    status: 'unavailable'` after bounded retry, never an empty success.
    """
    sid = str(session_id or "").strip()
    aid = str(actor_id or "").strip()
    lane = str(lane_id or "").strip()
    via = str(surface or "").strip()
    if not sid or not aid or not via:
        return {"ok": False, "status": "invalid", "error": "session_id, actor_id and surface are required"}
    if via == "wait_next":
        return {"ok": False, "status": "invalid", "error": "'wait_next' is reserved for the park itself"}
    authority = xaacp_authority_for(project_root)
    if authority is not None:
        if getattr(authority, "reason", ""):
            return {"ok": False, "status": "unavailable", "error": str(authority.reason)}
        out = _stream_remote_op(
            project_root, authority, session_id=sid,
            op={"op": "claim", "surface": via, "limit": int(limit or 1)},
        )
        if out.get("ok") and str(out.get("reader_actor_id") or "") != aid:
            return {
                "ok": False,
                "status": "forbidden",
                "error": "the authority derived a different reader than the requesting actor",
                "reader_actor_id": str(out.get("reader_actor_id") or ""),
            }
        return out
    return _stream_claim_local(
        project_root, session_id=sid, actor_id=aid, lane_id=lane,
        reader_actor_kind=reader_actor_kind, surface=via, limit=limit,
    )


# ── consul-stop APIs (#1061, for lane-consul-stop) ───────────────────────

_CONSUL_SEATS = ("conductor", "co_conductor")


def _seat_of_host_local(project_root: Path, *, session_id: str, host_session_id: str) -> dict:
    sid = str(session_id or "").strip()
    hsid = str(host_session_id or "").strip()
    if not sid or not hsid:
        return {"ok": False, "status": "invalid", "error": "session_id and host_session_id required"}
    with _connect(project_root) as conn:
        rows = conn.execute(
            "SELECT actor_id, role FROM xaacp_actors WHERE session_id=? AND host_session_id=? "
            "AND role IN (?, ?) AND host_agent_id=''",
            (sid, hsid, *_CONSUL_SEATS),
        ).fetchall()
    base = {"ok": True, "stream_op": "seat_of_host", "session_id": sid, "host_session_id": hsid}
    if len(rows) != 1:
        return {**base, "seat_role": "", "actor_id": "", "peer_actor_id": None, "peer_live": False,
                **({"ambiguous": True} if rows else {})}
    role = str(rows[0]["role"])
    peer_role = _CONSUL_SEATS[1] if role == _CONSUL_SEATS[0] else _CONSUL_SEATS[0]
    peer = xaacp_seat_occupancy(project_root, session_id=sid, role=peer_role)
    peer_actor = str(peer.get("actor_id") or "") if peer.get("status") == "held" else ""
    return {
        **base,
        "seat_role": role,
        "actor_id": str(rows[0]["actor_id"]),
        "peer_role": peer_role,
        "peer_actor_id": peer_actor or None,
        "peer_live": bool(peer_actor) and peer.get("liveness") == XAACP_SEAT_LIVE,
    }


def _turn_mirror_local(
    project_root: Path,
    *,
    session_id: str,
    host_session_id: str,
    body: str,
    subject: str,
    sha256: str,
    pointer: str,
    causal_turn_id: str,
) -> dict:
    from . import xaacp_stream

    turn = str(causal_turn_id or "").strip()
    if not turn or not str(body or "").strip():
        return {"ok": False, "status": "invalid", "error": "body and causal_turn_id required"}
    seat = _seat_of_host_local(project_root, session_id=session_id, host_session_id=host_session_id)
    if not seat.get("ok"):
        return seat
    if not seat["seat_role"]:
        return {"ok": False, "status": "forbidden", "stream_op": "turn_mirror",
                "error": "this host session does not currently hold a Consul seat in the session"}
    sid = seat["session_id"]
    ref = f"turn:{turn}"

    def _existing() -> dict | None:
        with _connect(project_root) as conn:
            row = conn.execute(
                "SELECT message_id FROM xaacp_stream WHERE session_id=? AND origin='hook' "
                "AND causal_ref=? AND event_kind='incoming' ORDER BY seq LIMIT 1",
                (sid, ref),
            ).fetchone()
        return None if row is None else {
            "ok": True, "stream_op": "turn_mirror", "message_id": str(row[0]), "duplicate": True,
        }

    prior = _existing()
    if prior is not None:
        return prior
    if not seat["peer_actor_id"]:
        return {"ok": False, "status": "peer_absent", "stream_op": "turn_mirror",
                "error": f"no holder of the peer seat {seat.get('peer_role')!r}; nothing mirrored"}
    from .receive_lease_stop import MIRROR_MESSAGE_KIND

    # The SENDER's subject (the Stop hook names the turn), validated after the
    # seat verdict; never derived here.
    subject, problem = xaacp_validate_subject(subject)
    if problem:
        return {"ok": False, "status": "invalid", "field": "subject", "stream_op": "turn_mirror", "error": problem}
    sent = xaacp_send(
        project_root,
        session_id=sid,
        sender_actor_id=seat["actor_id"],
        sender_actor_kind="seat",
        target_actor_id=seat["peer_actor_id"],
        lane_id="",
        message_kind=MIRROR_MESSAGE_KIND,
        body=str(body),
        subject=subject,
        metadata={"sha256": str(sha256 or ""), "pointer": str(pointer or ""), "causal_turn_id": turn,
                  "seat_role": seat["seat_role"]},
        target_route_state="live" if seat["peer_live"] else "unverified",
        origin=xaacp_stream.ORIGIN_HOOK,
        causal_ref=ref,
    )
    if sent.get("ok") and sent.get("stream_cursor") is None:
        with _connect(project_root) as conn:
            conn.execute("DELETE FROM messages WHERE id=? AND direction='xaacp'", (sent["message_id"],))
            conn.commit()
        return _existing() or {"ok": False, "status": "error", "error": "turn mirror lost a race"}
    if not sent.get("ok"):
        return sent
    return {"ok": True, "stream_op": "turn_mirror", "message_id": sent["message_id"], "duplicate": False,
            "delivery": sent.get("delivery")}


#: Return kinds that END a park by authority rather than by the park itself.
_PARK_REVOKED_KINDS = frozenset({"cancelled", "revoked", "released", "superseded"})
#: ``park_live_reason`` per receive-lease state of the CURRENT, not-returned park.
_PARK_LEASE_REASON = {
    "live": "live", "expired": "expired", "released": "revoked", "settled": "returned", "none": "not_armed",
}
#: Permitted clock skew on a park timestamp read back: an enter or return
#: further in the FUTURE than this (a negative age) proves nothing.
XAACP_PARK_CLOCK_SKEW_SECONDS = 30.0
_PARK_SNAPSHOT_COLUMNS = (
    "last_park_enter_at", "last_park_return_at", "last_return_kind", "last_park_requested_seconds",
    "last_park_granted_seconds", "last_return_reason", "last_elapsed_seconds", "last_park_id",
    "last_park_gen", "last_park_forwarded",
)
#: The fields that identify ONE park state; a change between the two park-log
#: reads of a snapshot means another park (or a return) landed in between.
_PARK_IDENTITY = ("last_park_id", "last_park_gen", "last_park_enter_at", "last_park_return_at", "last_return_kind")


def _park_log_read(project_root: Path, sid: str, aid: str) -> tuple[dict | None, str]:
    """ONE read of the actor's park-log row and the park-log epoch: one
    connection, one read transaction."""
    with _connect(project_root) as conn:
        conn.execute("BEGIN")
        try:
            row = conn.execute(
                f"SELECT {', '.join(_PARK_SNAPSHOT_COLUMNS)} FROM xaacp_park_log "  # noqa: S608 - constant columns
                "WHERE session_id=? AND actor_id=?",
                (sid, aid),
            ).fetchone()
            meta = conn.execute("SELECT epoch FROM xaacp_park_meta WHERE id = 1").fetchone()
        finally:
            conn.rollback()
    snap = dict(zip(_PARK_SNAPSHOT_COLUMNS, tuple(row), strict=True)) if row is not None else None
    return snap, (str(meta[0] or "") if meta is not None else "")


def _park_classify(
    project_root: Path, sid: str, aid: str, snap: dict | None, epoch: str, ts: float
) -> tuple[bool, str]:
    """``(live, reason)`` for THE park ``snap`` describes (its generation +
    epoch). The lease state is read FIRST: a released lease is revoked and an
    unreadable one unknown before any boundary is considered (Argus r2 (1))."""
    if snap is None or snap["last_park_enter_at"] is None:
        return False, "never_parked"
    if float(snap["last_park_enter_at"]) - ts > XAACP_PARK_CLOCK_SKEW_SECONDS:
        return False, "unknown"  # entered in the future beyond the skew
    if not epoch:
        return False, "unknown"
    from .receive_lease_store import ReceiveLeaseStore

    state = ReceiveLeaseStore().park_lease_state(
        project_root, session_id=sid, actor_id=aid, park_gen=snap["last_park_gen"], park_epoch=epoch, now=ts,
    )
    if snap["last_park_return_at"] is None:
        return state == "live", _PARK_LEASE_REASON.get(state, "unknown")
    kind = str(snap["last_return_kind"] or "")
    if state == "released" or kind in _PARK_REVOKED_KINDS:
        return False, "revoked"
    age = ts - float(snap["last_park_return_at"])
    if (
        snap["last_park_forwarded"]
        and kind == "timeout"
        and state == "settled"
        and -XAACP_PARK_CLOCK_SKEW_SECONDS <= age <= XAACP_PARK_LEASE_TTL_SECONDS
    ):
        return False, "slice_boundary"
    return False, "returned"


def _park_snapshot_local(
    project_root: Path, *, session_id: str, actor_id: str, now: float | None = None
) -> dict:
    """ONE coherent answer for this actor's CURRENT park on THIS store:
    ``{"snapshot": park-log row | None, "epoch", "park_live", "park_live_reason"}``.

    LIVE: the current park (entered, not returned) holds a waiting receive
    lease under its own server generation + epoch, heartbeat-fresh. Otherwise
    the REASON: ``never_parked``; ``not_armed``; ``expired``; ``revoked``
    (lease released, or ended by cancel/revoke); ``returned``; ``unknown``;
    or ``slice_boundary`` -- a FORWARDED park whose slice returned on timeout
    within one heartbeat TTL with its lease settled (not released), so the
    same park's next slice may be on its way; only the edge can tell, by the
    shared park id.

    NO SPLICE (Argus r2 (2)): the verdict is computed for the park the
    snapshot's row describes, and the lease lives in another store, so the
    row is read again after the lease read; if the park changed in between
    the read is retried, and after three tries answers ``unknown``. A park-log
    read fault propagates (the caller's authority_unavailable path).
    """
    sid = str(session_id or "").strip()
    aid = str(actor_id or "").strip()
    ts = float(now if now is not None else time.time())
    snap, epoch = None, ""
    for _attempt in range(3):
        snap, epoch = _park_log_read(project_root, sid, aid)
        live, reason = _park_classify(project_root, sid, aid, snap, epoch, ts)
        again, epoch_again = _park_log_read(project_root, sid, aid)
        same = epoch == epoch_again and (
            (snap is None and again is None)
            or (snap is not None and again is not None and all(snap[k] == again[k] for k in _PARK_IDENTITY))
        )
        if same:
            return {"snapshot": snap, "epoch": epoch, "park_live": live, "park_live_reason": reason}
        snap, epoch = again, epoch_again
    return {"snapshot": snap, "epoch": epoch, "park_live": False, "park_live_reason": "unknown"}


def xaacp_live_park_id_local(
    project_root: Path, *, session_id: str, actor_id: str, now: float | None = None
) -> str:
    """The id of this actor's LIVE park on THIS store, or "". On an edge it is
    the forwarded park key the hub's park log holds for the same park. Any
    fault answers "": liveness that cannot be proven is not held."""
    try:
        snap = _park_snapshot_local(project_root, session_id=session_id, actor_id=actor_id, now=now)
    except Exception:  # noqa: BLE001
        return ""
    row = snap["snapshot"] or {}
    return str(row.get("last_park_id") or "") if snap["park_live"] else ""


def _last_park_local(
    project_root: Path, *, session_id: str, actor_id: str, now: float | None = None
) -> dict:
    sid = str(session_id or "").strip()
    aid = str(actor_id or "").strip()
    if not sid or not aid:
        return {"ok": False, "status": "invalid", "error": "session_id and actor_id required"}
    # Every park field AND the verdict come from ONE snapshot (no splice).
    snap = _park_snapshot_local(project_root, session_id=sid, actor_id=aid, now=now)
    row = snap["snapshot"] or {}
    marker = xaacp_stream_activity_marker(project_root, session_id=sid, actor_id=aid)
    return {
        "ok": True,
        "stream_op": "last_park",
        "session_id": sid,
        "actor_id": aid,
        "last_park_enter_at": row.get("last_park_enter_at"),
        "last_park_return_at": row.get("last_park_return_at"),
        "last_return_kind": str(row.get("last_return_kind") or ""),
        "last_park_requested_seconds": row.get("last_park_requested_seconds"),
        "last_park_granted_seconds": row.get("last_park_granted_seconds"),
        "last_return_reason": str(row.get("last_return_reason") or ""),
        "last_elapsed_seconds": row.get("last_elapsed_seconds"),
        "last_park_id": str(row.get("last_park_id") or ""),
        "last_park_gen": int(row.get("last_park_gen") or 0),
        "park_epoch": snap["epoch"],
        "activity_marker": marker.get("marker", ""),
        # The seated-Consul Stop duty's ONE question: is a park live now? And
        # when not, the authority's reason (slice_boundary is the only one an
        # edge may bridge, and only for the same park id).
        "park_live": snap["park_live"],
        "park_live_reason": snap["park_live_reason"],
    }


def _consul_remote_or_local(project_root: Path, *, session_id: str, op: dict, host_session_id: str, local):
    authority = xaacp_authority_for(project_root)
    if authority is None:
        return local()
    if getattr(authority, "reason", ""):
        return {"ok": False, "status": "unavailable", "error": str(authority.reason)}
    return _stream_remote_op(
        project_root, authority, session_id=session_id, op=op, host_session_id=host_session_id
    )


def xaacp_seat_of_host(project_root: Path, *, session_id: str, host_session_id: str) -> dict:
    """Which Consul seat (if any) this host session holds, and its peer. Local or forwarded."""
    return _consul_remote_or_local(
        project_root, session_id=session_id, op={"op": "seat_of_host"}, host_session_id=host_session_id,
        local=lambda: _seat_of_host_local(project_root, session_id=session_id, host_session_id=host_session_id),
    )


def xaacp_turn_mirror_append(
    project_root: Path,
    *,
    session_id: str,
    host_session_id: str,
    body: str,
    subject: str,
    sha256: str,
    pointer: str,
    causal_turn_id: str,
) -> dict:
    """Mirror a seated Consul's turn to its peer seat (origin='hook').

    ``subject`` is the SENDER's (the Stop hook names the turn); the authority
    never derives one, and forwarding it needs a protocol-2 gate.

    The authority verifies the host session CURRENTLY holds a seat in the
    session (the gate uses its own derived caller host identity, never the
    payload), sends to the peer seat, idempotent on (session, causal_turn_id).
    """
    op = {"op": "turn_mirror", "body": str(body or ""), "subject": str(subject or ""), "sha256": str(sha256 or ""),
          "pointer": str(pointer or ""), "causal_turn_id": str(causal_turn_id or "")}
    return _consul_remote_or_local(
        project_root, session_id=session_id, op=op, host_session_id=host_session_id,
        local=lambda: _turn_mirror_local(
            project_root, session_id=session_id, host_session_id=host_session_id, body=body,
            subject=subject, sha256=sha256, pointer=pointer, causal_turn_id=causal_turn_id,
        ),
    )


def xaacp_last_park(
    project_root: Path, *, session_id: str, actor_id: str, host_session_id: str = ""
) -> dict:
    """The authority's park bookkeeping for one actor + its activity marker.

    From a Stop-hook process on a cloud-bound project pass ``host_session_id``:
    the edge stamps it as the request host identity and the gate derives the
    actor from it; a derived actor different from ``actor_id`` is refused.
    ``activity_marker`` advances ONLY on stream events (messages to/from the
    actor and outcomes) -- not on tool calls.
    """
    authority = xaacp_authority_for(project_root)
    if authority is None:
        return _last_park_local(project_root, session_id=session_id, actor_id=actor_id)
    out = _consul_remote_or_local(
        project_root, session_id=session_id, op={"op": "last_park"}, host_session_id=host_session_id,
        local=lambda: {},
    )
    if out.get("ok") and str(out.get("actor_id") or "") != str(actor_id or "").strip():
        return {"ok": False, "status": "forbidden",
                "error": "the authority derived a different actor than the requested one"}
    return out


OPERATOR_TRANSPORTS = frozenset({"dashboard", "ups", "xaacp"})


def xaacp_session_seat_hosts(
    project_root: Path, *, session_id: str, conn: sqlite3.Connection | None = None
) -> list[tuple[str, str]]:
    """``(role, host_session_id)`` of every seat holder of the session. The ONE
    query both ``xaacp_session_operator`` and the dashboard claim's atomic
    first-claim check (#1323) read the seat candidates from. ``conn`` reads it
    on a connection that already holds the registry (``xaacp_seat_registry_locked``)."""
    sql = "SELECT role, host_session_id FROM xaacp_actors WHERE session_id=? AND role != ''"
    args = (str(session_id or "").strip(),)
    if conn is not None:
        rows = conn.execute(sql, args).fetchall()
    else:
        with _connect(project_root) as own:
            rows = own.execute(sql, args).fetchall()
    return [(str(r["role"] or ""), str(r["host_session_id"] or "")) for r in rows]


@contextlib.contextmanager
def xaacp_seat_registry_locked(project_root: Path, *, session_id: str):
    """HOLD THE SEAT REGISTRY STILL and yield the session's seat hosts read under it.

    #1323 I3. The canonical resolver counts the CURRENT seat holders' operators,
    and the registry changes on its own (``xaacp_claim_seat``, seat succession,
    release, the seat reaper, re-registration, prune). A dashboard claim that
    read the seats and then committed its binding could acknowledge a claim the
    resolver no longer agreed with. This takes the comms database's WRITE lock
    (``BEGIN IMMEDIATE``) for the body, so every one of those writers waits on
    busy_timeout until the body is done; readers are not blocked (WAL).

    LOCK ORDER: this lock FIRST, the binding store's second, always. Nothing that
    holds the binding store's lock ever takes this one (that store imports no
    conductor_comms), so the order cannot invert. The body must not write to this
    database on another connection: it would wait on its own lock.

    The transaction writes nothing; it is rolled back on exit, which releases the
    lock -- after the body's own commit, never before."""
    conn = _connect(project_root)
    try:
        if conn.in_transaction:
            conn.commit()
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield xaacp_session_seat_hosts(project_root, session_id=session_id, conn=conn)
        finally:
            conn.rollback()
    finally:
        conn.close()


def xaacp_session_operator(project_root: Path, *, session_id: str) -> dict:
    """WHO IS THIS SESSION'S OPERATOR (r0). Read-only; fails closed.

    The durable record is the approved host-operator binding
    (host_operator_binding_store). Candidates: the operator bound to the host
    session of each seat holder of this session, plus every approved binding
    whose aidocs_session_id is this session. Exactly ONE distinct user must
    result; none -> unresolvable, several -> ambiguous. Both refuse.
    """
    sid = str(session_id or "").strip()
    if not sid:
        return {"ok": False, "status": "invalid", "error": "session_id required"}
    try:
        from .host_operator_binding_store import HostOperatorBindingStore

        store = HostOperatorBindingStore()
        users: dict[str, str] = {}
        for role, host_session_id in xaacp_session_seat_hosts(project_root, session_id=sid):
            uid = store.resolve_operator(project_root, host_session_id)
            if uid:
                users.setdefault(uid, f"seat:{role}")
        for binding in store.list_bindings(project_root, statuses=("approved",)):
            if str(binding.aidocs_session_id or "").strip() == sid and binding.operator_user_id:
                users.setdefault(str(binding.operator_user_id), "session_binding")
    except Exception as exc:  # noqa: BLE001 -- unreadable is not a pass
        return {"ok": False, "status": "unavailable", "error": f"operator binding unreadable: {type(exc).__name__}"}
    if not users:
        return {"ok": False, "status": "unresolved", "error": "no approved operator binding for this session"}
    if len(users) > 1:
        return {"ok": False, "status": "ambiguous", "error": "more than one operator is bound to this session"}
    uid, source = next(iter(users.items()))
    return {"ok": True, "operator_user_id": uid, "source": source}


def _operator_principal_refusal(
    operator_principal: dict,
    *,
    project_root: Path | None = None,
    session_id: str = "",
    allow_local_process: bool = False,
) -> tuple[dict | None, dict]:
    """SERVER-SIDE operator check. Returns (refusal, principal_used).

    On the gate the principal is the GATE-RESOLVED one (never the payload): it
    must be an org admin of the bound project, and a supplied principal that
    names a different user is refused. Off the gate (unbound local project)
    this is an in-process call with no MCP surface; the supplied principal is
    recorded with `principal_source='local_process'`.
    """
    supplied = dict(operator_principal or {})
    try:
        from .mcp_server_runtime_helpers import current_gate_principal

        gate_principal = current_gate_principal()
    except Exception:
        gate_principal = None
    if gate_principal:
        # The org-admin verdict is the private gate's, through the gate-hooks
        # seam. No hook registered (a public build): refuse gate_only.
        from . import gate_hooks

        org_admin = gate_hooks.get(gate_hooks.ORG_ADMIN)
        if org_admin is None:
            from .gate_only import GATE_ONLY, gate_only_reason

            return {
                "ok": False,
                "status": "forbidden",
                "blocked_by": GATE_ONLY,
                "error": gate_only_reason("operator append for a gate principal (org admin)"),
            }, {}
        try:
            admin = bool(org_admin(gate_principal))
        except Exception:
            admin = False
        if not admin:
            return {
                "ok": False,
                "status": "forbidden",
                "error": "operator append requires an authenticated org-admin operator principal",
            }, {}
        claimed = str(supplied.get("user_id") or "").strip()
        actual = str(gate_principal.get("user_id") or "").strip()
        if claimed and claimed != actual:
            return {
                "ok": False,
                "status": "forbidden",
                "error": "supplied operator principal does not match the authenticated principal",
            }, {}
        # ORG ADMIN IS NECESSARY, NOT SUFFICIENT (r0a send-back): the principal
        # must BE this session's bound operator.
        bound = xaacp_session_operator(project_root, session_id=session_id)
        if not bound.get("ok"):
            return {
                "ok": False,
                "status": "forbidden",
                "error": f"the session's bound operator could not be resolved: {bound.get('error')}",
            }, {}
        if bound["operator_user_id"] != actual:
            return {
                "ok": False,
                "status": "forbidden",
                "error": "the authenticated principal is not this session's bound operator",
            }, {}
        return None, {"user_id": actual, "principal_source": f"gate:{bound['source']}"}
    if not allow_local_process:
        return {
            "ok": False,
            "status": "forbidden",
            "error": "operator append through a tool dispatch requires a gate-resolved principal",
        }, {}
    user = str(supplied.get("user_id") or "").strip()
    if not user:
        return {"ok": False, "status": "forbidden", "error": "operator principal user_id required"}, {}
    return None, {"user_id": user, "principal_source": "local_process"}


def xaacp_operator_append(
    project_root: Path,
    *,
    session_id: str,
    target_actor_id: str,
    body: str,
    subject: str,
    causal_ref: str,
    operator_principal: dict,
    transport: str,
) -> dict:
    """THE OPERATOR BRIDGE APPEND (#1061, for lane-operator-bridge), on the authority.

    ``subject`` is the SENDER's (the bridge sets it); never derived here.

    In-process API. The off-gate `local_process` principal path is reachable
    ONLY here; the ai_msg dispatch route calls `_xaacp_operator_append` with
    local-process trust disabled, so a tool call can never use it.
    """
    return _xaacp_operator_append(
        project_root,
        session_id=session_id,
        target_actor_id=target_actor_id,
        body=body,
        subject=subject,
        causal_ref=causal_ref,
        operator_principal=operator_principal,
        transport=transport,
        _allow_local_process=True,
    )


def _xaacp_operator_append(
    project_root: Path,
    *,
    session_id: str,
    target_actor_id: str,
    body: str,
    subject: str,
    causal_ref: str,
    operator_principal: dict,
    transport: str,
    _allow_local_process: bool,
) -> dict:
    """Implementation of :func:`xaacp_operator_append`.

    Stores one `origin='operator'` incoming stream entry (xaacp_send) behind the
    server-side principal check. IDEMPOTENT on (session_id, origin='operator',
    causal_ref): a repeat returns the ORIGINALLY stored message and target and
    never re-resolves the target. Role aliases resolve once, at first append.
    Sender is `operator:<user_id>` from the verified principal. Nothing here is
    reachable as an ai_msg parameter: origin/causal_ref have no public spelling.
    """
    from . import xaacp_stream

    sid = str(session_id or "").strip()
    ref = str(causal_ref or "").strip()
    via = str(transport or "").strip().lower()
    if not sid or not ref or not str(target_actor_id or "").strip() or not str(body or "").strip():
        return {"ok": False, "status": "invalid", "error": "session_id, target_actor_id, body and causal_ref are required"}
    if via not in OPERATOR_TRANSPORTS:
        return {"ok": False, "status": "invalid", "error": f"transport must be one of {sorted(OPERATOR_TRANSPORTS)}"}
    refused = _xaacp_authority_refusal(project_root)
    if refused is not None:
        return refused
    denied, principal = _operator_principal_refusal(
        operator_principal,
        project_root=project_root,
        session_id=sid,
        allow_local_process=_allow_local_process,
    )
    if denied is not None:
        return denied
    # The SENDER's subject, validated after authority (a forbidden caller
    # learns nothing about the payload schema). Never derived here.
    subject, problem = xaacp_validate_subject(subject)
    if problem:
        return {"ok": False, "status": "invalid", "field": "subject", "error": problem}

    def _existing() -> dict | None:
        with _connect(project_root) as conn:
            row = conn.execute(
                "SELECT s.seq, s.message_id, s.reader_actor_id FROM xaacp_stream s "
                "WHERE s.session_id=? AND s.origin='operator' AND s.causal_ref=? "
                "AND s.event_kind='incoming' ORDER BY s.seq LIMIT 1",
                (sid, ref),
            ).fetchone()
        if row is None:
            return None
        return {
            "ok": True,
            "status": "pending",
            "idempotent_replay": True,
            "message_id": str(row["message_id"]),
            "target_actor_id": str(row["reader_actor_id"]),
            "stream_cursor": int(row["seq"]),
            "origin": xaacp_stream.ORIGIN_OPERATOR,
            "causal_ref": ref,
        }

    prior = _existing()
    if prior is not None:
        return prior
    resolution = xaacp_resolve_send_target(
        project_root, session_id=sid, target_actor_id=target_actor_id
    )
    if not resolution.get("ok"):
        return resolution
    target = str(resolution["route"]["actor_id"])
    sent = xaacp_send(
        project_root,
        session_id=sid,
        sender_actor_id=f"operator:{principal['user_id']}",
        sender_actor_kind="seat",
        target_actor_id=target,
        lane_id="",
        message_kind="operator_prompt",
        body=str(body),
        subject=subject,
        metadata={"operator_transport": via, "principal_source": principal["principal_source"]},
        target_route_state=str(resolution.get("route_state") or "live"),
        origin=xaacp_stream.ORIGIN_OPERATOR,
        causal_ref=ref,
    )
    if sent.get("ok") and sent.get("stream_cursor") is None:
        # Lost the idempotency race to a concurrent append of the same ref: the
        # unique index refused our stream entry. Drop our orphan row; answer the
        # winner's.
        with _connect(project_root) as conn:
            conn.execute("DELETE FROM messages WHERE id=? AND direction='xaacp'", (sent["message_id"],))
            conn.commit()
        return _existing() or {"ok": False, "status": "error", "error": "operator append lost a race and found no winner"}
    if not sent.get("ok"):
        return sent
    return {
        **sent,
        "idempotent_replay": False,
        "target_actor_id": target,
        "origin": xaacp_stream.ORIGIN_OPERATOR,
        "causal_ref": ref,
    }


def xaacp_stream_confirm_surfaced(
    project_root: Path,
    *,
    session_id: str,
    actor_id: str,
    claim_ids: list[str],
) -> dict:
    """PHASE TWO: the claimed entries were rendered. Local or cloud-bound alike.

    Returns `{ok, confirmed_claim_ids, unconfirmed_claim_ids}`. A claim id that
    was re-issued after lease expiry, abandoned, or belongs to another reader
    is unconfirmed. A confirmed event never surfaces again.
    """
    sid = str(session_id or "").strip()
    aid = str(actor_id or "").strip()
    ids = [str(c or "").strip() for c in (claim_ids or []) if str(c or "").strip()]
    if not sid or not aid:
        return {"ok": False, "status": "invalid", "error": "session_id and actor_id are required"}
    authority = xaacp_authority_for(project_root)
    if authority is not None:
        if getattr(authority, "reason", ""):
            return {"ok": False, "status": "unavailable", "error": str(authority.reason)}
        out = _stream_remote_op(
            project_root, authority, session_id=sid,
            op={"op": "confirm", "claim_ids": ids},
        )
        if out.get("ok") and str(out.get("reader_actor_id") or "") != aid:
            return {"ok": False, "status": "forbidden", "error": "the authority derived a different reader than the requesting actor"}
        return out
    return _stream_confirm_local(project_root, session_id=sid, actor_id=aid, claim_ids=ids)


def xaacp_register_actor(
    project_root: Path,
    *,
    actor_id: str,
    host_session_id: str,
    host_kind: str,
    session_id: str,
    actor_kind: str = "agent",
    source: str = "xaacp_call",
    host_agent_id: str = "",
    worker_id: str = "",
    lane_id: str = "",
) -> None:
    """Upsert one non-worker actor and stamp positive current-generation presence.

    The boot stamp proves only that this actor spoke through this MCP generation;
    it is never used to infer death when a later generation does not match.

    #1007: ``host_agent_id`` / ``worker_id`` / ``lane_id`` extend the SAME row.
    A generic ``actor_kind='agent'`` re-registration (every XAACP call does one)
    never DOWNGRADES a row already established as conductor/subagent/lane_worker.
    """
    aid = str(actor_id or "").strip()
    hsid = str(host_session_id or "").strip()
    hkind = str(host_kind or "").strip()
    sid = str(session_id or "").strip()
    kind = str(actor_kind or "agent").strip() or "agent"
    if not aid or not hsid or not sid:
        return
    # Positive presence, never a death predicate. Every real XAACP call reaches
    # this writer through xaacp_dispatch, so the process boot token proves only
    # that THIS actor has spoken through THIS MCP generation. A later generation
    # mismatch means "not observed here", never "dead"; agent_audit keeps that
    # distinction and can still prove the actor via another positive rung.
    try:
        from .managed_mode_service import current_boot_token

        seen_boot = str(current_boot_token() or "").strip()
    except Exception:  # noqa: BLE001 — absent evidence is not registration failure
        seen_boot = ""
    with _connect(project_root) as conn:
        conn.execute(
            "INSERT INTO xaacp_actors "
            "(actor_id, host_session_id, host_kind, session_id, actor_kind, source, "
            "last_seen_boot_token, updated_at, host_agent_id, worker_id, lane_id) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(actor_id) DO UPDATE SET "
            "host_session_id=excluded.host_session_id, host_kind=excluded.host_kind, "
            "session_id=excluded.session_id, "
            "actor_kind=CASE WHEN excluded.actor_kind='agent' "
            "AND xaacp_actors.actor_kind IN ('conductor','subagent','lane_worker') "
            "THEN xaacp_actors.actor_kind ELSE excluded.actor_kind END, "
            "source=excluded.source, last_seen_boot_token=excluded.last_seen_boot_token, "
            "updated_at=excluded.updated_at, "
            "host_agent_id=CASE WHEN excluded.host_agent_id='' "
            "THEN xaacp_actors.host_agent_id ELSE excluded.host_agent_id END, "
            "worker_id=CASE WHEN excluded.worker_id='' "
            "THEN xaacp_actors.worker_id ELSE excluded.worker_id END, "
            "lane_id=CASE WHEN excluded.lane_id='' "
            "THEN xaacp_actors.lane_id ELSE excluded.lane_id END",
            (
                aid,
                hsid,
                hkind,
                sid,
                kind,
                str(source or ""),
                seen_boot,
                time.time(),
                str(host_agent_id or "").strip(),
                str(worker_id or "").strip(),
                str(lane_id or "").strip(),
            ),
        )
        conn.commit()


def _xaacp_actor_attached(project_root: Path, actor_id: str, session_id: str) -> bool:
    """Is this actor attached (has an authoritative row) in this session?"""
    aid = str(actor_id or "").strip()
    sid = str(session_id or "").strip()
    if not aid or not sid:
        return False
    with _connect(project_root) as conn:
        row = conn.execute(
            "SELECT 1 FROM xaacp_actors WHERE actor_id=? AND session_id=?", (aid, sid)
        ).fetchone()
    return row is not None


def _xaacp_attach_route(project_root: Path, route: dict, *, source: str) -> dict:
    """THE local attach primitive (#1095 step 4, r0b2 804329fc-66d).

    Makes an already-proven caller addressable in the session it is already
    bound to: an idempotent upsert of EXACTLY the derived route. It never
    binds, rebinds or selects anything, and the caller supplies none of the
    identity -- every field comes from ``route`` (xaacp_resolve_caller_route).
    xaacp_register_actor already preserves a stronger existing actor_kind and
    the seat column, so re-attaching never demotes a conductor or a seat.

    A WORKER is spawn-owned: its row is never reminted or relocated here.
    """
    actor_id = str(route.get("actor_id") or "").strip()
    session_id = str(route.get("session_id") or "").strip()
    kind = str(route.get("actor_kind") or "agent").strip() or "agent"
    if not actor_id or not session_id:
        return {
            "ok": False,
            "status": "needs_binding",
            "error": "caller has no canonical XAACP actor/session binding",
            "remedy": "ai_session(mode='connect')",
        }
    if kind == "worker":
        return {
            "ok": True,
            "status": "not_applicable",
            "reason": "already_spawn_owned",
            "actor_id": actor_id,
            "session_id": session_id,
        }
    from .mcp_server_runtime_helpers import current_calling_host_kind

    hsid = str(route.get("host_session_id") or "").strip()
    agent = str(route.get("host_agent_id") or "").strip()
    xaacp_register_actor(
        project_root,
        actor_id=actor_id,
        host_session_id=hsid,
        host_kind=str(current_calling_host_kind() or "").strip(),
        session_id=session_id,
        actor_kind=kind,
        source=str(source or "xaacp_attach"),
        host_agent_id=agent,
    )
    # THE RECEIPT IS THE ROW, NOT THE CALL. xaacp_register_actor returns
    # silently when an identity field is missing; reporting "attached" then
    # would be a success receipt for a write that never happened.
    if not _xaacp_actor_attached(project_root, actor_id, session_id):
        return {
            "ok": False,
            "status": "error",
            "error": "attach wrote no actor row (the derived route lacks a host session)",
            "actor_id": actor_id,
            "session_id": session_id,
        }
    if str(route.get("host_agent_provenance") or "") == _XAACP_AXIS_WINDOW:
        _xaacp_run_axis_audit(
            project_root,
            session_id,
            action_kind="xaacp_web_run_axis_attach",
            actor_id=actor_id,
            actor_kind=kind,
            host_session_id=hsid,
            host_agent_id=agent,
            axis_provenance=_XAACP_AXIS_WINDOW,
        )
    return {
        "ok": True,
        "status": "attached",
        "actor_id": actor_id,
        "session_id": session_id,
        "actor_kind": kind,
    }


def xaacp_register_current_caller(project_root: Path, *, source: str) -> dict:
    """Attach the CURRENT caller on THIS process's registry -- the connect doors'
    entry (#1095). Same primitive as ``xaacp_attach``.

    Never writes the local copy of a cloud-bound project (the gate owns that
    registry; a local row would fork it -- use ``xaacp_attach_on_connect``,
    which forwards). Never raises; the result says what happened.
    """
    try:
        if xaacp_authority_for(project_root) is not None:
            return {"registered": False, "reason": "remote_authority"}
        route = xaacp_resolve_caller_route(project_root)
    except Exception:  # noqa: BLE001 -- an unanswerable caller is not registered
        logger.exception("XAACP current-caller resolution failed")
        return {"registered": False, "reason": "route_unresolvable"}
    if not str(route.get("actor_id") or "").strip() or not str(
        route.get("session_id") or ""
    ).strip():
        return {"registered": False, "reason": "no_derived_identity"}
    if str(route.get("actor_kind") or "") == "worker":
        return {"registered": False, "reason": "worker_registered_at_spawn"}
    try:
        out = _xaacp_attach_route(project_root, route, source=source)
    except Exception:  # noqa: BLE001 -- a connect never fails on this
        logger.exception("XAACP current-caller registration failed")
        return {"registered": False, "reason": "registry_unavailable"}
    return {
        "registered": out.get("status") == "attached",
        "actor_id": out.get("actor_id", ""),
        "session_id": out.get("session_id", ""),
    }


def xaacp_attach_on_connect(
    project_root: Path, *, session_id: str, confirm_token: str = ""
) -> dict:
    """Attach the caller after a SUCCESSFUL local ai_session(connect) (#1095).

    Routed through the ONE authority: a local/unbound project attaches here; a
    cloud-bound project attaches on the GATE, where the registry lives, and no
    local shadow row is written. The gate side needs its own binding for this
    caller, made by the gate's two-phase ai_session(connect); the authority
    performs it as part of THIS explicit connect and relays its confirmation
    (confirm_token) -- never from an ordinary XAACP call.
    """
    try:
        authority = xaacp_authority_for(project_root)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "status": "unavailable", "error": f"{type(exc).__name__}"}
    if authority is None:
        return xaacp_register_current_caller(project_root, source="ai_session_connect")
    connect_and_attach = getattr(authority, "connect_and_attach", None)
    if not callable(connect_and_attach):
        return {"ok": False, "status": "unavailable", "error": "authority cannot attach"}
    return connect_and_attach(
        Path(project_root), session_id=str(session_id or ""), confirm_token=str(confirm_token or "")
    )


def xaacp_touch_actor_liveness(project_root: Path, actor_id: str) -> bool:
    """Refresh an EXISTING actor's liveness stamp (#1095). Returns True iff a
    row was refreshed.

    The stamp is what seat occupancy reads as "last spoke". It used to ride
    every XAACP call through the dispatcher's UPSERT; it now rides the host
    lifecycle (PreToolUse hook; the call boundary of non-read-only tools).
    Never creates a row -- registration is an explicit attachment act -- and
    never creates the store: a project with no XAACP registry has nobody to
    keep alive.
    """
    aid = str(actor_id or "").strip()
    db = _db_path(Path(project_root))
    if not aid or not db.is_file():
        return False
    # THE AUTHORITATIVE STORE ONLY (r0b2 f1531e47-d73 blocker 1). On a
    # CLOUD-BOUND project the gate owns the registry; a local xaacp_actors row
    # there is a pre-step-4 shadow, and refreshing it would keep a forked copy
    # "alive" forever. So a cloud-bound project NEVER has a local row touched --
    # including when its authority is unreachable, and fail-closed when the
    # question itself cannot be answered. The gate row is refreshed by the
    # gate's own call boundary when a forwarded call reaches it.
    # ONLY A PROVEN-LOCAL project refreshes a local row (r0b2 dddda188-dad):
    # BOUND and UNRESOLVABLE both leave it untouched -- an unreadable identity
    # is unknown, never "local".
    try:
        from .xaacp_authority import XAACP_PROJECT_LOCAL, classify_xaacp_project

        if classify_xaacp_project(Path(project_root)).state != XAACP_PROJECT_LOCAL:
            return False
    except Exception:  # noqa: BLE001 -- unknown authority: never touch local
        return False
    try:
        from .managed_mode_service import current_boot_token

        seen_boot = str(current_boot_token() or "").strip()
    except Exception:  # noqa: BLE001 -- absent evidence is not a failure
        seen_boot = ""
    try:
        with _canonical_connect(str(db), timeout=5) as conn:
            cur = conn.execute(
                "UPDATE xaacp_actors SET updated_at=?, "
                "last_seen_boot_token=CASE WHEN ?='' THEN last_seen_boot_token ELSE ? END "
                "WHERE actor_id=?",
                (time.time(), seen_boot, seen_boot, aid),
            )
            conn.commit()
            return int(cur.rowcount or 0) > 0
    except sqlite3.OperationalError:
        return False


def _xaacp_strict_session_for_host(project_root: Path, host_session_id: str) -> tuple[str, str]:
    """``(session_id, unknown_reason)`` -- a STRICT managed-binding read for a
    durable-debt proof (#1095, r0b2 dddda188-dad).

    Unlike ``_xaacp_session_for_host`` (a forgiving lifecycle helper that folds
    every error into ""), this keeps UNKNOWN distinct: a genuinely unbound or
    inactive host returns ``("", "")``; an unreadable store or binding returns
    ``("", <reason>)``, which must never be read as "the host moved on".
    """
    try:
        # A NAMED-HOST lookup: the outbox drain replays a queued host that is
        # often NOT the current caller (r0b1 2026-09-29 identity split).
        from .managed_mode_service import ManagedModeService, explain_named_host_session

        sid, reason = explain_named_host_session(
            ManagedModeService(), project_root, host_session_id=host_session_id, strict=True
        )
    except Exception as exc:  # noqa: BLE001 -- unreadable is unknown, not unbound
        return "", f"managed_binding_unreadable: {type(exc).__name__}"
    if not sid and reason == "managed_mode_unreadable":
        return "", reason
    return str(sid or ""), ""


def _xaacp_session_for_host(project_root: Path, host_session_id: str) -> str:
    """The AIDOCS session a NAMED host session is bound to, or "" (no substitute).

    A target lookup (SessionStart/SubagentStart host actors, outbox retries):
    the host is named by the caller of this helper and is not necessarily the
    request's own caller, so it never goes through caller authority.
    """
    try:
        from .managed_mode_service import ManagedModeService, resolve_named_host_session

        return resolve_named_host_session(
            ManagedModeService(), project_root, host_session_id=host_session_id
        )
    except Exception:
        logger.exception("XAACP host->session resolution failed")
    return ""


def xaacp_register_host_actor(
    project_root: Path,
    *,
    host_session_id: str,
    host_kind: str,
    actor_kind: str,
    host_agent_id: str = "",
    source: str,
) -> str:
    """Establish the actor row for a HOST-announced identity (#1007).

    Called at SessionStart (conductor) and SubagentStart (subagent). The
    aidocs_actor_id is the stable agent_context_id -- derived WITH the
    host_agent_id for a subagent, so it never collides with the conductor that
    shares its host_session_id. Returns the actor_id, or "" when nothing could
    be established (no host session, no managed binding, no kind): no row is
    ever minted from a guess.
    """
    hsid = str(host_session_id or "").strip()
    hkind = str(host_kind or "").strip()
    kind = str(actor_kind or "").strip()
    agent = str(host_agent_id or "").strip()
    if not hsid or not hkind or kind not in {"conductor", "subagent"}:
        return ""
    if kind == "subagent" and not agent:
        # A blank agent_id is the MAIN thread; registering it as a subagent
        # would shadow the conductor's own row.
        return ""
    session_id = _xaacp_session_for_host(project_root, hsid)
    if not session_id:
        return ""
    from .agent_memory_epoch import derive_agent_context_id

    actor_id = derive_agent_context_id(
        host_kind=hkind,
        project_root=project_root,
        host_session_id=hsid,
        agent_id=agent or None,
    )
    if not actor_id:
        return ""
    # #1095 step 4 (r0b2 804329fc-66d): THE ONE AUTHORITY DECIDES WHERE THE ROW
    # LIVES. A cloud-bound project's registry is the GATE's: this used to write
    # the local copy regardless -- a shadow row the gate never sees. Now the
    # lifecycle attach is forwarded there with THIS trusted, host-measured
    # identity (never request ContextVars, never model-supplied), bounded, and
    # a transport failure is owed to the outbox for a lifecycle retry.
    try:
        authority = xaacp_authority_for(project_root)
    except Exception as exc:  # noqa: BLE001 -- an unanswerable authority is owed, not local
        authority = _UnreachableLifecycleAuthority(f"{type(exc).__name__}")
    if authority is not None:
        return _xaacp_lifecycle_attach_remote(
            project_root,
            authority,
            host_session_id=hsid,
            host_kind=hkind,
            actor_kind=kind,
            host_agent_id=agent,
            session_id=session_id,
            actor_id=actor_id,
            source=source,
        )
    xaacp_register_actor(
        project_root,
        actor_id=actor_id,
        host_session_id=hsid,
        host_kind=hkind,
        session_id=session_id,
        actor_kind=kind,
        source=source,
        host_agent_id=agent,
    )
    # A project that is no longer cloud-bound may still hold an owed remote
    # attach for this identity; the local row now exists, so it is settled.
    try:
        from . import xaacp_attach_outbox as _outbox

        _outbox.settle(project_root, host_session_id=hsid, host_agent_id=agent)
    except Exception:  # noqa: BLE001
        pass
    return actor_id


#: Bound on a lifecycle hook's remote attach: the spawn never waits on the gate
#: for longer than this (SubagentStart / SessionStart stay fail-open).
XAACP_LIFECYCLE_ATTACH_TIMEOUT_SECONDS = 3.0

#: A lifecycle drain retries an owed attach no sooner than this after its last
#: attempt (no hammering; no second network wait inside the same spawn).
XAACP_ATTACH_RETRY_MIN_AGE_SECONDS = 30.0

#: Remote statuses that are OWED (retryable later), not final refusals.
_XAACP_ATTACH_OWED_STATUSES = frozenset({"unavailable", "needs_binding"})


class _UnreachableLifecycleAuthority:
    def __init__(self, reason: str) -> None:
        self.reason = reason

    def attach_lifecycle(self, *_a, **_k) -> dict:
        return {"ok": False, "status": "unavailable", "error": self.reason}


def _xaacp_lifecycle_attach_remote(
    project_root: Path,
    authority,
    *,
    host_session_id: str,
    host_kind: str,
    actor_kind: str,
    host_agent_id: str,
    session_id: str,
    actor_id: str,
    source: str,
) -> str:
    """Forward a lifecycle attach to the gate; owe it on transport failure.

    Returns the actor id when the gate attached it, else "". Never writes a
    local xaacp_actors row. The outbox entry is transport state only.
    """
    from . import xaacp_attach_outbox as _outbox

    attach = getattr(authority, "attach_lifecycle", None)
    try:
        out = (
            attach(
                Path(project_root),
                host_session_id=host_session_id,
                host_kind=host_kind,
                host_agent_id=host_agent_id,
                session_id=session_id,
                timeout=XAACP_LIFECYCLE_ATTACH_TIMEOUT_SECONDS,
            )
            if callable(attach)
            else {"ok": False, "status": "unavailable", "error": "authority cannot attach"}
        )
    except Exception as exc:  # noqa: BLE001 -- a spawn never fails on this
        out = {"ok": False, "status": "unavailable", "error": f"{type(exc).__name__}"}
    status = str((out or {}).get("status") or "")
    if (out or {}).get("ok") and status in {"attached", "not_applicable"}:
        _outbox.settle(project_root, host_session_id=host_session_id, host_agent_id=host_agent_id)
        # The GATE derives the actor from its own composed host identity, so
        # its id is the addressable one; the local derivation is a fallback.
        return str((out or {}).get("actor_id") or "") or actor_id
    if status in _XAACP_ATTACH_OWED_STATUSES:
        # THE WRITER PINS THE SCOPE AT RESOLUTION (r0b2 9ee70fcf-d22, then
        # 68842fc6-547). The owed project is the one the AUTHORITY was resolved
        # for -- carried on the authority itself, so a relink between the
        # attempt and this record can never re-point the debt. Never a
        # re-classification after the transport attempt, never a private field.
        # A BOUND project with an unusable credential still carries its id
        # (UnavailableXaacpAuthority(project_id=...)). No pin (UNRESOLVABLE, an
        # unreachable factory) -> NO replayable debt: an obligation whose
        # project was unknown when minted can never be proven equal later.
        pinned = str(getattr(authority, "pinned_project_id", "") or "").strip()
        if pinned:
            try:
                _outbox.record(
                    project_root,
                    host_session_id=host_session_id,
                    host_agent_id=host_agent_id,
                    host_kind=host_kind,
                    actor_kind=actor_kind,
                    session_id=session_id,
                    project_id=pinned,
                    source=source,
                    reason=f"{status}: {str((out or {}).get('error') or '')[:200]}",
                )
            except Exception:  # noqa: BLE001
                logger.exception("XAACP attach outbox record failed")
        else:
            logger.warning(
                "XAACP owed attach NOT recorded: the authority carries no pinned "
                "project (%s); the subagent stays unaddressable until an explicit attach",
                type(authority).__name__,
            )
    return ""


def xaacp_drain_attach_outbox(project_root: Path, *, limit: int = 5) -> dict:
    """Retry owed lifecycle attaches -- called from LIFECYCLE rails only
    (session / subagent start), never from a tool call or a read. Never raises.

    EXACT SCOPE ONLY (r0b2 f1531e47-d73 blocker 2). An owed entry records the
    session and canonical project it was owed IN. A retry proves the host's
    CURRENT managed binding still names that session and the project still
    has that canonical id; on any mismatch the debt is SUPERSEDED -- settled
    without attaching, never reinterpreted under the new scope (that would
    move an actor into a session/project it was never attached to). A matching
    entry retries through the same bounded remote attach, which re-proves the
    binding itself. A read failure of the queue is REPORTED (``error``), not
    folded into "nothing owed".
    """
    from . import xaacp_attach_outbox as _outbox

    out: dict = {"attempted": 0, "attached": 0, "superseded": 0}
    try:
        items = _outbox.pending(
            project_root, limit=limit, min_age_seconds=XAACP_ATTACH_RETRY_MIN_AGE_SECONDS
        )
    except Exception as exc:  # noqa: BLE001 -- fail-open for the lifecycle event
        logger.exception("XAACP attach outbox unreadable")
        out["error"] = f"outbox unreadable: {type(exc).__name__}"
        return out
    from .xaacp_authority import (
        XAACP_PROJECT_BOUND,
        XAACP_PROJECT_UNRESOLVABLE,
        classify_xaacp_project,
    )

    out["scope_unresolvable"] = 0
    for item in items:
        hsid = str(item.get("host_session_id") or "")
        agent = str(item.get("host_agent_id") or "")
        owed_session = str(item.get("session_id") or "")
        owed_project = str(item.get("project_id") or "")
        # STRICT SCOPE PROOF (r0b2 dddda188-dad): UNKNOWN stays UNKNOWN. Only a
        # PROVEN different scope supersedes; an unreadable binding or project
        # identity leaves the debt owed and is reported.
        current_session, session_unknown = _xaacp_strict_session_for_host(project_root, hsid)
        try:
            ident = classify_xaacp_project(Path(project_root))
        except Exception as exc:  # noqa: BLE001
            ident = None
            project_unknown = f"classifier_raised: {type(exc).__name__}"
        else:
            project_unknown = (
                ident.reason if ident.state == XAACP_PROJECT_UNRESOLVABLE else ""
            )
        if session_unknown or project_unknown:
            out["scope_unresolvable"] += 1
            out.setdefault("errors", []).append(
                f"scope unprovable for owed attach ({session_unknown or project_unknown})"
            )
            logger.warning(
                "XAACP owed attach left owed: scope unprovable (%s)",
                session_unknown or project_unknown,
            )
            continue
        current_project = ident.project_id if ident.state == XAACP_PROJECT_BOUND else ""
        # A replayable remote debt ALWAYS names its project and session (the
        # writer pins both). A blank one -- written before the pin, or by
        # anything else -- can never be proven equal to the current scope, so
        # it is superseded, never replayed (r0b2 9ee70fcf-d22).
        if (
            not owed_project
            or not owed_session
            or current_session != owed_session
            or current_project != owed_project
        ):
            if _outbox.settle(project_root, host_session_id=hsid, host_agent_id=agent):
                out["superseded"] += 1
                logger.info(
                    "XAACP owed attach superseded (owed session=%s project=%s; now %s/%s)",
                    owed_session, owed_project, current_session, current_project,
                )
            else:
                out.setdefault("errors", []).append(
                    "superseded owed attach could not be settled (left owed)"
                )
            continue
        out["attempted"] += 1
        try:
            authority = xaacp_authority_for(project_root)
        except Exception as exc:  # noqa: BLE001
            authority = _UnreachableLifecycleAuthority(f"{type(exc).__name__}")
        if authority is None:
            # Same scope, but the project is no longer cloud-bound: the
            # canonical-project check above already superseded any entry that
            # named a project, so this is a scope-less entry -- attach locally.
            if xaacp_register_host_actor(
                project_root,
                host_session_id=hsid,
                host_kind=str(item.get("host_kind") or ""),
                actor_kind=str(item.get("actor_kind") or ""),
                host_agent_id=agent,
                source="attach_outbox_retry",
            ):
                out["attached"] += 1
            continue
        from .agent_memory_epoch import derive_agent_context_id

        actor = derive_agent_context_id(
            host_kind=str(item.get("host_kind") or ""),
            project_root=project_root,
            host_session_id=hsid,
            agent_id=agent or None,
        )
        if _xaacp_lifecycle_attach_remote(
            project_root,
            authority,
            host_session_id=hsid,
            host_kind=str(item.get("host_kind") or ""),
            actor_kind=str(item.get("actor_kind") or ""),
            host_agent_id=agent,
            session_id=owed_session,
            actor_id=actor,
            source="attach_outbox_retry",
        ):
            out["attached"] += 1
    return out


# ── #1007 transport channel: one-shot call claims ─────────────────────────
#
# WHY NOT A HEADER. Claude Code adds no agent_id to the MCP request, and the
# stdio shim is ONE process per window shared by every subagent of that window
# (measured 2026-09-03: parent and subagent collapse to one actor). The shim
# cannot know which agent is speaking, so a header set from the hook stamp is
# impossible without a side channel -- which is what this is, made explicit.
#
# THE CORRELATION. The in-subagent PreToolUse hook fires BEFORE the MCP
# request is sent and holds `agent_id`, `tool_name` and `tool_input` -- the
# exact (name, arguments) the daemon receives moments later. The hook records a
# claim keyed on (host_session_id, tool_name, sha256(canonical arguments)); the
# daemon takes the OLDEST matching claim on arrival. Concurrent siblings issuing
# byte-identical calls are the one ambiguity: two DIFFERENT agents holding the
# same key are REFUSED (#1015, below), never guessed and never demoted to the
# conductor.
_XAACP_CALL_CLAIM_TTL_SECONDS = 600.0
# ── #1015: FAIL CLOSED, and the MAIN-THREAD MARKER that makes it possible ──
#
# DESIGN DECISION (2026-09-04, backlog #1015): ambiguous or missing subagent
# attribution fails closed instead of inheriting the parent. The comment above
# describes the fallback that decision RETIRES: an unattributable subagent call
# must NOT quietly become the conductor's.
#
# The obstacle is that "the main thread called" and "a subagent called and its
# claim is gone" both arrive as a bare ABSENCE. So the hook now claims EVERY
# mcp__aidocs__* call and writes this marker when the payload carries no
# agent_id. Absence and "absence of a subagent" stop being the same fact.
#
# The marker is deliberately NOT a plausible host agent id (CC's are bare hex),
# so no host value can ever forge it.
XAACP_MAIN_THREAD_AGENT = "__main_thread__"


def xaacp_claim_channel_is_live(project_root: Path, *, host_session_id: str) -> bool:
    """Has this host session's PreToolUse hook EVER reached this daemon?

    The discriminator between "a host that never claims" (lane workers, the
    Outer Gate, any non-CC surface -- unchanged, they never had a hook) and "a
    governed conversation whose gate did not see this call" (fail closed).
    """
    hsid = str(host_session_id or "").strip()
    if not hsid:
        return False
    with _connect(project_root) as conn:
        row = conn.execute(
            "SELECT 1 FROM xaacp_claim_channel WHERE host_session_id=?",
            (hsid,),
        ).fetchone()
    return row is not None


def xaacp_attribution_refusal_message(verdict: dict) -> str:
    """Render a refusal verdict as the honest one-line error the caller sees."""
    error = str(verdict.get("error") or "subagent_attribution_missing")
    tool = str(verdict.get("tool_name") or "?")
    matched = verdict.get("matched")
    if error == "subagent_attribution_ambiguous":
        why = (
            f"{matched} live call claims from DIFFERENT agents match this exact "
            "call, so which one issued it cannot be known"
        )
    else:
        why = (
            f"{matched} live call claims match this call, and this conversation's "
            "PreToolUse gate has claimed before -- so this call was never seen by it "
            "(claim absent or expired)"
        )
    return (
        f"forbidden: {error} -- {tool}: {why}. Refusing rather than attributing it "
        "to the conductor (operator ruling 2026-09-04, backlog #1015). Remedy: "
        "retry the call (a fresh PreToolUse claim is written per call); if it keeps "
        "failing, the hook broker is down -- check GATE HEALTH."
    )


def xaacp_call_claim_key(tool_name: str, arguments) -> tuple[str, str]:
    """``(tool_name, args_hash)`` -- ONE canonicalisation at both ends of the wire.

    ONE NAME AT BOTH ENDS, and this is where that promise is kept. The
    in-subagent PreToolUse hook is handed the HOST's tool name
    (``mcp__aidocs__ai_msg``); the daemon is handed the tool as REGISTERED
    (``ai_msg``). Keyed verbatim the two NEVER matched, so on a conversation
    whose claim channel was live every call resolved to zero claims and was
    refused -- measured 2026-09-04 on build 249, where it locked the conductor
    out of every managed tool within seconds of the runtime swap. The host's
    ``mcp__<server>__`` prefix is therefore stripped here, at the one place
    both ends already share, rather than at either caller.
    """
    import hashlib

    name = str(tool_name or "").strip()
    if name.startswith("mcp__"):
        # "mcp__aidocs__ai_msg" -> "ai_msg". A name carrying no prefix is left
        # exactly as it is, so a non-MCP caller keys on what it passed.
        _prefix, _sep, _bare = name.rpartition("__")
        name = _bare or name
    try:
        canonical = json.dumps(
            arguments if isinstance(arguments, dict) else {},
            sort_keys=True,
            separators=(",", ":"),
            # #1017 HARDENING, not the cure. The cure is that both ends now
            # decode the payload as UTF-8 (read_hook_payload_text). This makes
            # the canonical form pure ASCII as well, so the key cannot be
            # altered by any codec that mangles non-ASCII on either side --
            # belt and braces on a value whose whole job is to be identical in
            # two processes.
            ensure_ascii=True,
            default=str,
        )
    except Exception:
        canonical = "{}"
    return name, hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]


def xaacp_record_call_claim(
    project_root: Path,
    *,
    host_session_id: str,
    host_agent_id: str,
    tool_name: str,
    tool_input,
) -> bool:
    """Record that ``host_agent_id`` is about to issue this MCP call."""
    hsid = str(host_session_id or "").strip()
    # #1015: a BLANK agent is the MAIN THREAD, and it is claimed too. Recording
    # nothing for it would leave the daemon unable to tell it from a subagent
    # whose claim went missing -- the whole point of the marker.
    agent = str(host_agent_id or "").strip() or XAACP_MAIN_THREAD_AGENT
    name, args_hash = xaacp_call_claim_key(tool_name, tool_input)
    if not hsid or not name:
        return False
    now = time.time()
    with _connect(project_root) as conn:
        conn.execute(
            "DELETE FROM xaacp_call_claims WHERE created_at < ?",
            (now - _XAACP_CALL_CLAIM_TTL_SECONDS,),
        )
        conn.execute(
            "INSERT INTO xaacp_call_claims "
            "(claim_id, host_session_id, tool_name, args_hash, host_agent_id, created_at) "
            "VALUES (?,?,?,?,?,?)",
            (uuid4().hex, hsid, name, args_hash, agent, now),
        )
        # The watermark: this conversation's gate demonstrably reaches us. It
        # outlives the claim rows on purpose (see the table comment).
        conn.execute(
            "INSERT INTO xaacp_claim_channel (host_session_id, first_seen_at, last_seen_at) "
            "VALUES (?,?,?) "
            "ON CONFLICT(host_session_id) DO UPDATE SET last_seen_at=excluded.last_seen_at",
            (hsid, now, now),
        )
        conn.commit()
    return True


def xaacp_resolve_call_attribution(
    project_root: Path,
    *,
    host_session_id: str,
    tool_name: str,
    arguments,
) -> dict:
    """#1015: WHO issued this arriving MCP call -- or a refusal saying why not.

    Four outcomes, and only the first two ever produce an identity:

      ``attributed``      one live claim key, one agent -> that subagent.
      ``main_thread``     the claim carries the MAIN-THREAD MARKER -> the
                          conductor's own actor, byte for byte as before.
      ``unclaimed_host``  this host session has NEVER claimed, so it has no
                          PreToolUse hook at all (lane workers, the Outer
                          Gate, non-CC hosts) -> unchanged behaviour.
      ``forbidden``       a governed conversation whose gate HAS claimed
                          before, but this call has no live claim
                          (``subagent_attribution_missing``) or has claims
                          from two different agents
                          (``subagent_attribution_ambiguous``). NEVER the
                          conductor -- guessing here is exactly the defect.
    """
    hsid = str(host_session_id or "").strip()
    name, args_hash = xaacp_call_claim_key(tool_name, arguments)
    if not hsid or not name:
        # No identity axis at all: there is nothing to attribute and nothing to
        # steal. This is #672's honest empty, not a refusal.
        return {"ok": True, "status": "unclaimed_host", "host_agent_id": "", "matched": 0}
    now = time.time()
    with _connect(project_root) as conn:
        conn.execute("BEGIN IMMEDIATE")
        rows = conn.execute(
            "SELECT claim_id, host_agent_id FROM xaacp_call_claims "
            "WHERE host_session_id=? AND tool_name=? AND args_hash=? AND created_at>=? "
            "ORDER BY created_at ASC",
            (hsid, name, args_hash, now - _XAACP_CALL_CLAIM_TTL_SECONDS),
        ).fetchall()
        agents = {str(r["host_agent_id"] or "").strip() for r in rows}
        # A claim is CONSUMED only when it attributes. A refusal (and the
        # no-claim case) leaves the table alone, so the sibling calls that
        # follow still have theirs.
        if rows and len(agents) == 1:
            conn.execute(
                "DELETE FROM xaacp_call_claims WHERE claim_id=?",
                (str(rows[0]["claim_id"]),),
            )
        conn.commit()

    if not rows:
        # The write lock is released before this: the watermark answers on its
        # own connection, and holding BEGIN IMMEDIATE across it would deadlock
        # this reader against itself.
        if not xaacp_claim_channel_is_live(project_root, host_session_id=hsid):
            return {"ok": True, "status": "unclaimed_host", "host_agent_id": "", "matched": 0}
        return {
            "ok": False,
            "status": "forbidden",
            "error": "subagent_attribution_missing",
            "tool_name": name,
            "host_agent_id": "",
            "matched": 0,
        }
    if len(agents) != 1:
        # Two different agents, one byte-identical call. The marker takes part:
        # "it MIGHT be the main thread" is not licence to hand over the
        # conductor's actor.
        return {
            "ok": False,
            "status": "forbidden",
            "error": "subagent_attribution_ambiguous",
            "tool_name": name,
            "host_agent_id": "",
            "matched": len(rows),
        }
    agent = agents.pop()
    if agent == XAACP_MAIN_THREAD_AGENT:
        return {"ok": True, "status": "main_thread", "host_agent_id": "", "matched": len(rows)}
    return {"ok": True, "status": "attributed", "host_agent_id": agent, "matched": len(rows)}


# NOTE (#1015): `xaacp_take_call_claim` lived here as a thin projection of
# `xaacp_resolve_call_attribution` down to "the subagent id, or empty". It was
# REMOVED rather than allowlisted: nothing in production called it, and its own
# docstring conceded it was not an authority — "" folded main_thread,
# unclaimed_host and BOTH refusals into one value, which is precisely the
# absence-vs-negative collapse the fail-closed ruling exists to end. A
# projection with no consumer is not a capability (law 183074ae). The tests
# that wanted the terse shape now build it locally, where it can mislead
# nobody. Use `xaacp_resolve_call_attribution` and read its `status`.


def xaacp_claim_seat(
    project_root: Path,
    *,
    actor_id: str,
    session_id: str,
    role: str,
) -> dict:
    """Claim one XAACP seat on the authoritative actor registry.

    One role, one actor, one session. This is XAACP authority only; legacy
    ``msg_role_map`` may remain as a local compatibility projection, but role
    routing/discovery for XAACP comes from this unique registry.
    """
    aid = str(actor_id or "").strip()
    sid = str(session_id or "").strip()
    seat = str(role or "").strip().lower()
    if not aid or not sid:
        return {"ok": False, "status": "invalid", "error": "actor_id and session_id required"}
    if seat not in {"conductor", "co_conductor"}:
        return {
            "ok": False,
            "status": "invalid",
            "error": "XAACP seat claim is restricted to conductor/co_conductor; king has no ai_seat entry mode",
        }
    # ONE OCCUPANCY AUTHORITY, READ BEFORE THE WRITE LOCK. The claim used to ask
    # its own question here -- "is there a row" -- while the succession asked
    # "is there a row AND is its holder alive or stale". Two definitions of
    # `occupied`, and on the live box they answered OPPOSITELY for the same
    # seat, which sent the caller round a circle: co-enter said occupied,
    # succeed said vacant-claim-it-instead, co-enter said occupied. Both doors
    # now read `xaacp_seat_occupancy` and cannot disagree. It opens its own
    # connection, so it is called BEFORE `BEGIN IMMEDIATE`, never inside it.
    occupancy = xaacp_seat_occupancy(project_root, session_id=sid, role=seat, actor_id=aid)
    if occupancy.get("status") == "held":
        return {
            "ok": False,
            "status": "occupied",
            "error": occupancy["error"],
            "role": seat,
            "incumbent_actor_id": occupancy.get("actor_id", ""),
            "incumbent_liveness": occupancy.get("liveness", ""),
            "incumbent_idle_seconds": occupancy.get("idle_seconds", 0.0),
            "grace_seconds": occupancy.get("grace_seconds", 0.0),
            "next_call": occupancy.get("next_call", ""),
        }
    with _connect(project_root) as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute(
            "SELECT actor_id FROM xaacp_actors WHERE session_id=? AND role=?",
            (sid, seat),
        ).fetchone()
        if row is not None and str(row["actor_id"] or "").strip() != aid:
            # RACE GUARD ONLY. The graded verdict above already passed; someone
            # took the seat between the grade and the lock.
            conn.rollback()
            return {
                "ok": False,
                "status": "occupied",
                "error": (
                    f"XAACP seat {seat!r} on session {sid!r} was taken while this "
                    "claim was being graded; re-read it with ai_seat(mode='status')"
                ),
                "role": seat,
                "incumbent_actor_id": str(row["actor_id"] or "").strip(),
            }
        own = conn.execute(
            "SELECT actor_id FROM xaacp_actors WHERE actor_id=? AND session_id=?",
            (aid, sid),
        ).fetchone()
        if own is None:
            return {"ok": False, "status": "forbidden", "error": "actor must be registered before claiming a seat"}
        conn.execute(
            "UPDATE xaacp_actors SET role='' WHERE actor_id=? AND session_id=?",
            (aid, sid),
        )
        conn.execute(
            "UPDATE xaacp_actors SET role=?, updated_at=? WHERE actor_id=? AND session_id=?",
            (seat, time.time(), aid, sid),
        )
        conn.commit()
    return {"ok": True, "status": "claimed", "actor_id": aid, "session_id": sid, "role": seat}


def xaacp_claim_current_seat(
    project_root: Path,
    *,
    session_id: str,
    role: str,
) -> dict:
    """Claim a seat for the authenticated/current actor without inventing identity.

    Seat entry may be the operation that establishes local managed-mode state, so
    it cannot require an already-seated/managed XAACP route. The actor identity
    itself must still be provable from the current request context.
    """
    from .mcp_server_runtime_helpers import (
        current_calling_agent_context_id,
        current_calling_host_kind,
        current_calling_host_session_id,
    )

    hsid = str(current_calling_host_session_id() or "").strip()
    aid = str(current_calling_agent_context_id(project_root) or "").strip()
    sid = str(session_id or "").strip()
    if not hsid or not aid or not sid:
        return {
            "ok": False,
            "status": "forbidden",
            "error": "seat claim requires a provable current actor and explicit session_id",
        }
    # A SPAWNED AGENT NEVER HOLDS A SEAT, so it never TAKES one either. The
    # succession door has enforced this since DRT-10; the entry door did not,
    # which left the rule true only of the harder path. Same rule, one spelling.
    spawned = _xaacp_spawned_agent_refusal(
        xaacp_resolve_caller_route(project_root), role=role, verb="claim"
    )
    if spawned is not None:
        return spawned
    xaacp_register_actor(
        project_root,
        actor_id=aid,
        host_session_id=hsid,
        host_kind=str(current_calling_host_kind() or "").strip(),
        session_id=sid,
        actor_kind="agent",
        source="ai_seat",
    )
    return xaacp_claim_seat(project_root, actor_id=aid, session_id=sid, role=role)


def xaacp_claim_seat_authority(
    project_root: Path,
    *,
    session_id: str,
    role: str,
    confirm_token: str = "",
) -> dict:
    """Claim through the ONE XAACP authority; local SQLite only when unbound."""
    authority = xaacp_authority_for(project_root)
    if authority is None:
        return xaacp_claim_current_seat(project_root, session_id=session_id, role=role)
    claim = getattr(authority, "claim_seat", None)
    if not callable(claim):
        return {
            "ok": False,
            "status": "unavailable",
            "error": "XAACP authority does not implement seat claims",
        }
    return claim(
        Path(project_root),
        session_id=str(session_id or ""),
        role=str(role or ""),
        confirm_token=str(confirm_token or ""),
    )


# ---------------------------------------------------------------------------
# SEAT SUCCESSION (DRT-10)
# ---------------------------------------------------------------------------
# THE DEFECT. `xaacp_claim_seat` allows exactly one actor per (session, role)
# and that is CORRECT -- one conductor and one co-conductor per session is the
# operator's law, and `test_xaacp_seat_authority_allows_one_actor_per_session_
# role` is its contract. What the registry had no word for was SUCCESSION. A
# Web-ChatGPT co-conductor conversation that dies (context exhausted, deleted,
# closed) leaves its actor holding `co_conductor` forever: the only
# `UPDATE xaacp_actors SET role=''` in the tree is an actor clearing its OWN
# role before taking another, which a dead conversation can never run, and the
# replacement conversation is a legitimately DIFFERENT actor, so it is refused
# `occupied` with no remedy. The seat was bricked.
#
# SUCCESSION IS NOT EVICTION. A live actor is never displaced by someone merely
# claiming the incumbent is dead -- that claim is the hostile takeover this
# primitive has to be distinguishable from. So the transfer demands one of two
# things the claimant cannot manufacture:
#
#   * LEASE STALENESS. The incumbent's own heartbeat (`xaacp_actors.updated_at`,
#     restamped by every XAACP call through `xaacp_register_actor`) is older
#     than a grace period the claimant may only LENGTHEN, and the liveness
#     audit does not prove the incumbent live. This is the web-conversation
#     case: there is no pid and no window to probe, so the heartbeat is the only
#     evidence that exists.
#   * AN OPERATOR-ORDERED HANDOVER, recorded as a standing `approval_authority` on
#     this seat -- request by one actor, decision by a DIFFERENT one, both
#     identities derived the way `ai_msg` derives its sender. Reused, never
#     re-invented: a second approval mechanism beside that one is the
#     rival-definition breach this project keeps paying for. But two parties are
#     not enough when they are PEERS, so this route additionally demands that the
#     approver rank r0 or above -- see `_xaacp_seat_handover_authority`, which
#     fails closed today because the rank ladder is not landed.
#
# WHO MAY HOLD A SEAT AT ALL. A conductor and a co-conductor are SEATS; a lane
# and a subagent are the SAME THING as each other -- a spawned agent, ranked
# r0.x.y.z -- and how the host spawned it (`claude -p -r`, `opencode -q -s`, a
# host-internal spawn) is an adapter detail that carries no authority and must
# never reach an authority decision. A spawned agent never holds a seat, so it
# never succeeds to one either; that refusal is enforced below.
#
# A POSITIVE LIVENESS PROOF IS A VETO AND NEVER A GRANT. `_xaacp_liveness` is
# borrowed whole, exactly as `xaacp_directory` borrows it, and only its positive
# rung is read. Absence from the projection is UNKNOWN -- it neither proves the
# incumbent dead (staleness must still be shown) nor protects it. That is
# deliberate: `_grade` treats an absent binding as ASSUMED live for
# addressability, and importing that assumption here would make every web actor
# un-succeedable, since a ChatGPT conversation never holds a local binding.
#
# The AIDOCS work-session id is the CONTINUITY TARGET being inherited, never
# the actor identity. If it were the identity, every successor would resolve to
# the incumbent and this whole surface would be a no-op that looked like a fix.

# The `approval_authority` subject kind for a seat succession. That primitive is
# general by design -- `(subject_kind, subject_id)` -- so this needs no schema
# change there and no edit to it.
XAACP_SEAT_SUCCESSION_SUBJECT_KIND = "xaacp_seat"

# HOW LONG SILENCE MUST LAST BEFORE IT IS EVIDENCE. Long enough that a live
# conversation idling between operator turns is never mistaken for a corpse,
# short enough that a stranded seat is recoverable the same working day. It is a
# FLOOR, not a default: `grace_seconds` may raise it and can never lower it.
XAACP_SEAT_STALE_GRACE_SECONDS = 6 * 3600

# Where the legacy projection's row says the seat came from, so a reader years
# later can tell an inherited seat from a claimed one.
MSG_SEAT_SOURCE_SUCCESSION = "xaacp_succession"


def xaacp_seat_succession_subject(*, session_id: str, role: str) -> str:
    """The ONE `approval_authority` subject_id for a seat. One spelling, one home."""
    return f"{str(session_id or '').strip()}:{str(role or '').strip().lower()}"


def _xaacp_seat_handover_authority(
    project_root: Path,
    *,
    session_id: str,
    role: str,
    subject: str,
) -> dict:
    """May a PROVABLY LIVE seat be transferred right now, and on whose word?

    TWO PARTIES ARE NOT ENOUGH WHEN THEY ARE PEERS. `r0a` (conductor) and `r0b`
    (co-conductor) hold equal authority under `r0`, so a rule that accepted "two
    actors agreed" would let the co-conductor plus any other live seat-holder
    lift a working conductor out of its seat and leave a clean audit trail
    calling it authorized. That is a coup with paperwork. The Empire's authority
    ladder (ruled 2026-09-10) is explicit: authority never rises going down, and
    a grantor must be a STRICT ANCESTOR of the grantee -- never self, never a
    peer. Displacing a live seat is an authority transfer, so only `r0` or above
    may order one.

    `approval_authority` stays the RECORD of that order -- one mechanism, not two --
    but a standing verdict is now a necessary and insufficient condition: the
    approver's RANK must also be proven to be r0 or above.

    FAILS CLOSED, AND SAYS WHY. The rank ladder that could prove an approver is
    a strict ancestor is not landed yet, so no approver can be verified and this
    returns a refusal naming the missing check. Case 1 is therefore deliberately
    unreachable today. The alternative -- accepting a peer's approval until the
    rank model arrives -- would ship exactly the coup vector the ruling exists to
    close, and would do it in the one code path whose audit trail reads
    "authorized".
    """
    try:
        from . import approval_authority

        standing = bool(
            approval_authority.is_approved(
                project_root, XAACP_SEAT_SUCCESSION_SUBJECT_KIND, subject
            )
        )
    except Exception:  # noqa: BLE001 -- an unreadable approval is NOT an approval
        logger.exception("seat handover approval read failed; treating as UNAPPROVED")
        standing = False

    # THE RANK CHECK THAT DOES NOT EXIST YET. There is deliberately no fallback
    # here: "we could not check the rank" is not "the rank was fine".
    return {
        "ok": False,
        "status": "operator_authority_required",
        "approval_standing": standing,
        "error": (
            f"seat {role!r} on session {session_id!r} is held by a PROVABLY LIVE "
            "actor, so transferring it is an authority transfer that only r0 or "
            "above may order — a peer approval can never authorize it. "
            + (
                "An approval stands on "
                f"{XAACP_SEAT_SUCCESSION_SUBJECT_KIND}:{subject}, but the approver's "
                "rank cannot be verified"
                if standing
                else "No approval stands, and approver rank cannot be verified"
            )
            + ": the authority-rank ladder that proves an approver is a strict "
            "ancestor is not available, so NO handover of a live seat can be "
            "authorized. Escalate to the operator"
        ),
    }


def xaacp_seat_incumbent(
    project_root: Path, *, session_id: str, role: str, conn: sqlite3.Connection | None = None
) -> dict:
    """Who holds this seat, and how long since they last spoke. Read-only.
    ``conn`` reads it on a connection that already holds the seat registry
    (#1324 r3: the operator append's critical section)."""
    sid = str(session_id or "").strip()
    seat = str(role or "").strip().lower()
    if not sid or not seat:
        return {"ok": False, "status": "invalid", "error": "session_id and role required"}
    sql = "SELECT actor_id, host_session_id, host_kind, updated_at FROM xaacp_actors WHERE session_id=? AND role=?"
    if conn is not None:
        row = conn.execute(sql, (sid, seat)).fetchone()
    else:
        with _connect(project_root) as own:
            row = own.execute(sql, (sid, seat)).fetchone()
    if row is None:
        return {"ok": True, "status": "vacant", "session_id": sid, "role": seat}
    updated_at = float(row["updated_at"] or 0.0)
    return {
        "ok": True,
        "status": "held",
        "session_id": sid,
        "role": seat,
        "actor_id": str(row["actor_id"] or "").strip(),
        "host_session_id": str(row["host_session_id"] or "").strip(),
        "host_kind": str(row["host_kind"] or "").strip(),
        "updated_at": updated_at,
        "idle_seconds": max(0.0, time.time() - updated_at),
    }


# The three things silence can mean. `live` is the only one PROVEN, and it is
# proven by `_xaacp_liveness`'s positive rung alone; `stale` and `silent` differ
# only by the clock. There is deliberately no fourth value for "dead": nothing
# in this system can prove that, and a word for it would get used.
XAACP_SEAT_LIVE = "live"
XAACP_SEAT_STALE = "stale"
XAACP_SEAT_SILENT = "silent"

# The spawn kinds that never hold a seat. A lane and a subagent are the SAME
# THING -- a spawned agent under r0 -- and how the host spawned it is an adapter
# detail carrying no authority.
XAACP_SPAWNED_ACTOR_KINDS = frozenset({"worker", "lane_worker", "subagent"})


def _xaacp_spawned_agent_refusal(route: dict, *, role: str, verb: str) -> dict | None:
    """ONE spelling of "a spawned agent never holds a seat", for every door.

    Entry, succession and release all need this rule and it must be the same
    rule: a descendant that could take, inherit or drop a seat would be acting
    above its own grantor, which the authority ladder forbids.
    """
    kind = str((route or {}).get("actor_kind") or "").strip().lower()
    if kind not in XAACP_SPAWNED_ACTOR_KINDS:
        return None
    return {
        "ok": False,
        "status": "forbidden",
        "error": (
            f"a spawned agent (actor_kind={kind!r}) never holds a seat and cannot "
            f"{verb} one; a seat holder is a conductor-surface actor"
        ),
        "role": str(role or "").strip().lower(),
    }


def _xaacp_seat_grace(grace_seconds: float | None) -> tuple[float, dict | None]:
    """THE grace floor, resolved once. A caller may LENGTHEN it, never shorten.

    Accepting a shorter value would hand any claimant an eviction knob spelled
    `grace_seconds=0`, so the floor is applied here and nowhere else.
    """
    if grace_seconds is None:
        return float(XAACP_SEAT_STALE_GRACE_SECONDS), None
    try:
        grace = float(grace_seconds)
    except (TypeError, ValueError):
        return 0.0, {"ok": False, "status": "invalid", "error": "grace_seconds must be a number"}
    if grace != grace or grace in (float("inf"), float("-inf")):
        return 0.0, {"ok": False, "status": "invalid", "error": "grace_seconds must be finite"}
    return max(grace, float(XAACP_SEAT_STALE_GRACE_SECONDS)), None


def xaacp_seat_occupancy(
    project_root: Path,
    *,
    session_id: str,
    role: str,
    actor_id: str = "",
    grace_seconds: float | None = None,
) -> dict:
    """THE answer to "is this seat occupied, by whom, and is that holder alive".

    ONE LOGIC, ONE HOME. Before this existed, `xaacp_claim_seat` answered the
    question by asking "is there a row" and `xaacp_succeed_seat` answered it by
    asking "is there a row AND has its holder gone quiet past the grace floor".
    Two definitions of the same word, and on 2026-09-12 they disagreed in
    production for one minute straight: co-enter refused `occupied`, succession
    refused `vacant -- claim it instead`, and the two remedies pointed at each
    other. Every seat door now reads THIS function, so the verdicts cannot fork.

    `actor_id`, when given, is the actor ASKING -- never a target. An incumbent
    asking about its own seat gets `self`, because a seat does not block its
    holder.

    Returns `status` in {'invalid', 'vacant', 'self', 'held'}. A held seat also
    carries `liveness` (live | stale | silent -- never "dead", which nothing
    here can prove), the incumbent's idle time, the grace floor in force, an
    `error` fit to show a refused caller, and `next_call`: the ONE call that can
    move this seat from this state. `claimable` and `succeedable` are the two
    booleans the doors act on, so no door re-derives them.
    """
    sid = str(session_id or "").strip()
    seat = str(role or "").strip().lower()
    asker = str(actor_id or "").strip()
    if not sid or not seat:
        return {"ok": False, "status": "invalid", "error": "session_id and role required"}
    grace, bad = _xaacp_seat_grace(grace_seconds)
    if bad is not None:
        return bad

    incumbent = xaacp_seat_incumbent(project_root, session_id=sid, role=seat)
    if not incumbent.get("ok"):
        return incumbent
    if incumbent.get("status") == "vacant":
        return {
            "ok": True,
            "status": "vacant",
            "session_id": sid,
            "role": seat,
            "claimable": True,
            "succeedable": False,
            "next_call": (
                f"ai_seat(mode={'enter' if seat == 'conductor' else 'co-enter'!r}, "
                f"session_id={sid!r})"
            ),
        }
    holder = str(incumbent.get("actor_id") or "").strip()
    if asker and holder == asker:
        return {
            "ok": True,
            "status": "self",
            "session_id": sid,
            "role": seat,
            "actor_id": holder,
            "claimable": True,
            "succeedable": False,
            "next_call": f"ai_seat(mode='exit', role={seat!r}, session_id={sid!r})",
        }

    # A POSITIVE LIVENESS PROOF IS A VETO AND NEVER A GRANT. Absence from the
    # projection is UNKNOWN: it neither proves the incumbent dead nor protects
    # it. Borrowed whole from `_xaacp_liveness`; no second liveness rule here.
    liveness = _xaacp_liveness(project_root, session_id=sid)
    verdict = {}
    if bool(liveness.get("usable")):
        verdict = dict(
            (liveness.get("by_host") or {}).get(
                str(incumbent.get("host_session_id") or "")
            )
            or {}
        )
    proven_live = bool(verdict.get("live"))
    idle = float(incumbent.get("idle_seconds") or 0.0)

    if proven_live:
        state = XAACP_SEAT_LIVE
        remedy = (
            "the incumbent is PROVABLY working, so moving this seat is an authority "
            "transfer only r0 or above may order — escalate to the operator "
            "(a peer's approval can never authorize it)"
        )
    elif idle >= grace:
        state = XAACP_SEAT_STALE
        remedy = (
            f"nothing proves the incumbent live and it has been silent {idle:.0f}s, "
            f"past the {grace:.0f}s grace floor — inherit the seat with "
            f"ai_seat(mode='succeed', role={seat!r}, session_id={sid!r})"
        )
    else:
        state = XAACP_SEAT_SILENT
        remedy = (
            f"the incumbent last spoke {idle:.0f}s ago, inside the {grace:.0f}s grace "
            "period, and nothing proves it gone — unknown is not death. Wait out the "
            f"remaining {max(0.0, grace - idle):.0f}s and then ai_seat(mode='succeed', "
            f"role={seat!r}, session_id={sid!r}), or escalate to the operator"
        )
    return {
        "ok": True,
        "status": "held",
        "session_id": sid,
        "role": seat,
        "actor_id": holder,
        "host_session_id": str(incumbent.get("host_session_id") or ""),
        "host_kind": str(incumbent.get("host_kind") or ""),
        "liveness": state,
        "live_source": str(verdict.get("live_source") or ""),
        "liveness_usable": bool(liveness.get("usable")),
        "updated_at": float(incumbent.get("updated_at") or 0.0),
        "idle_seconds": idle,
        "grace_seconds": grace,
        "claimable": False,
        "succeedable": state == XAACP_SEAT_STALE,
        "next_call": remedy,
        "error": (
            f"XAACP seat {seat!r} is already occupied on session {sid!r} by actor "
            f"{holder!r} (liveness={state}): {remedy}"
        ),
    }


def xaacp_release_seat(
    project_root: Path,
    *,
    session_id: str = "",
    role: str = "",
    reason: str = "",
) -> dict:
    """Give back the CALLER'S OWN seat. There is no way to release another's.

    THE MISSING HALF OF THE LIFECYCLE. A seat could be taken and inherited but
    never handed back: `ai_seat(mode='exit')` cleared only the inline conductor
    marker, so a co-conductor that was finished with a session left its
    authoritative row held and the next conversation had to wait out a six-hour
    grace period to succeed a seat nobody was using.

    NOTE WHAT IS NOT A PARAMETER. No actor, no host session, no "release the
    seat held by X". The holder is derived from `xaacp_resolve_caller_route`,
    the same resolver `ai_msg` uses for sender attribution, so this can only
    ever release the caller's own row. The moment a target became an argument,
    this would be the eviction tool that `succeed` was carefully built not to be.
    """
    seat = str(role or "").strip().lower()
    if seat and seat not in {"conductor", "co_conductor"}:
        return {
            "ok": False,
            "status": "invalid",
            "error": "XAACP seats are conductor/co_conductor only",
        }
    route = xaacp_resolve_caller_route(project_root)
    holder = str(route.get("actor_id") or "").strip()
    if not holder or holder == MSG_ROLE_UNMAPPED:
        return {
            "ok": False,
            "status": "unidentified",
            "error": (
                "the calling actor could not be derived; a seat is released by its "
                "holder and by nobody else"
            ),
        }
    spawned = _xaacp_spawned_agent_refusal(route, role=seat, verb="release")
    if spawned is not None:
        return spawned
    route_session = str(route.get("session_id") or "").strip()
    sid = str(session_id or "").strip() or route_session
    if not sid:
        return {
            "ok": False,
            "status": "invalid",
            "error": "session_id required (and the caller is bound to none)",
        }
    if route_session and route_session != sid:
        return {
            "ok": False,
            "status": "forbidden",
            "error": (
                f"caller is bound to session {route_session!r} and cannot release a "
                f"seat on session {sid!r}"
            ),
        }

    with _connect(project_root) as conn:
        own = conn.execute(
            "SELECT role FROM xaacp_actors WHERE actor_id=? AND session_id=?",
            (holder, sid),
        ).fetchone()
    held = "" if own is None else str(own["role"] or "").strip().lower()
    if not held or (seat and held != seat):
        # TWO DIFFERENT REFUSALS, DELIBERATELY. "I hold nothing" and "somebody
        # else holds that" are different facts, and collapsing them would hide
        # the second one behind a no-op that reads like success.
        target = seat or "conductor/co_conductor"
        occupied_by = ""
        if seat:
            incumbent = xaacp_seat_incumbent(project_root, session_id=sid, role=seat)
            occupied_by = str(incumbent.get("actor_id") or "")
        if occupied_by and occupied_by != holder:
            return {
                "ok": False,
                "status": "forbidden",
                "error": (
                    f"seat {target!r} on session {sid!r} is held by another actor; a "
                    "caller may release only its own seat. If that holder is gone, "
                    f"use ai_seat(mode='succeed', role={target!r}, session_id={sid!r})"
                ),
                "actor_id": holder,
                "incumbent_actor_id": occupied_by,
                "role": target,
            }
        return {
            "ok": False,
            "status": "not_seated",
            "error": f"caller holds no {target} seat on session {sid!r}; nothing released",
            "actor_id": holder,
            "role": target,
        }

    now = time.time()
    try:
        with _connect(project_root) as conn:
            conn.execute("BEGIN IMMEDIATE")
            released = conn.execute(
                "UPDATE xaacp_actors SET role='', updated_at=? "
                "WHERE actor_id=? AND session_id=? AND role=?",
                (now, holder, sid, held),
            )
            if released.rowcount != 1:
                conn.rollback()
                return {
                    "ok": False,
                    "status": "raced",
                    "error": "the seat changed hands while it was being released",
                    "actor_id": holder,
                    "role": held,
                }
            # The legacy projection moves in the SAME transaction, for the same
            # reason succession does: a half-applied release leaves the routing
            # table naming a holder the registry no longer has.
            conn.execute(
                "DELETE FROM msg_role_map WHERE session_id=? AND role=? AND actor_id=?",
                (sid, held, holder),
            )
            conn.commit()
    except Exception as exc:  # noqa: BLE001 -- a failed release releases nothing
        logger.exception("XAACP seat release failed; the seat is unchanged")
        return {
            "ok": False,
            "status": "error",
            "error": f"seat release rolled back: {type(exc).__name__}: {exc}",
            "actor_id": holder,
            "role": held,
        }

    _audit_event(
        project_root,
        sid,
        action_kind="xaacp_seat_release",
        target_entity=(
            f"{XAACP_SEAT_SUCCESSION_SUBJECT_KIND}:"
            + xaacp_seat_succession_subject(session_id=sid, role=held)
        ),
        payload={
            "session_id": sid,
            "role": held,
            "actor_id": holder,
            "host_session_id": str(route.get("host_session_id") or ""),
            "reason": str(reason or "")[:500],
            "released_at": now,
        },
    )
    return {
        "ok": True,
        "status": "released",
        "actor_id": holder,
        "session_id": sid,
        "role": held,
    }


def xaacp_release_seat_authority(
    project_root: Path,
    *,
    session_id: str = "",
    role: str = "",
    reason: str = "",
) -> dict:
    """Release through the ONE XAACP authority; local SQLite only when unbound."""
    authority = xaacp_authority_for(project_root)
    if authority is None:
        return xaacp_release_seat(
            project_root, session_id=session_id, role=role, reason=reason
        )
    release = getattr(authority, "release_seat", None)
    if not callable(release):
        return {
            "ok": False,
            "status": "unavailable",
            "error": "XAACP authority does not implement seat release",
        }
    return release(
        Path(project_root),
        session_id=str(session_id or ""),
        role=str(role or ""),
        reason=str(reason or ""),
    )


def xaacp_succeed_seat_authority(
    project_root: Path,
    *,
    session_id: str = "",
    role: str = "",
    reason: str = "",
) -> dict:
    """Succeed through the ONE XAACP authority; local SQLite only when unbound.

    THIS WRAPPER IS THE FIX FOR THE MEASURED SPLIT-BRAIN. `co-enter` claimed
    through `xaacp_claim_seat_authority` -- which forwards to the gate on a
    cloud-bound project -- while `succeed` called `xaacp_succeed_seat` directly
    on local SQLite. The gate's registry held the seat, the local copy did not,
    and the two doors reported occupied and vacant about the same seat in the
    same minute. Neither was lying about the store it read; there were two
    stores. Succession now goes where the claim goes, always.
    """
    authority = xaacp_authority_for(project_root)
    if authority is None:
        return xaacp_succeed_seat(
            project_root, session_id=session_id, role=role, reason=reason
        )
    succeed = getattr(authority, "succeed_seat", None)
    if not callable(succeed):
        return {
            "ok": False,
            "status": "unavailable",
            "error": "XAACP authority does not implement seat succession",
        }
    return succeed(
        Path(project_root),
        session_id=str(session_id or ""),
        role=str(role or ""),
        reason=str(reason or ""),
    )


def xaacp_succeed_seat(
    project_root: Path,
    *,
    session_id: str,
    role: str,
    grace_seconds: float | None = None,
    reason: str = "",
) -> dict:
    """Install the CURRENT caller as successor to a seat its holder has left.

    There is deliberately NO parameter naming the successor, the predecessor, or
    the authorizer. The successor is derived from `xaacp_resolve_caller_route`
    -- the same resolver `ai_msg` uses for sender attribution -- and an
    unresolvable caller is nobody, never a default actor. The moment any of
    those became an argument, a caller could install any actor in the
    authoritative seat and the succession would BE the takeover.

    Refuses, loudly and without touching the registry, on every state that is
    not a proven vacancy of duty: `unidentified`, `forbidden` (a spawned agent,
    or a caller bound to another session), `vacant`, `already_seated`,
    `operator_authority_required` (the incumbent is provably live, so only r0 or
    above may order the transfer) and `incumbent_not_proven_dead` (silent, but
    not yet long enough to be evidence -- unknown is not death).
    """
    sid = str(session_id or "").strip()
    seat = str(role or "").strip().lower()
    if seat not in {"conductor", "co_conductor"}:
        return {
            "ok": False,
            "status": "invalid",
            "error": "XAACP seat succession is restricted to conductor/co_conductor",
        }

    # THE GRACE FLOOR. A claimant-supplied grace may only LENGTHEN the silence it
    # must observe. Accepting a shorter one would hand the claimant an eviction
    # knob spelled `grace_seconds=0`.
    grace, bad_grace = _xaacp_seat_grace(grace_seconds)
    if bad_grace is not None:
        return bad_grace

    route = xaacp_resolve_caller_route(project_root)
    successor = str(route.get("actor_id") or "").strip()
    if not successor or successor == MSG_ROLE_UNMAPPED:
        return {
            "ok": False,
            "status": "unidentified",
            "error": (
                "the calling actor could not be derived; a seat successor is "
                "never supplied by the caller"
            ),
        }
    # A SPAWNED AGENT NEVER HOLDS A SEAT, so it never inherits one either. ONE
    # spelling of that rule for every seat door (`_xaacp_spawned_agent_refusal`)
    # -- entry, succession and release -- because a rule with two spellings is
    # a rule that will eventually be true of only one door, which is exactly how
    # the occupancy split-brain above was born.
    spawned = _xaacp_spawned_agent_refusal(route, role=seat, verb="succeed to")
    if spawned is not None:
        return spawned
    route_session = str(route.get("session_id") or "").strip()
    if not sid:
        # AN OMITTED SESSION IS DERIVED, NEVER GUESSED. The caller's own bound
        # session is the only one it could be; an unbound caller gets a refusal
        # rather than a scan for a session to inherit a seat on.
        sid = route_session
    if not sid:
        return {
            "ok": False,
            "status": "invalid",
            "error": "session_id required (and the caller is bound to none)",
        }
    if route_session and route_session != sid:
        # Scope is the security property here as everywhere else in XAACP: a
        # caller bound to one session may not inherit another session's seat.
        return {
            "ok": False,
            "status": "forbidden",
            "error": (
                f"caller is bound to session {route_session!r} and cannot succeed "
                f"a seat on session {sid!r}"
            ),
        }

    # THE ONE OCCUPANCY AUTHORITY, read by this door and by `xaacp_claim_seat`
    # alike. Grading the seat here with a private rule is what made 'occupied'
    # and 'vacant' answerable at the same instant for the same seat.
    occupancy = xaacp_seat_occupancy(
        project_root, session_id=sid, role=seat, actor_id=successor, grace_seconds=grace
    )
    if not occupancy.get("ok"):
        return occupancy
    if occupancy.get("status") == "vacant":
        # NOT A SUCCESSION. Nobody was displaced, so this must not report one --
        # and because the verdict comes from the SAME authority the claim reads,
        # the remedy named here is one that will actually be granted.
        return {
            "ok": False,
            "status": "vacant",
            "error": (
                f"seat {seat!r} on session {sid!r} is unoccupied; claim it instead with "
                + str(occupancy.get("next_call") or "")
            ),
            "role": seat,
            "next_call": occupancy.get("next_call", ""),
        }
    incumbent = occupancy
    predecessor = str(incumbent.get("actor_id") or "")
    if occupancy.get("status") == "self" or predecessor == successor:
        return {
            "ok": True,
            "status": "already_seated",
            "actor_id": successor,
            "session_id": sid,
            "role": seat,
        }

    # The successor must exist in the ONE registry before it can hold a seat in
    # it. Derived values only -- this registration invents no identity, it only
    # records the one the resolver already proved.
    xaacp_register_actor(
        project_root,
        actor_id=successor,
        host_session_id=str(route.get("host_session_id") or "").strip(),
        host_kind=str(route.get("host_kind") or "").strip(),
        session_id=sid,
        actor_kind=str(route.get("actor_kind") or "agent").strip() or "agent",
        source="xaacp_succeed_seat",
        lane_id=str(route.get("lane_id") or "").strip(),
    )

    subject = xaacp_seat_succession_subject(session_id=sid, role=seat)
    # THE GRADE IS THE OCCUPANCY AUTHORITY'S, NOT A SECOND ONE TAKEN HERE.
    liveness_usable = bool(occupancy.get("liveness_usable"))
    proven_live = occupancy.get("liveness") == XAACP_SEAT_LIVE
    idle = float(occupancy.get("idle_seconds") or 0.0)
    verdict = {"live_source": str(occupancy.get("live_source") or "")}

    # THREE CASES, AND ONLY THE MIDDLE ONE IS A SUCCESSION THIS SURFACE CAN GRANT.
    if proven_live:
        # CASE 1 -- the incumbent is PROVABLY working. Moving this seat is an
        # AUTHORITY TRANSFER, not a recovery, and only r0 or above may order one.
        handover = _xaacp_seat_handover_authority(
            project_root, session_id=sid, role=seat, subject=subject
        )
        if not handover.get("ok"):
            return {
                "ok": False,
                "status": handover["status"],
                "error": handover["error"],
                "predecessor_actor_id": predecessor,
                "incumbent_live_source": str(verdict.get("live_source") or ""),
                "approval_standing": bool(handover.get("approval_standing")),
                "role": seat,
            }
        evidence = "operator_handover"
    elif idle >= grace:
        # CASE 2 -- THE DRT-10 CASE. Not provably live AND silent past the grace
        # floor: the dead ChatGPT tab. No approval is required or consulted,
        # because nothing is being taken from anybody.
        evidence = "lease_staleness"
    else:
        # CASE 3 -- NOT PROVABLY LIVE, NOT YET STALE. Unknown is not death, and
        # the answer to "we do not know yet" is to WAIT. This case must never
        # fall through into case 2: silence inside the grace window is the
        # ordinary condition of an idle conversation between operator turns.
        return {
            "ok": False,
            "status": "incumbent_not_proven_dead",
            "error": (
                f"the incumbent of seat {seat!r} last spoke {idle:.0f}s ago, inside "
                f"the {grace:.0f}s grace period, and nothing proves it gone — "
                "unknown is not death. Wait out the grace period, or escalate to "
                "r0 or above for an authorized handover"
            ),
            "predecessor_actor_id": predecessor,
            "incumbent_idle_seconds": idle,
            "grace_seconds": grace,
            "role": seat,
            "next_call": occupancy.get("next_call", ""),
        }
    now = time.time()
    try:
        with _connect(project_root) as conn:
            conn.execute("BEGIN IMMEDIATE")
            # ONE TRANSACTION, BOTH STORES. A half-applied succession leaves the
            # seat owned by nobody or by two, which is strictly worse than the
            # stranding it was meant to cure -- so the authoritative clear, the
            # authoritative install and the legacy projection commit together or
            # not at all.
            still = conn.execute(
                "SELECT actor_id FROM xaacp_actors WHERE session_id=? AND role=?",
                (sid, seat),
            ).fetchone()
            if still is None or str(still["actor_id"] or "").strip() != predecessor:
                conn.rollback()
                return {
                    "ok": False,
                    "status": "raced",
                    "error": "the seat changed hands while this succession was being graded",
                    "predecessor_actor_id": predecessor,
                    "role": seat,
                }
            conn.execute(
                "UPDATE xaacp_actors SET role='', updated_at=? "
                "WHERE actor_id=? AND session_id=?",
                (now, predecessor, sid),
            )
            # The successor drops whatever seat it held first, for the same
            # reason `xaacp_claim_seat` does: the unique index permits one seat
            # per actor-session and a stale one would block the install.
            conn.execute(
                "UPDATE xaacp_actors SET role='' WHERE actor_id=? AND session_id=?",
                (successor, sid),
            )
            installed = conn.execute(
                "UPDATE xaacp_actors SET role=?, updated_at=? "
                "WHERE actor_id=? AND session_id=?",
                (seat, now, successor, sid),
            )
            if installed.rowcount != 1:
                conn.rollback()
                return {
                    "ok": False,
                    "status": "forbidden",
                    "error": "successor actor is not registered on this session",
                    "actor_id": successor,
                    "role": seat,
                }
            conn.execute(
                "DELETE FROM msg_role_map WHERE session_id=? AND role=?",
                (sid, seat),
            )
            successor_host = str(route.get("host_session_id") or "").strip()
            if successor_host:
                conn.execute(
                    "INSERT OR REPLACE INTO msg_role_map "
                    "(host_session_id, role, actor_id, session_id, host_kind, "
                    "updated_at, source) VALUES (?,?,?,?,?,?,?)",
                    (
                        successor_host,
                        seat,
                        successor,
                        sid,
                        str(route.get("host_kind") or "").strip(),
                        now,
                        MSG_SEAT_SOURCE_SUCCESSION,
                    ),
                )
            conn.commit()
    except Exception as exc:  # noqa: BLE001 -- a failed transfer transfers nothing
        logger.exception("XAACP seat succession failed; the seat is unchanged")
        return {
            "ok": False,
            "status": "error",
            "error": f"seat succession rolled back: {type(exc).__name__}: {exc}",
            "predecessor_actor_id": predecessor,
            "role": seat,
        }

    # WHO SUCCEEDED WHOM, WHEN, ON WHAT EVIDENCE. Written after the commit so the
    # audit never describes a transfer that did not happen.
    _audit_event(
        project_root,
        sid,
        action_kind="xaacp_seat_succession",
        target_entity=f"{XAACP_SEAT_SUCCESSION_SUBJECT_KIND}:{subject}",
        payload={
            "session_id": sid,
            "role": seat,
            "predecessor_actor_id": predecessor,
            "predecessor_host_session_id": str(incumbent.get("host_session_id") or ""),
            "successor_actor_id": successor,
            "successor_host_session_id": str(route.get("host_session_id") or ""),
            "evidence": evidence,
            "incumbent_idle_seconds": idle,
            "incumbent_last_seen_at": float(incumbent.get("updated_at") or 0.0),
            "grace_seconds": grace,
            "incumbent_proven_live": proven_live,
            "liveness_usable": liveness_usable,
            "approval_subject": f"{XAACP_SEAT_SUCCESSION_SUBJECT_KIND}:{subject}",
            "reason": str(reason or "")[:500],
            "succeeded_at": now,
        },
    )
    return {
        "ok": True,
        "status": "succeeded",
        "actor_id": successor,
        "predecessor_actor_id": predecessor,
        "session_id": sid,
        "role": seat,
        "evidence": evidence,
        "incumbent_idle_seconds": idle,
        "grace_seconds": grace,
    }


def _xaacp_liveness(project_root: Path, *, session_id: str) -> dict:
    """THE liveness projection for XAACP, borrowed whole from `agent_audit`.

    Local backlog 987. One oracle, one home. The audit owns every positive rung:
    current caller, shared current-generation XAACP presence, and live binder PID.
    This adapter supplies request context and fails closed; it never invents its
    own actor-death or timeout rule.

    FAILS CLOSED, LOUDLY. If the audit cannot be read, no actor has been PROVEN
    live, so none is addressable and `roster_status` says the roster is
    unavailable. Failing open would restore the exact defect: every historical
    row addressable again, silently. Failing closed without saying so would be
    worse still — an empty addressable set that reads like "nobody is here".
    """
    try:
        from .agent_audit import liveness_by_host_session
        from .mcp_server_runtime_helpers import current_calling_host_session_id

        try:
            caller = str(current_calling_host_session_id() or "")
        except Exception:  # noqa: BLE001 — no caller context is not a failure
            caller = ""
        out = dict(
            liveness_by_host_session(
                project_root, session_id=session_id, caller_host_session_id=caller
            )
        )
        # USABLE means the question was ANSWERED. Without it, an empty `by_host`
        # from a failed read is indistinguishable from an empty one from a
        # project where nothing is bound yet — and those grade OPPOSITELY.
        out["usable"] = True
        return out
    except Exception:  # noqa: BLE001
        logger.exception("XAACP liveness projection unavailable")
        return {
            "by_host": {},
            "usable": False,
            "roster_status": "unavailable",
            "roster_status_reason": (
                "the agent liveness audit could not be read, so NO actor could be "
                "proven live — this roster lists no addressable actors, which does "
                "NOT mean nobody is connected"
            ),
        }


def xaacp_directory(project_root: Path, *, session_id: str) -> dict:
    """Session-scoped roster of XAACP actors, with HONEST addressability (#54).

    XAACP had a transport and NO DIRECTORY: delivery worked when the caller
    already knew the address, and nothing let a participant discover one. This
    is the discovery surface, governed by the memory war's law: nothing surfaces
    without a handle the surfacing tool itself can resolve.

    ADDRESSABILITY IS NOW DERIVED, NOT ASSERTED (local backlog 987). Every
    historical row used to be emitted `addressable: True` unconditionally, so
    the roster grew a ghost per deploy and per reconnect — each generation mints
    a new actor_id from a new host_session_id, and nothing ever superseded the
    old one. MEASURED on the gate: this surface offered 7 addressable actors
    while `ai_agents` independently reported 2 live + 5 unverifiable FROM THE
    SAME STORE. Two tools, one question, two answers.

    THE LIVENESS LADDER IS BORROWED, NEVER RE-INVENTED. `agent_audit
    .liveness_by_host_session` is the one oracle; nothing here probes anything.
    That matters for what it does NOT do: pid is used only positively there, so
    a failed probe is UNVERIFIABLE and never dead (#603). No rung concludes an
    actor died, which is what keeps this from reintroducing the actor-death
    predicate `dd19b8b40` removed — and there is no TTL, which would be
    pid-death wearing a clock.

    HISTORY IS PRESERVED. An unverifiable actor stays LISTED, carrying
    `addressable: False` with `live_source`/`addressable_reason` saying why. So
    the total roster may legitimately grow; what may not grow is the ADDRESSABLE
    count. `roster_status` reports when unverifiable rows make this roster
    incomplete, so an operator never reads a partial answer as authoritative.

    THE ROSTER IS OPERATOR-VISIBLE, NOT EXHAUSTIVE (design decision
    2026-09-27, #1108). Host-spawned subagents are intentionally NOT listed:
    they are counted in `hidden_subagent_count`, and each keeps its own actor
    row and stays addressable by actor_id (the #1007 identity rule). So
    `actor_count` counts LISTED actors only, and absence from this roster does
    not mean an actor is unaddressable.

    Being listed confers NO authority — these are address handles, not grants.
    And addressability here is PRESENTATION of the same truth
    `_xaacp_resolve_target_route` enforces; a caller who retained an old
    actor_id is refused there, not merely un-advertised here.

    Scope is the security property: ONE session's actors, never a tenant,
    project, or sibling-session leak. An empty session answers an honest empty,
    never an invented actor.
    """
    sid = str(session_id or "").strip()
    if not sid:
        return {"ok": False, "status": "invalid", "error": "session_id required"}

    liveness = _xaacp_liveness(project_root, session_id=sid)
    by_host = liveness["by_host"]
    usable = bool(liveness.get("usable"))

    def _grade(host_session_id: str) -> tuple[bool, str, str]:
        """(addressable, live_source, reason) for one actor's host session.

        A host session ABSENT from the projection is UNKNOWN, and unknown is not
        live — a miss must never read as permission.
        """
        if not usable:
            # THE QUESTION WENT UNANSWERED. Not "not yet bound" — the branch
            # below would grant every actor on an empty `by_host`, turning a
            # failed read into a blanket grant. Nothing is proven, so nothing is
            # offered.
            return (
                False,
                "",
                (
                    "the agent liveness audit could not be read, so this actor's "
                    "liveness is unknown — this is NOT a finding that it is gone"
                ),
            )
        hsid = str(host_session_id or "").strip()
        verdict = by_host.get(hsid) if hsid else None
        if verdict is not None:
            if verdict.get("live"):
                return True, str(verdict.get("live_source") or ""), ""
            # PRESENT AND UNPROVEN — this is the ghost. The binding exists, so
            # the actor was bound once and a later generation superseded it in
            # practice without superseding it in the table. THIS is what stops
            # being addressable, and it is exactly the population `ai_agents`
            # already counts as unverifiable.
            return False, "", str(verdict.get("reason") or "liveness could not be verified")
        # ABSENT ENTIRELY — a different state, and NOT a ghost.
        #
        # `xaacp_enter_seat` says so in its own docstring: "Seat entry may be the
        # operation that ESTABLISHES local managed-mode state, so it cannot
        # require an already-seated/managed XAACP route." An actor can therefore
        # legitimately hold no conductor binding, and refusing it here broke a
        # provably-live caller sending to its own seat.
        #
        # A ghost cannot reach this branch: it was bound once, and `dd19b8b40`
        # removed every automatic deletion of a binding on unprovable liveness —
        # only an explicit self-unbind or an admin mass-unbind removes one, and
        # both are deliberate operator acts. So "no binding" means not-yet-bound,
        # never a superseded generation.
        #
        # Labelled rather than silently permitted: the reader is told this is an
        # assumption, not a proof.
        return (
            True,
            "unbound_actor",
            (
                "no conductor binding exists for this actor yet (seat entry may "
                "precede managed-mode state); liveness is ASSUMED, not proven"
            ),
        )

    actors: list[dict] = []
    try:
        from .session_lane_agents_store import SessionLaneAgentsStore

        for row in SessionLaneAgentsStore().get_all_lane_agents(project_root):
            if str(row.get("session_id") or "").strip() != sid:
                continue
            state = str(row.get("state") or "").strip()
            running = state == "running"
            actors.append(
                {
                    "actor_kind": "worker",
                    "actor_id": str(row.get("worker_id") or "").strip(),
                    "lane_id": str(row.get("lane_id") or "").strip(),
                    "session_id": sid,
                    "role": "",
                    "state": state,
                    "backend": str(row.get("backend") or "").strip(),
                    "addressable": running,
                    # A worker reports its OWN lifecycle, so its state IS the
                    # evidence — unlike an agent binding, whose stamp belongs to
                    # the server that wrote it.
                    "live_source": "lane_state" if running else "",
                    "addressable_reason": "" if running else f"lane worker state is {state or 'unknown'!r}",
                },
            )
    except Exception:
        logger.exception("XAACP directory worker roster read failed")
        return {
            "ok": False,
            "status": "error",
            "error": "lane registry unreadable; refusing a partial directory",
        }

    try:
        from .mcp_server_runtime_helpers import current_gate_principal

        _directory_on_gate = bool(current_gate_principal())
    except Exception:
        _directory_on_gate = False
    if _directory_on_gate:
        seat_rows = []
    else:
        with _connect(project_root) as conn:
            seat_rows = conn.execute(
                "SELECT role, actor_id, session_id, host_session_id FROM msg_role_map "
                "WHERE session_id = ? AND actor_id != '' ORDER BY role",
                (sid,),
            ).fetchall()
    for row in seat_rows:
        role = str(row["role"] or "").strip()
        if role not in MSG_ROLES:
            continue
        ok, src, why = _grade(str(row["host_session_id"] or ""))
        actors.append(
            {
                "actor_kind": "seat",
                "actor_id": str(row["actor_id"] or "").strip(),
                "lane_id": "",
                "session_id": sid,
                "role": role,
                "state": "",
                "backend": "",
                "addressable": ok,
                "live_source": src,
                "addressable_reason": why,
            },
        )

    # Bound top-level agents are listed even when they hold no seat. This is the
    # cross-surface case (web/local/remote/server conductor identities): a handle
    # is a mailbox address, not a role grant. Seats/workers already listed above
    # win presentation when the same actor also has one of those shapes.
    existing_actor_ids = {str(a.get("actor_id") or "") for a in actors}
    with _connect(project_root) as conn:
        agent_rows = conn.execute(
            "SELECT actor_id, host_session_id, host_kind, actor_kind, role, updated_at, "
            "host_agent_id, lane_id "
            "FROM xaacp_actors WHERE session_id=? ORDER BY updated_at DESC",
            (sid,),
        ).fetchall()
    hidden_subagents = 0
    for row in agent_rows:
        actor_id = str(row["actor_id"] or "").strip()
        if not actor_id or actor_id in existing_actor_ids:
            continue
        # HOST-SPAWNED SUBAGENTS ARE NOT LISTED (design decision 2026-09-27:
        # subagents are left out of the roster, AIDOCS lanes are listed). #1007 gave a CC
        # subagent its own actor row, told apart by host_agent_id, and that
        # identity is unchanged. But a subagent has no liveness of its own: it
        # shares its parent's host_session_id, so every Task agent a window
        # ever spawned graded addressable for that window's whole life.
        # Measured on ubermega, 2026-09-26: 123 of 145 rows. They stay
        # addressable by actor_id; they are only left out of the roster, and
        # counted so the roster says what it omitted.
        if str(row["actor_kind"] or "").strip() == "subagent":
            hidden_subagents += 1
            continue
        ok, src, why = _grade(str(row["host_session_id"] or ""))
        actors.append(
            {
                "actor_kind": "seat" if str(row["role"] or "").strip() else (str(row["actor_kind"] or "agent").strip() or "agent"),
                "actor_id": actor_id,
                "lane_id": str(row["lane_id"] or "").strip(),
                "session_id": sid,
                "role": str(row["role"] or "").strip(),
                "state": "",
                "backend": str(row["host_kind"] or "").strip(),
                "host_session_id": str(row["host_session_id"] or "").strip(),
                "host_agent_id": str(row["host_agent_id"] or "").strip(),
                "addressable": ok,
                "live_source": src,
                "addressable_reason": why,
            }
        )
        existing_actor_ids.add(actor_id)

    # Rank (operator-assigned) and nickname (self-chosen): display labels and
    # send aliases, never authority. '' when the actor has none.
    from .xaacp_ranks import identities as _identities

    with _connect(project_root) as conn:
        labels = _identities(conn, sid, [a.get("actor_id") for a in actors], project_root=project_root)
    for entry in actors:
        label = labels.get(str(entry.get("actor_id") or "").strip(), {})
        entry["rank"] = label.get("rank", "")
        entry["nickname"] = label.get("nickname", "")

    addressable = [a for a in actors if a.get("addressable")]
    return {
        "ok": True,
        "session_id": sid,
        "actors": actors,
        # The counts an operator actually compares. `actors` may legitimately
        # grow as history accumulates; `addressable_count` may not.
        "actor_count": len(actors),
        "addressable_count": len(addressable),
        "unverifiable_count": len(actors) - len(addressable),
        "hidden_subagent_count": hidden_subagents,
        "roster_status": liveness["roster_status"],
        "roster_status_reason": liveness["roster_status_reason"],
    }


#: DORMANT (r0b1, exact review of c49ed13e3). The prune report is read without
#: an IMMEDIATE transaction, and the operator audit is written by the CLI AFTER
#: this store commits: an apply could interleave with a new registration, or
#: land without its audit. Until the report, the delete and a durable receipt
#: share one transaction, ``apply`` is refused with ``prune_apply_not_enabled``
#: and the dry run is the only mode. Tests switch this on to keep exercising
#: the exact-id delete it will use.
_PRUNE_APPLY_ENABLED = False


def xaacp_prune_session_actors(
    project_root: Path,
    *,
    session_id: str,
    keep_actor_ids,
    apply: bool = False,
) -> dict:
    """Remove every XAACP directory row of ONE session except ``keep_actor_ids``.

    WHY. The directory gains a row per subagent, per reconnect and per server
    generation, and nothing removes them: ``unbind_all_conductors`` is the only
    removal primitive and it severs every conductor on the project. Measured
    2026-09-26 on session ubermega: 145 actors, 123 of them host-spawned
    subagents, of which the operator wanted 5 kept.

    SCOPE. The two tables the directory reads actors from, ``xaacp_actors`` and
    ``msg_role_map``, for this session only. Message history, cursors and
    other sessions are untouched: this clears addresses, not mail.

    SAFETY. Dry run unless ``apply``. An empty keep-list is refused because it
    would remove everyone. A keep id that is not an actor of THIS session is
    refused before anything is removed, so a typo cannot delete the actor it
    meant to keep. The caller (``aidocs admin prune-session-actors``) holds
    the operator authentication and writes the audit row.
    """
    sid = str(session_id or "").strip()
    if not sid:
        return {"ok": False, "status": "invalid", "error": "session_id required"}
    keep = sorted({str(a or "").strip() for a in (keep_actor_ids or [])} - {""})
    if not keep:
        return {
            "ok": False,
            "status": "invalid",
            "error": "keep list required: an empty keep list would remove every actor",
        }

    with _connect(project_root) as conn:
        actor_rows = conn.execute(
            "SELECT actor_id, actor_kind, role, host_session_id, host_agent_id "
            "FROM xaacp_actors WHERE session_id = ? ORDER BY actor_id",
            (sid,),
        ).fetchall()
        seat_rows = conn.execute(
            "SELECT host_session_id, role, actor_id FROM msg_role_map "
            "WHERE session_id = ? AND actor_id != '' ORDER BY actor_id",
            (sid,),
        ).fetchall()
        known = {str(r["actor_id"]) for r in actor_rows} | {str(r["actor_id"]) for r in seat_rows}
        unknown_keep = [a for a in keep if a not in known]
        if unknown_keep:
            return {
                "ok": False,
                "status": "invalid",
                "error": "keep ids not found in this session; nothing removed",
                "unknown_keep": unknown_keep,
            }
        removed_actors = [
            {
                "actor_id": str(r["actor_id"]),
                "actor_kind": str(r["actor_kind"] or ""),
                "role": str(r["role"] or ""),
                "host_session_id": str(r["host_session_id"] or ""),
                "host_agent_id": str(r["host_agent_id"] or ""),
            }
            for r in actor_rows
            if str(r["actor_id"]) not in keep
        ]
        removed_seats = [
            {
                "actor_id": str(r["actor_id"]),
                "role": str(r["role"] or ""),
                "host_session_id": str(r["host_session_id"] or ""),
            }
            for r in seat_rows
            if str(r["actor_id"]) not in keep
        ]
        if apply and not _PRUNE_APPLY_ENABLED:
            return {
                "ok": False,
                "status": "refused",
                "blocked_by": "prune_apply_not_enabled",
                "error": (
                    "prune --apply is disabled until report, delete and audit share one "
                    "transaction; nothing was removed. Run without --apply for the dry run."
                ),
                "session_id": sid,
            }
        if apply:
            # EXACTLY the reported rows (r0b1 apply blocker): the DELETE names
            # the ids the report selected, never "everything not kept". An
            # actor that registered after the report survives, so the receipt
            # and its audit row are the deletion, not an approximation of it.
            gone_actors = [a["actor_id"] for a in removed_actors]
            if gone_actors:
                marks = ",".join("?" * len(gone_actors))
                conn.execute(
                    f"DELETE FROM xaacp_actors WHERE session_id = ? AND actor_id IN ({marks})",  # noqa: S608 — placeholders only
                    (sid, *gone_actors),
                )
            gone_seats = [(s["host_session_id"], s["role"], s["actor_id"]) for s in removed_seats]
            for hsid, role, aid in gone_seats:
                conn.execute(
                    "DELETE FROM msg_role_map WHERE session_id = ? AND host_session_id = ? "
                    "AND role = ? AND actor_id = ?",
                    (sid, hsid, role, aid),
                )
    return {
        "ok": True,
        "applied": bool(apply),
        "session_id": sid,
        "kept": keep,
        "removed_actors": removed_actors,
        "removed_seats": removed_seats,
    }


def xaacp_authority_for(project_root: Path):
    """Return the single XAACP authority for this project.

    Local/unbound projects keep this module's SQLite state. Cloud-bound clients
    forward to the authenticated gate; gate-side execution returns ``None`` and
    uses the canonical server copy directly, so there is never a forwarding loop.
    """
    from .xaacp_authority import remote_authority_for

    return remote_authority_for(Path(project_root))


#: #1061 LIVE FAILURE 2026-09-14 ~01:02Z: two forwarded parks (300s, 120s) both
#: died after >120s with "xaacp hub unreachable: TimeoutError" while a message
#: sat in the parker's inbox. One HTTP request held open for the whole park
#: outlives what the transport path allows. A forwarded park is therefore a
#: SEQUENCE of short hub waits, each well under the transport budget, each
#: scanning from the authority's own watermark (#1104) -- the park survives the
#: transport and wakes on the first slice that sees the delivery.
XAACP_REMOTE_PARK_SLICE_SECONDS = 20.0
#: Consecutive transport failures tolerated inside one park before the park
#: reports the transport failure (a dead hub must still be named, not hidden).
XAACP_REMOTE_PARK_MAX_TRANSPORT_FAILURES = 5
#: Pause before the slice that follows the Nth consecutive transport failure.
#: 5+15+30+60 s rides out a hub restart (a deploy promotion takes ~1.5 min).
XAACP_REMOTE_PARK_TRANSPORT_BACKOFF = (5.0, 15.0, 30.0, 60.0)
#: A hub answer that means "the transport failed, retry": the hub could not
#: be reached, or a gateway in front of it answered 502/503/504 (a restart).
#: Anything else - 401/403, a refusal, a 500 - is an answer, never retried.
XAACP_REMOTE_PARK_TRANSIENT_HTTP = (502, 503, 504)
#: How often a gate-local park renews the proof that it is still in flight
#: (receive lease ``park_live_until``, good for XAACP_PARK_LEASE_TTL_SECONDS).
#: A forwarded park renews before every slice instead.
XAACP_PARK_HEARTBEAT_SECONDS = 30.0


def _remote_park_transient(answer: dict) -> bool:
    if str(answer.get("status") or "") != "unavailable":
        return False
    error = str(answer.get("error") or "")
    if "unreachable" in error:
        return True
    return any(f"xaacp hub HTTP {code}" in error for code in XAACP_REMOTE_PARK_TRANSIENT_HTTP)

# ── How long one wait_next may park (operator relay 90067ea3-041, r0b2
# cbfae1d1-327) ──
#
# The risk a long park adds is an ABANDONED waiter: its request is gone (the
# client cancelled, timed out or disconnected) but the server thread keeps
# parking and later CLAIMS a message nobody receives. So a park may be long
# only while THIS REQUEST's liveness is observable: the async ai_msg handler
# sets WAIT_REQUEST_CANCEL to an Event for the duration of one request and
# sets it when that request is cancelled (the MCP SDK cancels the request's
# scope on notifications/cancelled and on session close). The park checks it
# before every claim and returns WITHOUT claiming once it is set. Where no
# such Event exists (a direct call, another surface) liveness cannot be
# verified and the old 300 s cap stands. A claim racing the cancellation
# inside one poll can still be lost in transport: delivery stays
# delivered-before-receipt, NOT lossless.
WAIT_REQUEST_CANCEL: contextvars.ContextVar[threading.Event | None] = contextvars.ContextVar(
    "xaacp_wait_request_cancel", default=None
)
XAACP_WAIT_NEXT_UNVERIFIED_MAX_SECONDS = 300.0

# MCP PROGRESS during a long park. Claude Code aborts a tool call that sends
# no response or progress for 1800 s (CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT), so a
# long park sends protocol-level notifications/progress -- never tool result
# content, never message text -- at most once per slice and never more often
# than this interval. The sink is (progress, total) -> None, set only when the
# client sent a progressToken; a failing send is swallowed.
XAACP_WAIT_PROGRESS_MIN_INTERVAL_SECONDS = 20.0
WAIT_PROGRESS_SINK: contextvars.ContextVar = contextvars.ContextVar(
    "xaacp_wait_progress_sink", default=None
)
#: The longest a kept-alive park goes without a progress frame: the local park
#: ticks every poll, the remote one at most once per slice, after the pacer
#: interval. An idle timeout no longer than this (plus the margin) still caps.
XAACP_KEEPALIVE_MAX_GAP_SECONDS = XAACP_REMOTE_PARK_SLICE_SECONDS + XAACP_WAIT_PROGRESS_MIN_INTERVAL_SECONDS


def _wait_keepalive_proven() -> bool:
    """Do THIS request's progress frames reach the host while it parks?

    Both halves must hold: the client sent a progressToken (so a sink exists)
    AND the shim relaying the request declared it relays frames as they
    arrive. An old shim, still alive in a window spawned before a deploy,
    buffers every frame until the call ends, so its park gets no keepalive.
    """
    if WAIT_PROGRESS_SINK.get() is None:
        return False
    try:
        from .stdio_shim import request_relays_progress

        return request_relays_progress()
    except Exception:  # noqa: BLE001 - unprovable is not proven
        return False


class _WaitProgressPacer:
    """Rate-limited, failure-proof progress emission for one park."""

    def __init__(self, total: float, clock=time.monotonic) -> None:
        self._sink = WAIT_PROGRESS_SINK.get()
        self._total = float(total)
        self._clock = clock
        self._last: float | None = None

    def tick(self, elapsed: float) -> None:
        if self._sink is None:
            return
        now = self._clock()
        if self._last is not None and now - self._last < XAACP_WAIT_PROGRESS_MIN_INTERVAL_SECONDS:
            return
        self._last = now
        try:
            self._sink(round(max(0.0, float(elapsed)), 3), self._total)
        except Exception:  # noqa: BLE001 -- a failing send must never end the park
            pass


def wait_progress_reporter(ctx):
    """An async ``(progress, total)`` sender for this request's FastMCP
    context, or None when there is no context or the client sent no
    progressToken (then nothing is ever sent)."""
    try:
        meta = getattr(getattr(ctx, "request_context", None), "meta", None)
        if getattr(meta, "progressToken", None) is None:
            return None
        report = ctx.report_progress
    except Exception:  # noqa: BLE001
        return None

    async def _send(progress: float, total: float) -> None:
        await report(progress=progress, total=total)

    return _send


def _wait_setting(project_root: Path, key: str, on_error=None):
    """One wait_next setting; its default lives ONLY in the config catalog.
    An UNREADABLE config answers ``on_error`` when given (a safe value)
    instead of the catalog default."""
    from .config_schema import SETTINGS_CATALOG

    default = SETTINGS_CATALOG[key]["default"]
    try:
        from .config import get_setting

        value = get_setting(key, project_root=project_root, default=default)
        return default if value is None else value
    except Exception:  # noqa: BLE001 - an unreadable setting keeps the safe value
        return default if on_error is None else on_error


def _positive_setting(project_root: Path, key: str, on_error: float | None = None) -> float:
    """A positive number from the setting, else its catalog default."""
    from .config_schema import SETTINGS_CATALOG

    try:
        out = float(_wait_setting(project_root, key, on_error))
    except (TypeError, ValueError):
        out = float("nan")
    return out if out == out and out > 0 else float(SETTINGS_CATALOG[key]["default"])


def _wait_host_policy(project_root: Path) -> tuple[bool, float, float]:
    """(backgrounding host?, default park seconds, cap seconds) for THIS caller.

    HOST-AWARE (operator: "chatgpt can't wait more than 25 seconds ... his
    mcp tools can't background like yours"). A host that cannot background a
    long MCP call abandons it client-side, and the gate park left behind can
    claim the next message nobody receives. So only a host in
    xaacp.wait_next_backgrounding_hosts (default claude_code) may park long
    (default xaacp.wait_next_default_seconds, cap xaacp.wait_next_max_seconds);
    every other host -- webmcp/ChatGPT, generic_mcp, unknown -- gets
    xaacp.wait_next_foreground_max_seconds as default AND cap. The host is the
    single identity authority's answer (request stamp first, so the gate's
    per-client webmcp kind wins over the daemon's own environment).
    """
    foreground = _positive_setting(project_root, "xaacp.wait_next_foreground_max_seconds")
    try:
        from .agent_memory_epoch import resolve_host_identity

        kind = str(resolve_host_identity(project_root=project_root)[0] or "").strip().lower()
    except Exception:  # noqa: BLE001 - an unresolvable host is not proven to background
        kind = ""
    hosts = {
        h.strip().lower()
        for h in str(_wait_setting(project_root, "xaacp.wait_next_backgrounding_hosts") or "").split(",")
        if h.strip()
    }
    if not kind or kind not in hosts:
        # A non-backgrounding host: its AIDOCS per-host max, else the
        # foreground cap -- default AND cap either way.
        cap = _host_map_seconds(project_root, kind) or foreground
        return False, cap, cap
    # A backgrounding host's max is ITS OWN capability: Claude Code's from its
    # own settings files; any host from the AIDOCS per-host map; else the
    # AIDOCS cap (an unreadable cap keeps the safe 300 s, as before).
    cap = (
        (
            _claude_code_max_seconds(project_root, keepalive=_wait_keepalive_proven())
            if kind == "claude_code"
            else None
        )
        or _host_map_seconds(project_root, kind)
        or _positive_setting(project_root, "xaacp.wait_next_max_seconds", XAACP_WAIT_NEXT_UNVERIFIED_MAX_SECONDS)
    )
    default = min(_positive_setting(project_root, "xaacp.wait_next_default_seconds"), cap)
    return True, default, cap


#: Taken off a host's own MCP tool timeout so the park returns before the
#: host gives up on the call.
CLAUDE_CODE_TIMEOUT_MARGIN_SECONDS = 15.0
#: Claude Code's MCP tool-call timeouts (milliseconds, in a settings file's
#: `env`); the smaller of the two binds a silent long call.
_CLAUDE_CODE_TIMEOUT_KEYS = ("MCP_TOOL_TIMEOUT", "CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT")


def _claude_home() -> Path:
    return Path.home()


def _claude_code_max_seconds(project_root: Path, *, keepalive: bool = False) -> float | None:
    """Claude Code's OWN allowed MCP tool time, from its settings files, READ
    ONLY: global ~/.claude/settings.json, then the project's
    .claude/settings.json, then .claude/settings.local.json (later wins, per
    key). The smaller of MCP_TOOL_TIMEOUT / CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT
    (ms), minus CLAUDE_CODE_TIMEOUT_MARGIN_SECONDS. None when absent or
    unreadable (the caller falls back to the AIDOCS config).

    The idle timeout is "no response and no progress for this long", so with
    a proven ``keepalive`` it does not cap the park (operator 2026-10-27: "we
    should not use that env value as the max call time") unless it is too
    short for the keepalive's worst gap. MCP_TOOL_TIMEOUT is wall-clock and
    always binds."""
    found: dict[str, float] = {}
    for path in (
        _claude_home() / ".claude" / "settings.json",
        Path(project_root) / ".claude" / "settings.json",
        Path(project_root) / ".claude" / "settings.local.json",
    ):
        try:
            env = json.loads(path.read_text(encoding="utf-8")).get("env") or {}
        except Exception:  # noqa: BLE001 - absent or unreadable: this file says nothing
            continue
        if not isinstance(env, dict):
            continue
        for key in _CLAUDE_CODE_TIMEOUT_KEYS:
            try:
                ms = float(env[key])
            except (KeyError, TypeError, ValueError):
                continue
            if ms == ms and ms > 0:
                found[key] = ms
    idle_ms = found.get("CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT")
    if (
        keepalive
        and idle_ms is not None
        and idle_ms / 1000.0 > XAACP_KEEPALIVE_MAX_GAP_SECONDS + CLAUDE_CODE_TIMEOUT_MARGIN_SECONDS
    ):
        del found["CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT"]
    if not found:
        return None
    seconds = min(found.values()) / 1000.0 - CLAUDE_CODE_TIMEOUT_MARGIN_SECONDS
    return seconds if seconds > 0 else None


def _host_map_seconds(project_root: Path, kind: str) -> float | None:
    """xaacp.wait_next_host_max_seconds: "host=seconds,..." -> this host's."""
    if not kind:
        return None
    for item in str(_wait_setting(project_root, "xaacp.wait_next_host_max_seconds") or "").split(","):
        name, _, value = item.partition("=")
        if name.strip().lower() == kind:
            try:
                seconds = float(value)
            except (TypeError, ValueError):
                return None
            return seconds if seconds == seconds and seconds > 0 else None
    return None


def _wait_requested_seconds(project_root: Path, timeout) -> float:
    """The park the caller asked for. OMITTED (None) means the HOST DEFAULT,
    never 0; an explicit 0 stays a poll (reason no_wait_requested)."""
    if timeout is None:
        return _wait_host_policy(project_root)[1]
    return float(timeout)


def _wait_floor(project_root: Path, timeout) -> tuple[float, dict]:
    """THE MINIMUM WAIT at the ai_msg surface (operator: "min = 4 seconds").

    Returns (seconds to request, fields to add to the result). Every request
    -- an explicit 0 included -- waits at least xaacp.wait_next_min_seconds;
    when that raised it, the result says raised_to_min with min_seconds and
    the requested_seconds the caller actually asked for."""
    requested = _wait_requested_seconds(project_root, timeout)
    floor = _positive_setting(project_root, "xaacp.wait_next_min_seconds")
    if requested < floor:
        return floor, {"raised_to_min": True, "min_seconds": floor, "requested_seconds": requested}
    return requested, {}


def _with_floor(result, floor_fields: dict):
    if floor_fields and isinstance(result, dict):
        return {**result, **floor_fields}
    return result


def _wait_next_budget(project_root: Path, timeout: float) -> tuple[float, threading.Event | None]:
    """(effective park seconds, this request's cancel Event or None).

    The HOST cap always applies; a long cap additionally needs this request's
    liveness to be observable (the cancel Event), else the old 300 s cap."""
    cancel = WAIT_REQUEST_CANCEL.get()
    _backgrounding, _default, cap = _wait_host_policy(project_root)
    if cancel is None:
        cap = min(cap, XAACP_WAIT_NEXT_UNVERIFIED_MAX_SECONDS)
    return max(0.0, min(float(timeout), cap)), cancel


#: Why a wait_next returned WITHOUT a message (operator report, build 324:
#: "we need to differentiate between timeout and nothing new"). `status`
#: stays "timeout" / "cancelled" for compatibility; these ride beside it.
WAIT_REASON_NO_WAIT_REQUESTED = "no_wait_requested"
WAIT_REASON_CAPPED = "capped_by_server"
WAIT_REASON_DEADLINE = "deadline_elapsed_no_new_message"
WAIT_REASON_CANCELLED = "cancelled"
WAIT_REASON_TRANSPORT_CUT = "transport_cut"


def _timeout_reason(requested: float, granted: float) -> str:
    if float(requested) <= 0.0:
        return WAIT_REASON_NO_WAIT_REQUESTED
    if float(granted) < float(requested):
        return WAIT_REASON_CAPPED
    return WAIT_REASON_DEADLINE


def _wait_outcome(reason: str, requested: float, granted: float, elapsed: float) -> dict:
    return {
        "reason": reason,
        "requested_seconds": float(requested),
        "granted_seconds": float(granted),
        "elapsed_seconds": round(max(0.0, float(elapsed)), 3),
    }


def _wait_poll_interval(elapsed: float, base: float) -> float:
    """0.25 s for the first 10 s of a park, 1 s to a minute, then 2 s."""
    if elapsed < 10.0:
        return base
    if elapsed < 60.0:
        return max(base, 1.0)
    return max(base, 2.0)


async def run_wait_with_request_liveness(fn, *args, progress=None, **kwargs):
    """Run a blocking wait in a worker thread for ONE request, giving it
    that request's liveness: the thread sees a fresh Event through the copied
    context, and cancelling the awaiting request (client cancel, timeout,
    session close) sets it, so the park returns without claiming."""
    import asyncio

    cancel = threading.Event()
    token = WAIT_REQUEST_CANCEL.set(cancel)
    sink = None
    if progress is not None:
        loop = asyncio.get_running_loop()

        def sink(done: float, total: float) -> None:
            # Called from the park's worker thread: schedule the async send
            # on the request's loop, fire-and-forget, errors swallowed.
            fut = asyncio.run_coroutine_threadsafe(progress(done, total), loop)
            fut.add_done_callback(lambda f: f.cancelled() or f.exception())

    sink_token = WAIT_PROGRESS_SINK.set(sink)
    try:
        return await asyncio.to_thread(fn, *args, **kwargs)
    except BaseException:
        cancel.set()
        raise
    finally:
        WAIT_PROGRESS_SINK.reset(sink_token)
        WAIT_REQUEST_CANCEL.reset(token)


class _LocalParkLease:
    """THIS side's receive lease for a FORWARDED park (cloud-bound project).

    The hub arms and settles ITS lease for every slice, but the coverage alarm,
    the park request and the Stop-time arm all read the LOCAL lease row. A
    forwarded park used to leave that row alone, so the row held only the Stop
    hook's 1230 s arm and a live 24 h park read "NEEDS RE-ARMING:
    lease_expired_while_waiting" 20.5 min in -- and the agent, told to
    re-arm, superseded its own live park (2026-11-01, session ubermega).

    The park registers once in the local park log (a server generation, so
    the arm is guarded like every park arm, #1185), re-arms before EVERY slice
    for at most one heartbeat TTL -- liveness follows the slices actually in
    flight, never the requested timeout -- and settles when the park returns,
    however it returns. A client or process that dies stops renewing, and the
    route reads overdue within one TTL. Bookkeeping only: every fault is
    swallowed and never touches the delivery.

    The local park-log entry it opened is closed too, by its own park id
    (r0b2 B2): an entry left open reads as a park still in flight. The
    park-log return applies only while that id is still the actor's current
    park, so an older forwarded park can never close a newer one.
    """

    def __init__(
        self, project_root: Path, route: dict, gen: int | None, epoch: str, park_id: str = ""
    ) -> None:
        self.root, self.route, self.gen, self.epoch = project_root, route, gen, epoch
        self.park_id = park_id

    @classmethod
    def start(cls, project_root: Path, park_key: str = "") -> _LocalParkLease:
        """``park_key``: the forwarded park's key -- the SAME id every slice
        registers on the hub, recorded as this edge's park id so the Stop duty
        can match the edge's park to the hub's (Argus at 2ff6d4cb5 B1)."""
        try:
            route = xaacp_resolve_caller_route(project_root) or {}
            sid = str(route.get("session_id") or "").strip()
            aid = str(route.get("actor_id") or "").strip()
            if not sid or not aid:
                return cls(project_root, {}, None, "")
            pid, gen, epoch = _xaacp_park_register(project_root, sid, aid, park_key=str(park_key or ""))
            lane = str(route.get("lane_id") or "").strip()
            kind = str(route.get("actor_kind") or "")
            route = {"session_id": sid, "actor_id": aid, "lane_id": lane, "actor_kind": kind}
            return cls(project_root, route, gen, epoch, park_id=str(pid or ""))
        except Exception:  # noqa: BLE001 -- bookkeeping never fails a park
            return cls(project_root, {}, None, "")

    def renew(self, remaining: float) -> None:
        if self.gen is None:
            return
        try:
            from .receive_lease_store import ReceiveLeaseStore as _RLS

            _RLS().arm(
                self.root,
                lease_seconds=min(XAACP_PARK_LEASE_TTL_SECONDS, max(0.0, float(remaining)) + 30.0),
                park_gen=self.gen,
                park_epoch=self.epoch,
                **self.route,
            )
        except Exception:  # noqa: BLE001
            pass

    def settle(self, out: dict | None) -> None:
        out = out if isinstance(out, dict) else {}
        status = str(out.get("status") or "error")
        if self.park_id:
            # Close exactly the entry this park opened; a newer park's entry
            # (a different last_park_id) is left alone by the record itself.
            _xaacp_park_record(
                self.root, self.route["session_id"], self.route["actor_id"], enter=False,
                return_kind=status, return_reason=str(out.get("reason") or status),
                elapsed_seconds=out.get("elapsed_seconds"), park_id=self.park_id,
            )
        if self.gen is None:
            return
        try:
            cursor = int(out["cursor"]) if out.get("cursor") is not None else None
        except (TypeError, ValueError):
            cursor = None
        try:
            from .receive_lease_store import ReceiveLeaseStore as _RLS

            _RLS().settle(
                self.root,
                session_id=self.route["session_id"],
                actor_id=self.route["actor_id"],
                lane_id=self.route["lane_id"],
                return_kind=status,
                cursor=cursor,
                park_gen=self.gen,
                park_epoch=self.epoch,
            )
        except Exception:  # noqa: BLE001
            pass


def _xaacp_remote_park(
    project_root: Path,
    authority,
    payload: dict,
    *,
    metadata: dict | None,
    after_cursor: int,
    timeout_seconds: float,
    clock=time.monotonic,
    sleep=None,
) -> dict:
    """A forwarded park, with THIS side's receive lease kept for its life
    (``_LocalParkLease``)."""
    # ONE identity for the whole forwarded park, shared by the hub's park log
    # (every slice sends it) and this edge's own park log.
    park_key = uuid4().hex
    lease = _LocalParkLease.start(project_root, park_key=park_key)
    out: dict = {}
    try:
        out = _xaacp_remote_park_slices(
            project_root, authority, payload, metadata=metadata, after_cursor=after_cursor,
            timeout_seconds=timeout_seconds, clock=clock, sleep=sleep, before_slice=lease.renew,
            park_key=park_key,
        )
        return out
    finally:
        lease.settle(out)


def _xaacp_remote_park_slices(
    project_root: Path,
    authority,
    payload: dict,
    *,
    metadata: dict | None,
    after_cursor: int,
    timeout_seconds: float,
    clock=time.monotonic,
    sleep=None,
    before_slice=None,
    park_key: str = "",
) -> dict:
    try:
        requested = _wait_requested_seconds(project_root, timeout_seconds)
        total, cancel = _wait_next_budget(project_root, requested)
    except (TypeError, ValueError):
        requested, total, cancel = 0.0, 0.0, None
    # The budget is _wait_next_budget's: up to xaacp.wait_next_max_seconds
    # while THIS request's liveness is observable, 300 s otherwise (r0b2
    # ddd6bdee-161 A). The park stays a SEQUENCE of slices, each one HTTP call
    # of at most XAACP_REMOTE_PARK_SLICE_SECONDS, and cancellation is checked
    # before every slice. NOT LOSSLESS: a slice already in flight when the
    # request is cancelled can still claim on the hub, and that delivery is
    # lost - at most one slice's worth, per cancellation.
    started = clock()
    deadline = started + total
    # #1104: `after_cursor` is DEPRECATED and ignored for delivery. It is never
    # forwarded as a position (an older gate build still uses it as a floor
    # and would skip undelivered entries); `cursor` is only the AUTHORITY's
    # last reported watermark, 0 until one arrives.
    del after_cursor
    cursor = 0
    failures = 0
    last: dict = {}
    # #1185: ONE identity for the whole forwarded park. The first slice takes
    # over as the actor's newest park; every later slice is a continuation, so
    # a slice boundary can never let this park supersede a NEWER one, and a
    # newer park supersedes this one at its next slice (or sooner: the hub
    # slice loop notices within a poll).
    # An IDENTITY only: ordering is the server's registration generation (#1185).
    park_key = str(park_key or "") or uuid4().hex
    slice_no = 0
    pacer = _WaitProgressPacer(total, clock)
    while True:
        if cancel is not None and cancel.is_set():
            # The request is gone: no further slice may claim for it. A
            # slice already in flight is bounded by the slice length.
            return {"ok": False, "status": "cancelled", "cursor": cursor,
                    **_wait_outcome(WAIT_REASON_CANCELLED, requested, total, clock() - started)}
        remaining = max(0.0, deadline - clock())
        slice_wait = min(remaining, XAACP_REMOTE_PARK_SLICE_SECONDS)
        if before_slice is not None:
            before_slice(remaining)  # the park is still in flight: say so
        sliced = dict(payload)
        sliced["timeout_seconds"] = slice_wait
        sliced["after_cursor"] = 0
        # Cross-surface compatibility: the remote bridge forwards metadata
        # but predates the explicit after_cursor argument. Pinned to 0 so
        # an authority on an older build scans from its own watermark.
        sliced["metadata"] = {
            **(metadata if isinstance(metadata, dict) else {}),
            "_wait_next_after_cursor": 0,
            "_wait_park_key": park_key,
            "_wait_park_continuation": slice_no > 0,
        }
        previous_timeout = getattr(authority, "_timeout", None)
        if previous_timeout is not None:
            setattr(authority, "_timeout", max(float(previous_timeout), slice_wait + 10.0))
        try:
            last = authority.dispatch(project_root, **sliced)
        finally:
            if previous_timeout is not None:
                setattr(authority, "_timeout", previous_timeout)
        status = str((last or {}).get("status") or "")
        if last.get("ok") is not False:
            # Only a slice the hub ANSWERED can have registered the park; a
            # transport-failed first slice is retried as a first slice.
            slice_no += 1
        if last.get("ok") is not False and status != "timeout":
            # The hub's outcome fields describe only its LAST slice; the
            # caller's park is the whole sequence.
            whole = _wait_outcome("", requested, total, clock() - started)
            return {**last, **{k: v for k, v in whole.items() if k != "reason" and k in last}}
        if last.get("ok") is False:
            if not _remote_park_transient(last):
                return last  # a refusal is an answer, never retried
            failures += 1
            if failures >= XAACP_REMOTE_PARK_MAX_TRANSPORT_FAILURES:
                return {**last, "cursor": cursor, "park_transport_failures": failures}
            # Back off before the next slice so a hub restart (a deploy's
            # promotion) is ridden out instead of burning every retry in a
            # second. Never past the deadline; a cancel wakes it at once.
            backoff = XAACP_REMOTE_PARK_TRANSPORT_BACKOFF[
                min(failures, len(XAACP_REMOTE_PARK_TRANSPORT_BACKOFF)) - 1
            ]
            backoff = min(backoff, max(0.0, deadline - clock()))
            if backoff > 0:
                if sleep is not None:
                    sleep(backoff)
                elif cancel is not None:
                    cancel.wait(backoff)
                else:
                    time.sleep(backoff)
        else:
            failures = 0
            # #1104: carry the AUTHORITY's cursor, never max(caller, gate).
            # The max kept a caller cursor (e.g. a send's stream_cursor,
            # which is the TARGET's position) above undelivered events, and
            # reported it back as if the park had reached it.
            try:
                if last.get("cursor") is not None:
                    cursor = int(last["cursor"])
            except (TypeError, ValueError):
                pass
        pacer.tick(clock() - started)  # MCP progress: one per slice, paced
        if clock() >= deadline:
            # transport_cut: the park reached its deadline while its slices
            # were still failing in transport -- not "nothing new".
            reason = WAIT_REASON_TRANSPORT_CUT if failures else _timeout_reason(requested, total)
            return {
                "ok": True,
                "status": "timeout",
                "cursor": cursor,
                **_wait_outcome(reason, requested, total, clock() - started),
                **(
                    {"durable_receive_cursor": last["durable_receive_cursor"]}
                    if isinstance(last, dict) and "durable_receive_cursor" in last
                    else {}
                ),
            }


def _xaacp_cross_project_send(
    project_root: Path,
    *,
    route: dict,
    actor_id: str,
    caller_session_id: str,
    target_session_id: str,
    target_project_id: str,
    target_actor_id: str,
    message_kind: str,
    body: str,
    correlation_id: str,
    reply_to_id: str,
    metadata: dict | None,
    wake: bool,
    ttl_seconds: float | None,
    subject: str = "",
    nickname_pin: "_NicknamePin | None" = None,
) -> dict:
    """ONE cross-project XAACP send (8d84 phase 3, r0b2 644959cc-d65).

    Sequence, as ruled: canonical source identity -> locate the target project
    -> require_cross_project_session (messaging permission at all three
    stages) -> resolve the target actor IN the target project/session -> mint
    the internal grant -> durable SOURCE receipt -> target mailbox write ->
    receipt marked delivered or failed. Every failure before the grant answers
    with the ONE non-enumerating target refusal and writes nothing; the true
    cause is audited in the SOURCE project only.

    A reply is not special-cased: it is a NEW message, so it runs this same
    sequence in its own direction (Q1), and the target store checks it is on
    its parent's endpoint pair.
    """
    from . import project_locator as _loc

    # #1100: validate BEFORE anything is written or hashed. An invalid send is
    # the caller's own input error -- it reveals nothing about the target, so
    # the ordinary `invalid` envelope is correct here, not the non-enumerating
    # unknown-target answer.
    invalid = _xaacp_send_preflight(
        session_id=target_session_id,
        sender_actor_id=actor_id,
        sender_actor_kind=str(route.get("actor_kind") or ""),
        target_actor_id=target_actor_id,
        lane_id=str(route.get("lane_id") or "").strip(),
        message_kind=message_kind,
        body=body,
        ttl_seconds=ttl_seconds,
    )
    if invalid:
        return invalid
    host_session_id = str(route.get("host_session_id") or "").strip()
    identity = _xaacp_project_identity(project_root)
    source_pid = identity["source_project_id"]

    def _refuse(stage: str, **why: object) -> dict:
        _audit_event(
            project_root,
            caller_session_id,
            action_kind="xaacp_cross_project_refused",
            target_entity=target_actor_id,
            payload={
                "stage": stage,
                "source_project_id": source_pid,
                "source_project_reason": identity["source_project_reason"],
                "target_project_id": target_project_id,
                "target_session_id": target_session_id,
                "target_actor_id": target_actor_id,
                "reply_to_id": reply_to_id,
                **{k: (str(v)[:500] if v is not None else "") for k, v in why.items()},
            },
            event_kind="stream_send",
        )
        return _xaacp_unknown_target(
            session_id=target_session_id,
            target_actor_id=target_actor_id,
            target_project_id=target_project_id,
        )

    if not source_pid:
        return _refuse("source_identity")
    located = _loc.locate_project(target_project_id)
    if not located:
        return _refuse("locate", locator_reason=located.reason)
    target_root = Path(str(located.root))
    # #1248 / r0b2-13 B4, B5: EVERY target-side step -- the authority check
    # (target membership/RBAC store), the recipient lookup (opening the target
    # comms store can initialise its schema) and the mailbox write -- runs
    # inside ONE guard on the TARGET root. The caller's own exemption never
    # covers a second project. A target mid-switch is refused here like every
    # other pre-grant failure: non-enumerating to the caller, the true cause
    # audited in the source.
    from contextlib import ExitStack

    from .branch_transition_barrier import xaacp_root_guard

    target_guard = ExitStack()
    try:
        target_guard.enter_context(xaacp_root_guard(target_root))
    except RuntimeError as exc:
        return _refuse("target_transition", reason=str(exc))
    with target_guard:
        return _xaacp_cross_project_send_guarded(
            project_root,
            target_root=target_root,
            route=route,
            actor_id=actor_id,
            caller_session_id=caller_session_id,
            target_session_id=target_session_id,
            target_project_id=target_project_id,
            target_actor_id=target_actor_id,
            message_kind=message_kind,
            body=body,
            correlation_id=correlation_id,
            reply_to_id=reply_to_id,
            metadata=metadata,
            wake=wake,
            ttl_seconds=ttl_seconds,
            subject=subject,
            host_session_id=host_session_id,
            source_pid=source_pid,
            refuse=_refuse,
            nickname_pin=nickname_pin,
        )


def _xaacp_cross_project_send_guarded(
    project_root: Path,
    *,
    target_root: Path,
    route: dict,
    actor_id: str,
    caller_session_id: str,
    target_session_id: str,
    target_project_id: str,
    target_actor_id: str,
    message_kind: str,
    body: str,
    correlation_id: str,
    reply_to_id: str,
    metadata: dict | None,
    wake: bool,
    ttl_seconds: float | None,
    subject: str,
    host_session_id: str,
    source_pid: str,
    refuse,
    nickname_pin: "_NicknamePin | None" = None,
) -> dict:
    """The TARGET-side half of ``_xaacp_cross_project_send``: authority,
    recipient resolution, source receipt and target write. The caller holds
    the target-root guard for the whole of it."""
    from . import project_authority as _pa
    from .permission_catalog import PERM_XAACP_MESSAGE_SESSION as _MSG

    _refuse = refuse
    decision = _pa.require_cross_project_session(
        project_root,
        target_root,
        target_session_id,
        host_session_id=host_session_id,
        operation="xaacp_cross_project_send",
        source_permission=_MSG,
        target_project_permission=_MSG,
        target_session_permission=_MSG,
    )
    if not decision.ok:
        return _refuse(
            "authority",
            blocked_by=decision.get("blocked_by"),
            authority_stage=decision.get("stage"),
            reason=decision.get("reason"),
        )
    resolution = xaacp_resolve_send_target(
        target_root,
        session_id=target_session_id,
        target_actor_id=target_actor_id,
    )
    if not resolution.get("ok"):
        return _refuse("target_actor", reason=resolution.get("reason"))
    canonical_target = str(resolution["route"].get("actor_id") or "").strip()
    # A worker target's row is on its lane; otherwise a worker sender's own lane.
    message_lane = str(resolution["route"].get("lane_id") or route.get("lane_id") or "").strip()
    grant = _mint_cross_project_grant(
        source_project_id=source_pid,
        target_project_id=target_project_id,
        target_root=str(target_root),
        target_session_id=target_session_id,
        host_session_id=host_session_id,
        decision_reason=str(decision.get("reason") or ""),
    )
    # A NICKNAME SEND is revalidated here, BEFORE the source receipt: an abort
    # now leaves no trace in either store. The send rail checks AGAIN at the
    # target write; an abort THERE comes after the receipt exists, so that
    # receipt is settled failed with the abort reason (delivery_reason) and no
    # target message exists -- truthful, not serialized (Argus, 66591054c).
    aborted = _xaacp_nickname_pin_refusal(nickname_pin, scope_root=target_root, roots=(project_root, target_root))
    if aborted is not None:
        return aborted
    message_id = str(uuid4())[:12]
    effect = _xaacp_effect_digest(
        message_kind=message_kind,
        body=body,
        reply_to_id=reply_to_id,
        metadata=metadata,
        wake=wake,
        ttl_seconds=ttl_seconds,
    )
    # DURABLE SOURCE TRUTH FIRST (r0b2 D5): the sender's store records what it
    # is sending before the target store is touched, so a success can never
    # exist only in the target while the source cannot know what it sent.
    _xaacp_write_receipt(
        project_root,
        message_id=message_id,
        source_session_id=caller_session_id,
        sender_actor_id=actor_id,
        source_project_id=source_pid,
        target_project_id=target_project_id,
        target_session_id=target_session_id,
        target_actor_id=canonical_target,
        lane_id=message_lane,
        message_kind=message_kind,
        body=body,
        correlation_id=correlation_id,
        reply_to_id=reply_to_id,
        metadata=metadata,
        effect_digest=effect,
        wake=wake,
    )
    try:
        result = xaacp_send(
            target_root,
            target_route_state=str(resolution.get("route_state") or "live"),
            session_id=target_session_id,
            source_session_id=caller_session_id,
            source_project_id=source_pid,
            target_project_id=target_project_id,
            sender_actor_id=actor_id,
            sender_actor_kind=str(route.get("actor_kind") or ""),
            target_actor_id=canonical_target,
            lane_id=message_lane,
            message_kind=message_kind,
            body=body,
            correlation_id=correlation_id,
            reply_to_id=reply_to_id,
            metadata=metadata,
            wake=wake,
            ttl_seconds=ttl_seconds,
            message_id=message_id,
            cross_project_grant=grant,
            effect_digest=effect,
            subject=subject,
            nickname_pin=nickname_pin,
        )
    except Exception as exc:  # noqa: BLE001 -- the receipt must learn the outcome
        _xaacp_settle_receipt(project_root, message_id, delivered=False, correlation="", reason="delivery_error")
        logger.exception("cross-project XAACP delivery failed for %s", message_id)
        return {"ok": False, "status": "error", "error": f"delivery failed: {type(exc).__name__}"}
    delivered = bool(result.get("ok"))
    if str(result.get("status") or "") != "conflict":
        _xaacp_settle_receipt(
            project_root,
            message_id,
            delivered=delivered,
            correlation=str(result.get("correlation_id") or ""),
            reason="" if delivered else str(result.get("reason") or result.get("status") or ""),
        )
    # A CONFLICT proves neither delivery nor its absence (r0b2 439ca4c7-367):
    # the receipt stays pending_delivery and reconciliation decides by id,
    # endpoints and effect digest.
    _audit_event(
        project_root,
        caller_session_id,
        action_kind="xaacp_cross_project_send" if delivered else "xaacp_cross_project_refused",
        target_entity=canonical_target,
        payload={
            "stage": "delivered" if delivered else "target_write",
            "message_id": message_id,
            "source_project_id": source_pid,
            "source_session_id": caller_session_id,
            "target_project_id": target_project_id,
            "target_session_id": target_session_id,
            "target_actor_id": canonical_target,
            "reply_to_id": reply_to_id,
            "target_status": str(result.get("status") or ""),
            "target_reason": "" if delivered else str(result.get("reason") or ""),
        },
        event_kind="stream_send",
    )
    if delivered:
        return {**result, "target_project_id": target_project_id}
    if str(result.get("status") or "") == "aborted":
        # A late nickname abort: the sender's own receipt exists and is
        # settled failed -- say so, naming only the sender's own message id.
        return {**result, "message_id": message_id, "source_receipt": XAACP_UNDELIVERED}
    return result


def _xaacp_send_preflight(
    *,
    session_id: str,
    sender_actor_id: str,
    sender_actor_kind: str,
    target_actor_id: str,
    lane_id: str,
    message_kind: str,
    body: str,
    ttl_seconds: float | None,
) -> dict | None:
    """ONE input check for a send, before anything is written (#1100).

    xaacp_send runs it first; the cross-project send runs it before identity,
    authority, the receipt or the effect digest -- so an invalid attempt gets
    the ordinary `invalid` envelope and leaves nothing in either store (the
    receipt used to be written first, then settled failed). Returns the
    refusal, or None when the input is well-formed. Checks: the required
    fields (lane_id only for a kind not positively known to be laneless, per
    #732) and a finite, non-negative TTL when one is given.
    """
    required = {
        "session_id": session_id,
        "sender_actor_id": sender_actor_id,
        "target_actor_id": target_actor_id,
        "message_kind": message_kind,
        "body": body,
    }
    if str(sender_actor_kind or "").strip().lower() not in _XAACP_LANELESS_KINDS:
        required["lane_id"] = lane_id
    invalid = _xaacp_required(**required)
    if invalid:
        return invalid
    if ttl_seconds is not None:
        try:
            ttl = float(ttl_seconds)
        except (TypeError, ValueError):
            ttl = float("nan")
        if ttl < 0 or ttl in (float("inf"), float("-inf")) or ttl != ttl:
            return {
                "ok": False,
                "status": "invalid",
                "error": "ttl_seconds must be a finite non-negative number",
            }
    return None


def _xaacp_effect_digest(
    *,
    message_kind: str,
    body: str,
    reply_to_id: str,
    metadata: dict | None,
    wake: bool,
    ttl_seconds: float | None,
) -> str:
    """The canonical identity of a cross-project message's EFFECT (r0b2
    439ca4c7-367): everything the caller controls that changes what the
    message IS or how its lifecycle ends. TTL is normalized as the requested
    duration, never an absolute expiry, so two stores' clocks cannot make the
    same effect look different. Correlation is deliberately absent: a valid
    reply adopts its parent's thread at the target after admission. Endpoints
    are compared separately. Origin / causal_ref are fixed by the
    cross-project dispatcher, not accepted from the caller, so they are out.
    """
    import hashlib

    ttl = None if ttl_seconds is None else float(ttl_seconds)
    canonical = json.dumps(
        {
            "message_kind": str(message_kind or ""),
            "body": str(body or ""),
            "reply_to_id": str(reply_to_id or ""),
            "metadata": dict(metadata or {}),
            "wake": bool(wake),
            "ttl_seconds": ttl,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _xaacp_write_receipt(
    project_root: Path,
    *,
    message_id: str,
    source_session_id: str,
    sender_actor_id: str,
    source_project_id: str,
    target_project_id: str,
    target_session_id: str,
    target_actor_id: str,
    lane_id: str,
    message_kind: str,
    body: str,
    correlation_id: str,
    reply_to_id: str,
    metadata: dict | None,
    effect_digest: str = "",
    wake: bool = False,
) -> None:
    """The SOURCE-side receipt row (_XAACP_OUT_DIRECTION), pending delivery."""
    now = time.time()
    correlation = str(correlation_id or "").strip() or message_id
    with _connect(project_root) as conn:
        conn.execute(
            "INSERT INTO messages (id, lane_id, session_id, direction, category, content, "
            "status, created_at, protocol, message_kind, sender_actor_id, target_actor_id, "
            "correlation_id, reply_to_id, metadata_json, thread_id, source_session_id, "
            "source_project_id, target_project_id, delivery, effect_digest, wake_requested) "
            "VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, "
            "'pending_delivery', ?, ?)",
            (
                message_id,
                lane_id,
                target_session_id,
                _XAACP_OUT_DIRECTION,
                message_kind,
                str(body),
                now,
                _XAACP_PROTOCOL,
                message_kind,
                sender_actor_id,
                target_actor_id,
                correlation,
                str(reply_to_id or ""),
                json.dumps(dict(metadata or {}), sort_keys=True, default=str),
                correlation,
                source_session_id,
                source_project_id,
                target_project_id,
                str(effect_digest or ""),
                1 if wake else 0,
            ),
        )
        conn.commit()


#: The lifecycle state of a receipt whose message never reached its target.
#: NOT a decision (nobody decided anything) and NOT outstanding: a sender
#: waiting on it is told it was undelivered, and it cannot be canceled into a
#: target that never held it (r0b2 a89699c0-52d).
XAACP_UNDELIVERED = "undelivered"


def _xaacp_settle_receipt(
    project_root: Path, message_id: str, *, delivered: bool, correlation: str, reason: str = ""
) -> None:
    """Record what became of a cross-project send on the SENDER's receipt.

    delivered -> unconditional: the target row exists, which is the truth
      whatever an earlier reconciliation guessed.
    failed    -> only from `pending_delivery`, and it ends the lifecycle
      (status 'undelivered'). The CAS matters: a reconciliation that saw no
      target row must never overwrite a delivery the live send settled after
      it looked. ``reason`` (why it failed) lands in delivery_reason.
    """
    with _connect(project_root) as conn:
        if delivered:
            # ONE TRUTH PER ROW (r0b2 e512402b-ab1): if an earlier verdict had
            # written 'undelivered', a delivery proven now replaces it -- the
            # receipt is never delivered AND undelivered at once. (With the
            # target-side void claim this should be unreachable; it is kept
            # as an invariant, not as a path anyone relies on.)
            conn.execute(
                # ...and a delivered receipt carries no failure reason.
                "UPDATE messages SET delivery='delivered', delivery_reason='', "
                "correlation_id=COALESCE(NULLIF(?, ''), correlation_id), "
                "thread_id=COALESCE(NULLIF(?, ''), thread_id), "
                "answered_at=CASE WHEN status=? THEN NULL ELSE answered_at END, "
                "decision_status=CASE WHEN decision_status=? THEN '' ELSE decision_status END, "
                "status=CASE WHEN status=? THEN 'pending' ELSE status END "
                "WHERE id=? AND direction=?",
                (correlation, correlation, XAACP_UNDELIVERED, XAACP_UNDELIVERED, XAACP_UNDELIVERED,
                 message_id, _XAACP_OUT_DIRECTION),
            )
        else:
            conn.execute(
                "UPDATE messages SET delivery='failed', status=?, decision_status=?, "
                "answered_at=COALESCE(answered_at, ?), delivery_reason=? "
                "WHERE id=? AND direction=? AND delivery='pending_delivery'",
                (XAACP_UNDELIVERED, XAACP_UNDELIVERED, time.time(), str(reason or "")[:200], message_id,
                 _XAACP_OUT_DIRECTION),
            )
        conn.commit()


def _xaacp_reconcile_receipt(project_root: Path, receipt: sqlite3.Row) -> str:
    """Settle ONE receipt stuck at `pending_delivery` -- by the SAME id, never
    by replay (r0b2 a89699c0-52d, blocker A).

    The send is receipt commit -> target write -> receipt settle; a crash in
    either gap leaves this state. Locate the target by the receipt's canonical
    project id and look for the SAME message id there:
      * exact row, every pinned fact equal -> delivered;
      * definitively absent               -> failed (undelivered);
      * target unreachable                -> left pending (unknown is not absent);
      * a row with other facts            -> left pending, audited (ambiguous).
    A receipt younger than the grace may be a send still in flight and is
    never judged. Returns what it concluded, for audit and tests.
    """
    from . import project_locator as _loc
    from .branch_transition_barrier import xaacp_root_guard

    if str(receipt["delivery"] or "") != "pending_delivery":
        return "settled"
    if time.time() - float(receipt["created_at"] or 0) < _XAACP_PENDING_DELIVERY_GRACE_SECONDS:
        return "in_flight"
    located = _loc.locate_project(str(receipt["target_project_id"] or ""))
    if not located:
        return "unreachable"
    message_id = str(receipt["id"])
    # THE ARBITER IS THE TARGET'S PRIMARY KEY, NOT A CLOCK (r0b2 e512402b-ab1).
    # A grace period cannot tell a crashed writer from a slow one. So before
    # declaring the send failed, CLAIM the id at the target: insert a void
    # marker under it. That insert and the original writer's mailbox insert
    # compete for the same primary key -- exactly one wins, atomically:
    #   void wins   -> the send is definitively undelivered, and a writer that
    #                  resumes later collides and fails (xaacp_send refuses);
    #   writer won  -> the void insert collides; verify the row it wrote.
    # The void row (direction='xaacp_void') is never mail: every mailbox query
    # filters direction='xaacp', and nothing appends stream events for it.
    with xaacp_root_guard(located.root), _connect(Path(str(located.root))) as tconn:
        try:
            tconn.execute(
                "INSERT INTO messages (id, lane_id, session_id, direction, category, content, "
                "status, created_at, sender_actor_id, target_actor_id, source_session_id, "
                "source_project_id, target_project_id) "
                "VALUES (?, ?, ?, ?, '', '', 'void', ?, ?, ?, ?, ?, ?)",
                (
                    message_id, str(receipt["lane_id"] or ""), str(receipt["session_id"] or ""),
                    _XAACP_VOID_DIRECTION, time.time(), str(receipt["sender_actor_id"] or ""),
                    str(receipt["target_actor_id"] or ""), str(receipt["source_session_id"] or ""),
                    str(receipt["source_project_id"] or ""), str(receipt["target_project_id"] or ""),
                ),
            )
            tconn.commit()
            voided = True
        except sqlite3.IntegrityError:
            tconn.rollback()
            voided = False
        row = None if voided else tconn.execute(
            "SELECT * FROM messages WHERE id=?", (message_id,)
        ).fetchone()
    if voided or (row is not None and str(row["direction"]) == _XAACP_VOID_DIRECTION):
        _xaacp_settle_receipt(project_root, message_id, delivered=False, correlation="")
        return "failed"
    if row is None:
        return "ambiguous"
    # EXACT PINNED FACTS: the endpoints AND the full caller-controlled effect,
    # including wake and TTL via the effect digest (r0b2 439ca4c7-367).
    # Correlation is deliberately excluded -- a valid reply adopts its parent's
    # thread at the target after admission. And ONLY a mailbox row is proof:
    # a same-id row in any other direction is a conflict (the void marker was
    # handled above as the one explicit negative).
    pinned = (
        "session_id", "source_session_id", "sender_actor_id", "target_actor_id",
        "lane_id", "source_project_id", "target_project_id",
        "message_kind", "category", "content", "reply_to_id", "metadata_json",
        "effect_digest",
    )
    mismatched = [k for k in pinned if str(row[k] or "") != str(receipt[k] or "")]
    if str(row["direction"]) != "xaacp":
        mismatched.insert(0, f"direction={row['direction']}")
    if mismatched:
        _audit_event(
            project_root,
            str(receipt["source_session_id"] or ""),
            action_kind="xaacp_receipt_ambiguous",
            target_entity=str(receipt["target_actor_id"] or ""),
            payload={"message_id": message_id, "mismatched": mismatched,
                     "target_project_id": str(receipt["target_project_id"] or "")},
            event_kind="stream_send",
        )
        return "ambiguous"
    _xaacp_settle_receipt(
        project_root, message_id, delivered=True,
        correlation=str(row["correlation_id"] or row["thread_id"] or ""),
    )
    return "delivered"


_XAACP_LAST_RECONCILE: dict[str, float] = {}


def xaacp_reconcile_outbound(project_root: Path, *, message_id: str = "", force: bool = False, limit: int = 50) -> None:
    """SOURCE-side recovery for cross-project messages this store sent (r0b2
    a89699c0-52d, blocker B). Bounded, throttled, never raises.

    For each OUTSTANDING receipt here -- still pending delivery, or delivered
    and not yet decided -- the target project is located by its canonical id
    and its canonical projection drain is asked to discharge whatever it owes
    (decisions, acks, expiry, cancels). Pending deliveries are reconciled by
    id. So the sender's own activity converges the lifecycle, even if the
    target project is never called again. Not a second rail: the drain it
    invokes is the target's own, and the receipts it reads are this store's.
    """
    from . import project_binding_resolver as _pbr
    from . import project_locator as _loc

    try:
        key = _pbr.norm_root(project_root)
        now = time.time()
        if not force and not message_id:
            last = _XAACP_LAST_RECONCILE.get(key, 0.0)
            if now - last < _XAACP_RECONCILE_MIN_INTERVAL_SECONDS:
                return
            _XAACP_LAST_RECONCILE[key] = now
        sql = (
            "SELECT * FROM messages WHERE direction=? AND ("
            "delivery='pending_delivery' OR (delivery='delivered' "
            "AND COALESCE(decision_status, '') IN ('', 'pending')))"
        )
        params: list[object] = [_XAACP_OUT_DIRECTION]
        if message_id:
            sql += " AND id=?"
            params.append(message_id)
        sql += " ORDER BY created_at LIMIT ?"
        params.append(int(limit))
        with _connect(project_root) as conn:
            receipts = conn.execute(sql, params).fetchall()
        drained: set[str] = set()
        for rec in receipts:
            if str(rec["delivery"] or "") == "pending_delivery":
                _xaacp_reconcile_receipt(project_root, rec)
            target_pid = str(rec["target_project_id"] or "")
            if not target_pid or target_pid in drained:
                continue
            drained.add(target_pid)
            located = _loc.locate_project(target_pid)
            if located:
                from .branch_transition_barrier import xaacp_root_guard

                try:
                    with xaacp_root_guard(located.root):
                        xaacp_drain_projections(Path(str(located.root)))
                except RuntimeError:
                    # That project is mid-switch: drained on a later round.
                    logger.info("XAACP drain of %s deferred: branch transition", target_pid)
    except Exception:  # noqa: BLE001 -- recovery must never break the caller
        logger.exception("XAACP source-side reconciliation failed")


def _xaacp_is_cross_project(row: sqlite3.Row) -> bool:
    keys = set(row.keys())
    if "source_project_id" not in keys or "target_project_id" not in keys:
        return False
    src = str(row["source_project_id"] or "").strip()
    tgt = str(row["target_project_id"] or "").strip()
    return bool(src) and bool(tgt) and src != tgt


def _xaacp_enqueue_projection(
    conn: sqlite3.Connection, row: sqlite3.Row, *, kind: str, state: str, body: str, actor_id: str, now: float
) -> None:
    """Record, IN THE CALLER'S TRANSACTION, that this decision / ack / expiry
    owes the sender's receipt in another project. Idempotent per (message,
    kind): a decision is terminal and an ack fires once."""
    conn.execute(
        "INSERT OR IGNORE INTO xaacp_projection_outbox "
        "(message_id, kind, source_project_id, state, body, actor_id, at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (str(row["id"]), kind, str(row["source_project_id"]), state, str(body or ""), actor_id, now),
    )


def xaacp_drain_projections(project_root: Path, *, limit: int = 50) -> int:
    """Discharge pending cross-project projections owed by THIS store.

    For each obligation: locate the sender's project by its canonical id (the
    one locator), apply the state to the sender's receipt there, append the
    sender's outcome event there, then mark the obligation done. Idempotent:
    a receipt already in that state is left alone and gets no second event.
    A failure leaves the obligation pending with the reason recorded, to be
    retried by the next drain. Returns how many were discharged. Never raises.
    """
    from . import project_locator as _loc
    from . import xaacp_stream
    from .branch_transition_barrier import xaacp_root_guard

    try:
        with _connect(project_root) as conn:
            pending = conn.execute(
                "SELECT * FROM xaacp_projection_outbox WHERE status='pending' ORDER BY id LIMIT ?",
                (int(limit),),
            ).fetchall()
    except Exception:  # noqa: BLE001
        logger.exception("XAACP projection outbox unreadable")
        return 0
    done = 0
    for ob in pending:
        error = ""
        try:
            located = _loc.locate_project(str(ob["source_project_id"]))
            if not located:
                error = f"source project not located: {located.reason}"
            else:
                with xaacp_root_guard(located.root), _connect(Path(str(located.root))) as src:
                    rec = src.execute(
                        "SELECT * FROM messages WHERE id=? AND direction=?",
                        (str(ob["message_id"]), _XAACP_OUT_DIRECTION),
                    ).fetchone()
                    if rec is None:
                        error = "no source receipt for this message"
                    else:
                        state, at = str(ob["state"]), float(ob["at"])
                        if ob["kind"] == "ack":
                            changed = src.execute(
                                "UPDATE messages SET acked_at=?, acked_by=?, ack_body=? "
                                "WHERE id=? AND direction=? AND acked_at IS NULL",
                                (at, str(ob["actor_id"]), str(ob["body"]), str(ob["message_id"]), _XAACP_OUT_DIRECTION),
                            ).rowcount
                        else:
                            changed = src.execute(
                                "UPDATE messages SET status=?, decision_status=?, response=?, "
                                "answered_at=COALESCE(answered_at, ?) "
                                "WHERE id=? AND direction=? AND COALESCE(decision_status, '') IN ('', 'pending')",
                                (state, state, str(ob["body"]), at, str(ob["message_id"]), _XAACP_OUT_DIRECTION),
                            ).rowcount
                        # A CANCEL is the sender's own act, recorded on its
                        # receipt but never announced back to it as news
                        # (_xaacp_outcome_state treats canceled the same way).
                        if changed and ob["kind"] != "cancel":
                            xaacp_stream.append(
                                src,
                                session_id=str(rec["source_session_id"] or rec["session_id"] or ""),
                                reader_actor_id=str(rec["sender_actor_id"] or ""),
                                message_id=str(ob["message_id"]),
                                kind=xaacp_stream.EVENT_OUTCOME,
                                lane_id=str(rec["lane_id"] or ""),
                                state=state,
                                now=at,
                            )
                        src.commit()
        except Exception as exc:  # noqa: BLE001 -- kept pending, retried later
            error = f"{type(exc).__name__}: {exc}"
        try:
            with _connect(project_root) as conn:
                if error:
                    conn.execute(
                        "UPDATE xaacp_projection_outbox SET attempts=attempts+1, last_error=? WHERE id=?",
                        (error[:500], int(ob["id"])),
                    )
                else:
                    conn.execute(
                        "UPDATE xaacp_projection_outbox SET status='done', attempts=attempts+1, "
                        "last_error='' WHERE id=?",
                        (int(ob["id"]),),
                    )
                    done += 1
                conn.commit()
        except Exception:  # noqa: BLE001
            logger.exception("XAACP projection outbox update failed")
    return done


def xaacp_dispatch(
    project_root: Path,
    *,
    mode: str,
    session_id: str = "",
    target_actor_id: str = "",
    message_kind: str = "",
    body: str = "",
    message_id: str = "",
    correlation_id: str = "",
    reply_to_id: str = "",
    decision: str = "",
    timeout_seconds: float | None = None,
    after_cursor: int = 0,
    unread_only: bool = True,
    mark_read: bool = False,
    limit: int = 50,
    pending_only: bool = False,
    wake: bool = False,
    metadata: dict | None = None,
    ttl_seconds: float | None = None,
    confirm_token: str = "",
    reason: str = "",
    target_project_id: str = "",
    subject: str = "",
    offset: int = 0,
    receipt: str = "",
    page_token: str = "",
    nickname: str = "",
    page_chars: int = 0,
    page_layout: str = "",
) -> dict:
    if timeout_seconds is None and str(mode or "").strip().lower() != "wait_next":
        # Only wait_next gives an OMITTED timeout a meaning (the host default);
        # every other mode keeps the historical 0.0 on both hops.
        timeout_seconds = 0.0
    # #1235: refused BEFORE any authority is chosen -- an edge never forwards it.
    refused = _caller_stream_op_refusal(metadata)
    if refused is not None:
        return refused
    if str(mode or "").strip().lower() == "xaacp_send":
        refused = _operator_metadata_refused(project_root, session_id, metadata)
        if refused is not None:
            return refused
    authority = xaacp_authority_for(project_root)
    # 8d84 phase 3 (r0b2 Q3): target_project_id travels in the payload to BOTH
    # destinations -- the local dispatcher, and a forwarding authority, whose
    # bridge carries it to the gate's own ai_msg (RemoteMcpXaacpAuthority).
    # It must never be dropped on either hop: a dropped target would deliver a
    # cross-project send as a same-project one.
    payload = {
        "mode": mode,
        "session_id": session_id,
        "target_actor_id": target_actor_id,
        "message_kind": message_kind,
        "body": body,
        "message_id": message_id,
        "correlation_id": correlation_id,
        "reply_to_id": reply_to_id,
        "decision": decision,
        "timeout_seconds": timeout_seconds,
        "after_cursor": after_cursor,
        "unread_only": unread_only,
        "mark_read": mark_read,
        "limit": limit,
        "pending_only": pending_only,
        "wake": wake,
        "metadata": metadata,
        "ttl_seconds": ttl_seconds,
        "confirm_token": confirm_token,
        "reason": reason,
        "target_project_id": target_project_id,
        "subject": subject,
        "offset": offset,
        "receipt": receipt,
        "page_token": page_token,
    }
    if str(mode or "").strip().lower() == "xaacp_nickname":
        # Only the nickname mode carries it (empty = clear), so every other
        # mode's payload is byte-identical to before.
        payload["nickname"] = str(nickname or "")
    if str(mode or "").strip().lower() == "xaacp_read":
        # #1318 I14/I15: only the read carries its page size and layout, so
        # every other mode's payload is byte-identical to before.
        payload["page_chars"] = max(0, int(page_chars or 0))
        payload["page_layout"] = str(page_layout or "")
    if authority is not None:
        if str(mode or "").strip().lower() == "wait_next":
            floored, floor_fields = _wait_floor(project_root, timeout_seconds)
            return _with_floor(_xaacp_remote_park(
                project_root,
                authority,
                payload,
                metadata=metadata,
                after_cursor=after_cursor,
                timeout_seconds=floored,
            ), floor_fields)
        out = authority.dispatch(project_root, **payload)
        if (
            str(mode or "").strip().lower() == "xaacp_attach"
            and isinstance(out, dict)
            and out.get("ok")
            and out.get("status") in {"attached", "not_applicable"}
        ):
            # #1095 step 4: an explicit attach by the same identity settles any
            # owed lifecycle attach (transport outbox), never the other way round.
            try:
                from . import xaacp_attach_outbox as _outbox
                from .mcp_server_runtime_helpers import current_calling_agent_id

                _outbox.settle(
                    project_root,
                    host_session_id=_xaacp_current_host_session_id(),
                    host_agent_id=str(current_calling_agent_id() or "").strip(),
                )
            except Exception:  # noqa: BLE001
                pass
        return out
    return _xaacp_dispatch_local(project_root, **payload)


def _xaacp_wake_caller_binding(project_root: Path, *, route: dict, actor_id: str, session_id: str, mode: str):
    """(binding, principal, None) for the CALLER's own wake binding fields, derived
    exactly as wake_enroll derives them, or (None, None, refusal). Nothing comes
    from arguments: the actor is the caller's derived attached actor, the
    principal the GATE-RESOLVED authenticated one, the host session the caller's."""
    import hashlib

    if str(route.get("actor_kind") or "") == "worker":
        return None, None, {"ok": False, "status": "forbidden", "error": f"{mode} is for an attached chat actor, not a lane worker"}
    try:
        from .mcp_server_runtime_helpers import current_gate_principal

        principal = current_gate_principal()
    except Exception:  # noqa: BLE001 - no principal is a refusal, never a guess
        principal = None
    user_id = str((principal or {}).get("user_id") or "").strip()
    org_id = str((principal or {}).get("tenant_id") or "").strip()
    if not principal or not principal.get("authenticated") or not user_id or not org_id:
        return None, None, {
            "ok": False,
            "status": "unavailable",
            "error": f"{mode} needs an authenticated gate principal (MCP Events wakes ChatGPT Work chats)",
        }
    host_session_id = str(route.get("host_session_id") or "").strip()
    if not host_session_id:
        return None, None, {"ok": False, "status": "unavailable", "error": "the caller has no host session to bind"}
    project_id = str(_xaacp_project_identity(project_root).get("target_project_id") or "").strip()
    if not project_id:
        return None, None, {"ok": False, "status": "unavailable", "error": "the project's canonical identity is unresolved"}
    from . import mcp_events_store as _wake

    binding = _wake.Binding(
        principal_id=user_id,
        org_id=org_id,
        project_id=project_id,
        session_id=session_id,
        recipient_actor_id=actor_id,
        host_session_digest=hashlib.sha256(host_session_id.encode("utf-8")).hexdigest(),
    )
    return binding, principal, None


def _xaacp_wake_enroll(project_root: Path, *, route: dict, actor_id: str, session_id: str) -> dict:
    """#1226 Lane 1: the caller's durable, opaque MCP Events wake binding.

    Reached only past the session floor and the attached-actor check, so the actor is
    the caller's DERIVED, exact, attached XAACP actor in its own bound session. The
    principal is the GATE-RESOLVED one: wake is a ChatGPT Work feature, so off the
    gate there is nothing to bind. Nothing here comes from arguments, and holding the
    returned id grants nothing (every events/* use re-resolves it for its principal).
    """
    binding, principal, refusal = _xaacp_wake_caller_binding(
        project_root, route=route, actor_id=actor_id, session_id=session_id, mode="wake_enroll",
    )
    if refusal is not None:
        return refusal
    # Operator decision B + r0b2 B5: the wake's tickets are bound to the
    # AUTHENTICATED OAuth client enrolling it (never an argument). A principal with
    # no client (a directly minted or legacy bearer token) gets NO binding, so it
    # can never mint a user-wide ticket.
    client_id = str(principal.get("client_id") or "").strip()
    if not client_id:
        return {
            "ok": False,
            "status": "wake_enroll_requires_client",
            "error": "wake_enroll needs an authenticated OAuth client (the ticket is bound to it); "
                     "this token carries none",
        }
    from . import mcp_events_store as _wake

    with _connect(project_root) as conn:
        binding_id = _wake.bind_wake(conn, binding, now=time.time(), client_id=client_id)
    return {
        "ok": True,
        "status": "enrolled",
        "binding_id": binding_id,
        "event_name": "xaacp.inbox.changed",
        "session_id": session_id,
    }


#: Q1, operator decision: "no identity = refuse and the agent may deactivate or
#: pause the wake". mode -> (action, resulting status).
_XAACP_WAKE_CONTROL = {
    "wake_pause": ("pause", "paused"),
    "wake_unpause": ("unpause", "active"),
    "wake_deactivate": ("deactivate", "deactivated"),
}


def _xaacp_wake_control(project_root: Path, *, route: dict, actor_id: str, session_id: str, mode: str) -> dict:
    """Pause, unpause or deactivate the CALLER's OWN wake binding.

    The binding is found from the caller's own derived fields (principal, org,
    project, session, actor, host-session digest) -- there is no binding_id
    argument, so another user or another chat can only ever reach its own (and,
    without one, gets not_found). pause: no wake is enqueued or delivered until
    unpause; deactivate: the binding is revoked, terminal until a fresh
    wake_enroll. Every control is written as a wake_binding_control event; the
    reply says audit=recorded, or audit=unrecorded with a typed reason."""
    action, status = _XAACP_WAKE_CONTROL[mode]
    binding, principal, refusal = _xaacp_wake_caller_binding(
        project_root, route=route, actor_id=actor_id, session_id=session_id, mode=mode,
    )
    if refusal is not None:
        return refusal
    from . import mcp_events_store as _wake

    now = time.time()
    with _connect(project_root) as conn:
        binding_id = _wake.own_active_binding(conn, binding)
        if binding_id is None:
            return {"ok": False, "status": "not_found", "error": "this chat has no active wake binding"}
        if action == "deactivate":
            _wake.revoke_binding(conn, binding_id, now=now)
        else:
            _wake.set_wake_state(conn, binding_id, state=_wake.WAKE_PAUSED if action == "pause" else _wake.WAKE_ACTIVE, now=now)
    payload = {
        "action": action,
        "binding_id": binding_id,
        "actor_id": actor_id,
        "session_id": session_id,
        "user_id": binding.principal_id,
        "client_id": str(principal.get("client_id") or ""),
    }
    try:
        from .execution_index_store import ExecutionIndexStore

        ExecutionIndexStore().record_event(
            project_root, event_kind="wake_binding_control", source_kind="xaacp_wake_control",
            session_id=session_id, capability_name="ai_msg", action_kind=action, status=status,
            user_id=binding.principal_id or None, payload=payload,
        )
        audit = {"audit": "recorded"}
    except Exception as exc:  # noqa: BLE001 - explicit, never reported as recorded
        logger.exception("wake %s audit UNRECORDED: the audit store write failed", action)
        audit = {"audit": "unrecorded", "audit_reason": f"audit_store_error:{type(exc).__name__}"}
    return {"ok": True, "status": status, "binding_id": binding_id, "session_id": session_id, **audit}


def _xaacp_dispatch_local(
    project_root: Path,
    *,
    mode: str,
    session_id: str = "",
    target_actor_id: str = "",
    message_kind: str = "",
    body: str = "",
    message_id: str = "",
    correlation_id: str = "",
    reply_to_id: str = "",
    decision: str = "",
    timeout_seconds: float | None = None,
    after_cursor: int = 0,
    unread_only: bool = True,
    mark_read: bool = False,
    limit: int = 50,
    pending_only: bool = False,
    wake: bool = False,
    metadata: dict | None = None,
    ttl_seconds: float | None = None,
    confirm_token: str = "",
    reason: str = "",
    target_project_id: str = "",
    subject: str = "",
    offset: int = 0,
    receipt: str = "",
    page_token: str = "",
    nickname: str = "",
    nickname_pin: "_NicknamePin | None" = None,
    page_chars: int = 0,
    page_layout: str = "",
) -> dict:
    """Dispatch XAACP through the caller's canonical actor/session route.

    ``nickname_pin`` is set ONLY by this dispatcher's own nickname-send
    re-entry (never from a tool argument): the send rail revalidates it."""
    selected = str(mode or "").strip().lower()
    if selected not in _XAACP_MODES:
        return {"ok": False, "status": "invalid", "error": "unknown XAACP mode"}
    xp_target = str(target_project_id or "").strip()
    if xp_target and selected != "xaacp_send":
        # 8d84 phase 3 (r0b2 Q4): target_project_id selects a SEND target and
        # nothing else. Directory stays one exact session; inbox, wait_next,
        # wait, ack, reply-decision and cancel act on the caller's own store.
        return {
            "ok": False,
            "status": "invalid",
            "error": "target_project_id applies to xaacp_send only",
        }
    # Discharge any cross-project projection obligations this store still
    # owes (a decision whose projection failed earlier). Never blocks a call.
    xaacp_drain_projections(project_root)
    # ...and pull what OTHER stores owe this one's outstanding receipts
    # (r0b2 blocker B): the sender's own activity converges its lifecycle.
    # Bounded and throttled per store.
    xaacp_reconcile_outbound(project_root)
    refused = _caller_stream_op_refusal(metadata)
    if refused is not None:
        return refused
    # #1235: THE ONLY SOURCE of an internal op is the in-process sentinel (set
    # by the gate transport for a verified native edge, or by in-process code);
    # caller metadata was refused just above.
    internal_op = _internal_stream_op() if selected == "wait_next" else None
    forwarded_op = internal_op
    if (
        selected == "wait_next"
        and isinstance(forwarded_op, dict)
        and forwarded_op.get("op") == "operator_append"
    ):
        # Operator append is NOT an actor operation: no caller route is used.
        # It arrives only as an internal op (never tool metadata, #1235), and
        # authority still comes ONLY from the gate-resolved principal.
        return _xaacp_operator_append(
            project_root,
            _allow_local_process=False,
            session_id=session_id,
            target_actor_id=str(forwarded_op.get("target_actor_id") or ""),
            body=str(forwarded_op.get("body") or ""),
            subject=str(forwarded_op.get("subject") or ""),
            causal_ref=str(forwarded_op.get("causal_ref") or ""),
            operator_principal=forwarded_op.get("operator_principal")
            if isinstance(forwarded_op.get("operator_principal"), dict)
            else {},
            transport=str(forwarded_op.get("transport") or ""),
        )
    route = xaacp_resolve_caller_route(project_root)
    actor_id = str(route.get("actor_id") or "").strip()
    caller_session_id = str(route.get("session_id") or "").strip()
    requested_session_id = str(session_id or "").strip()
    if not actor_id or not caller_session_id:
        # #1001: name the binding that is missing and how to make one. The
        # session comes from the caller's managed binding and nowhere else --
        # never a gate selection, never a healed singleton -- so an unbound
        # caller is told that, not handed someone else's answer.
        hsid = str(route.get("host_session_id") or "").strip() or str(
            _xaacp_current_host_session_id() or ""
        ).strip()
        # #1236: a web run that lost its window axis is NAMED, not told to
        # bind -- and nothing (no parent actor) is registered on the way.
        if xaacp_web_run_axis_unavailable(project_root, hsid):
            _xaacp_run_axis_audit(
                project_root,
                requested_session_id,
                action_kind="xaacp_subagent_identity_unavailable",
                host_session_id=hsid,
                axis_provenance=_XAACP_AXIS_WINDOW,
            )
            return {
                "ok": False,
                "status": "subagent_identity_unavailable",
                "error": (
                    "this call's run identity is unusable: its windowId could "
                    "not be classified (sessionId missing/blank or windowId "
                    "malformed), or this conversation runs window-axis "
                    "subagents and the call carried none -- refusing rather "
                    "than resolving to the parent's or a sibling's actor"
                ),
                "host_session_id": hsid,
                "remedy": "retry from the run itself; its windowId must be present on every call",
            }
        return {
            "ok": False,
            # #1095 step 4: a distinct, actionable status. The remedy is an
            # explicit connect; no XAACP call ever makes the binding itself.
            "status": "needs_binding",
            "error": "caller has no canonical XAACP actor/session binding",
            "host_session_id": hsid,
            "missing_binding_host_session_id": hsid,
            "remedy": (
                f"ai_session(mode='connect', session_id='{requested_session_id}')"
                if requested_session_id
                else "ai_session(mode='connect')"
            ),
        }
    cross_session = requested_session_id != caller_session_id
    if cross_session and selected != "xaacp_send":
        # THE FLOOR STAYS (#1001): session drift is judged against the caller's
        # managed binding, never a gate selection. 8d84fdea-4e9 phase 1 opens
        # exactly ONE door through it -- an authorized SEND into another session
        # of this project, decided below -- and no other: inbox, wait_next, ack,
        # reply-decision and directory remain the caller's own session.
        return {
            "ok": False,
            "status": "forbidden",
            "error": "XAACP session_id does not match the caller's bound session",
            "bound_session_id": caller_session_id,
            "resolved_via": "managed_binding",
        }
    # #1095 (r0b2 registration ruling): NO REGISTRATION HERE. This used to
    # UPSERT the caller's xaacp_actors row on every non-worker call -- inbox
    # and directory reads included -- minting addressability as a side effect
    # of a message and restamping the `updated_at` seat occupancy reads as
    # "last spoke". Registration is an explicit attachment act
    # (xaacp_register_current_caller, called by the connect doors; spawn,
    # SubagentStart and seat claim/succession register their own actors), and
    # liveness rides the host lifecycle (xaacp_touch_actor_liveness via the
    # PreToolUse hook and the non-read-only call boundary).
    consul_op = internal_op
    if selected == "wait_next" and isinstance(consul_op, dict) and consul_op.get("op") in {
        "seat_of_host", "turn_mirror", "last_park",
    }:
        # #1061 consul-stop ops. Identity is THIS dispatcher's derived route:
        # the host session and actor are never payload values.
        caller_hsid = str(route.get("host_session_id") or "").strip()
        if consul_op["op"] == "seat_of_host":
            return _seat_of_host_local(project_root, session_id=requested_session_id, host_session_id=caller_hsid)
        if consul_op["op"] == "turn_mirror":
            return _turn_mirror_local(
                project_root, session_id=requested_session_id, host_session_id=caller_hsid,
                body=str(consul_op.get("body") or ""), subject=str(consul_op.get("subject") or ""),
                sha256=str(consul_op.get("sha256") or ""),
                pointer=str(consul_op.get("pointer") or ""),
                causal_turn_id=str(consul_op.get("causal_turn_id") or ""),
            )
        return _last_park_local(project_root, session_id=requested_session_id, actor_id=actor_id)
    # #1095 step 4 (r0b2 804329fc-66d): THE EXPLICIT ATTACH, dispatchable
    # BEFORE the attached-caller check below -- otherwise its own remedy would
    # be a closed loop. It needs only what every XAACP op needs: a DERIVED
    # actor and the caller's proven managed session (the requested session
    # equals it -- the floor above refuses anything else).
    if selected == "xaacp_attach":
        return _xaacp_attach_route(project_root, route, source="xaacp_attach")
    # AN UNATTACHED CALLER IS TOLD SO. Registration is an explicit act, so a
    # bound caller with no authoritative actor row gets needs_attach -- a fact
    # about the CALLER only (non-enumeration of targets is untouched) -- and
    # nothing here registers it. Workers are spawn-owned and exempt.
    if str(route.get("actor_kind") or "") != "worker" and not _xaacp_actor_attached(
        project_root, actor_id, caller_session_id
    ):
        return {
            "ok": False,
            "status": "needs_attach",
            "error": (
                "caller is bound to this session but not attached as an XAACP "
                "actor; attach explicitly first"
            ),
            "session_id": caller_session_id,
            "remedy": f"ai_msg(mode='xaacp_attach', session_id='{caller_session_id}')",
        }
    # AN ECHOED RECEIPT IS PROOF (agent-side delivery; r0b2 block). A
    # wait_next reply carries a receipt token per delivery; the client echoes
    # it on any later call. Only an exact, still-current token of THIS actor
    # confirms -- "another call came" proves nothing (its predecessor's reply
    # may have been lost). Confirming marks it read; never an ack/decision.
    if str(receipt or "").strip():
        try:
            _xaacp_confirm_receipt(project_root, session_id=caller_session_id, actor_id=actor_id,
                                   tokens=str(receipt))
        except Exception:  # noqa: BLE001 - a receipt stamp must never block the call
            logger.debug("xaacp receipt confirm failed", exc_info=True)
    # #1226: after the receipt echo, so a receipt carried on wake_enroll is confirmed
    # like on any other XAACP call (r0b1 abb52f4f-977).
    if selected == "wake_enroll":
        return _xaacp_wake_enroll(project_root, route=route, actor_id=actor_id, session_id=caller_session_id)
    if selected in _XAACP_WAKE_CONTROL:
        return _xaacp_wake_control(
            project_root, route=route, actor_id=actor_id, session_id=caller_session_id, mode=selected,
        )
    # Nickname reclaim counters advance on project activity (throttled);
    # never allowed to fail the call itself.
    try:
        from .xaacp_nicknames import tick as _nickname_tick

        _nickname_tick(project_root)
    except Exception:  # noqa: BLE001
        logger.debug("xaacp nickname tick failed", exc_info=True)
    if selected == "xaacp_directory":
        # Read-only discovery; scoped to the caller's own bound session by
        # the check above. Listing confers no authority (#54).
        return _with_nickname_notices(
            project_root, actor_id, xaacp_directory(project_root, session_id=requested_session_id)
        )

    supplied_target = str(target_actor_id or "").strip()
    if selected != "xaacp_send" and supplied_target and supplied_target != actor_id:
        return {
            "ok": False,
            "status": "forbidden",
            "error": "target_actor_id cannot override the canonical caller actor",
        }
    if selected == "xaacp_nickname":
        # SELF ONLY: the actor is this dispatcher's derived caller (a different
        # target_actor_id was refused just above). Cosmetic, never a permission.
        from .xaacp_ranks import set_own_nickname

        return _with_nickname_notices(
            project_root,
            actor_id,
            set_own_nickname(project_root, session_id=caller_session_id, actor_id=actor_id, nickname=nickname),
        )
    if selected == "xaacp_send":
        refused = _operator_metadata_refused(project_root, caller_session_id, metadata)
        if refused is not None:
            return refused
    parent_alias = False
    if selected == "xaacp_send" and _xaacp_parent_decorated(supplied_target):
        # #1307: `parent:<id>` would let the caller NAME the parent. Refused
        # before any resolver can read it as an actor id or a nickname.
        return _xaacp_parent_refusal(
            "forbidden",
            "the parent address is derived from the authenticated caller; send "
            "to target_actor_id='parent' with no identity attached",
            reason="parent_is_derived",
        )
    if selected == "xaacp_send" and supplied_target.lower() == XAACP_PARENT_ALIAS:
        # #1307 link 1: THE DERIVED PARENT ADDRESS. Resolved here, from the
        # caller's own route, BEFORE the nickname and cross-session branches:
        # an omitted session is the caller's own, never a nickname send, and
        # another session or project is refused, never authorized.
        #
        # DELIVERY GUARANTEE: the message is stored on the parent's own actor
        # and delivered by the existing rails. A parked wait_next holds it
        # under a receipt lease and redelivers it until the parent echoes its
        # receipt; #1309 RECIPIENT-CONFIRMED PICKUP makes the tool-result rail
        # and the prompt (UPS) injection hold a subagent's REQUEST the same
        # way (its stored delivery class, _xaacp_send_delivery_class; an info
        # stays read-on-render): rendered with its receipt, in
        # flight until echoed / acked / answered, redelivered by wait_next
        # after the lease. No rail re-renders it on its own.
        if xp_target:
            return _xaacp_parent_refusal(
                "forbidden",
                "'parent' resolves only within the caller's own project and session",
                reason="parent_cross_session",
            )
        located_parent = _xaacp_parent_send_target(
            project_root, caller_route=route,
            requested_session_id=requested_session_id, metadata=metadata,
        )
        if not located_parent.get("ok"):
            return located_parent
        requested_session_id = located_parent["session_id"]
        supplied_target = located_parent["target_actor_id"]
        cross_session = False
        parent_alias = True
    if selected == "xaacp_send" and _xaacp_is_operator_target(supplied_target):
        # #1324: A SEAT ADDRESSES ITS SESSION'S OPERATOR. Resolved here, on the
        # authority (local store, or the gate for a cloud-bound caller whose
        # send was forwarded), BEFORE the nickname and cross-session branches:
        # an omitted session is the caller's own, and the operator's identity
        # comes only from the session's binding, never from the caller.
        own_project = _xaacp_project_identity(project_root)["source_project_id"]
        operator_session = requested_session_id or caller_session_id
        located_operator = _xaacp_resolve_operator_target(
            project_root, route=route, actor_id=actor_id, session_id=operator_session,
            target=supplied_target, cross_project=bool(xp_target) and xp_target != own_project,
        )
        if not located_operator.get("ok"):
            return located_operator
        operator_send = dict(
            # The operator reads on the dashboard; it holds no live route.
            target_route_state="operator_dashboard",
            session_id=operator_session,
            source_session_id=caller_session_id,
            **_xaacp_project_identity(project_root),
            sender_actor_id=actor_id,
            sender_actor_kind=str(route.get("actor_kind") or ""),
            target_actor_id=located_operator["operator_actor_id"],
            lane_id=str(route.get("lane_id") or "").strip(),
            message_kind=message_kind,
            body=body,
            correlation_id=correlation_id,
            reply_to_id=reply_to_id,
            metadata=metadata,
            wake=wake,
            ttl_seconds=ttl_seconds,
            subject=subject,
            delivery_class=_xaacp_send_delivery_class(
                parent_alias=False, sender_actor_kind=str(route.get("actor_kind") or ""),
                message_kind=message_kind,
            ),
        )
        # The send-time preflight and every store check still apply.
        held = _xaacp_send_preflight_hold(
            project_root, route=route, send=operator_send, target_label=supplied_target
        )
        sent = held if held is not None else xaacp_send(project_root, **operator_send)
        if isinstance(sent, dict) and sent.get("ok"):
            sent["target_actor_id"] = located_operator["operator_actor_id"]
            sent["resolved_alias"] = XAACP_OPERATOR_ALIAS
            sent["resolved_via"] = "session_operator"
            sent["delivery_note"] = (
                "queued to the session operator; it is listed unread on the operator's "
                "dashboard Messages page, and the operator's answer arrives as an "
                "origin=operator message"
            )
        return sent
    if selected == "xaacp_send" and not requested_session_id:
        # SEND BY NICKNAME (operator 2026-11-15): no session_id, so the
        # nickname's one holder chooses the target session (and, on the gate,
        # project); the send then runs the explicit-session path below
        # UNCHANGED -- same authority, same hold, no implied grant.
        located = _xaacp_resolve_nickname_session(
            project_root, route=route, caller_session_id=caller_session_id,
            target=supplied_target, target_project_id=xp_target,
        )
        if not located.get("ok"):
            return located
        sent = _xaacp_dispatch_local(
            project_root, mode=selected, session_id=located["session_id"], target_actor_id=located["pin"].actor_id,
            message_kind=message_kind, body=body, message_id=message_id, correlation_id=correlation_id,
            reply_to_id=reply_to_id, decision=decision, timeout_seconds=timeout_seconds,
            after_cursor=after_cursor, unread_only=unread_only, mark_read=mark_read, limit=limit,
            pending_only=pending_only, wake=wake, metadata=metadata, ttl_seconds=ttl_seconds,
            confirm_token=confirm_token, reason=reason,
            target_project_id=located["target_project_id"] or xp_target, subject=subject, offset=offset,
            receipt="", page_token=page_token, nickname=nickname, nickname_pin=located["pin"],
        )
        return _xaacp_nickname_reply(sent, located=located, target=supplied_target, requested_project=xp_target)
    if selected == "xaacp_send" and xp_target:
        own = _xaacp_project_identity(project_root)["source_project_id"]
        if not (own and own == xp_target):
            # Send-time judge first: a flagged cross-project send is held here
            # (not approvable in this slice) and nothing reaches either store.
            held = _xaacp_send_preflight_hold(
                project_root,
                route=route,
                target_label=supplied_target,
                send={
                    "session_id": requested_session_id,
                    "source_session_id": caller_session_id,
                    "sender_actor_id": actor_id,
                    "sender_actor_kind": str(route.get("actor_kind") or ""),
                    "target_actor_id": supplied_target,
                    "target_project_id_requested": xp_target,
                    "message_kind": message_kind,
                    "subject": subject,
                    "body": body,
                },
            )
            if held is not None:
                return held
            return _xaacp_cross_project_send(
                project_root,
                route=route,
                actor_id=actor_id,
                caller_session_id=caller_session_id,
                target_session_id=requested_session_id,
                target_project_id=xp_target,
                target_actor_id=supplied_target,
                message_kind=message_kind,
                body=body,
                correlation_id=correlation_id,
                reply_to_id=reply_to_id,
                metadata=metadata,
                wake=wake,
                ttl_seconds=ttl_seconds,
                subject=subject,
                nickname_pin=nickname_pin,
            )
        # Naming your OWN canonical project is not cross-project: fall through
        # to the phase-1/2 path unchanged.
    if selected == "xaacp_send":
        if cross_session:
            # CROSS-SESSION SEND, PHASE 1 (r0b 8d84fdea-4e9 §3). Not mere
            # addressing: the target session must physically belong to this
            # project (session_belongs -- a name match is not authority) and
            # the caller must hold the MESSAGING permission reaching it, judged
            # for the caller's own host session through the same two-stage
            # ladder every session-scoped border op uses. The permission is
            # xaacp.message_session, not admin.manage_sessions: create /
            # archive / transfer is the wrong power for sending a message.
            #
            # A refusal is NON-ENUMERATING: the caller gets exactly the answer
            # a nonexistent actor gets, built by the same helper, so the
            # refusal cannot be used to discover which sessions exist or who is
            # in them. The true reason is audited under the SOURCE session.
            from . import project_authority as _pa
            from .permission_catalog import PERM_XAACP_MESSAGE_SESSION

            decision = _pa.require_session(
                project_root,
                requested_session_id,
                host_session_id=str(route.get("host_session_id") or "").strip(),
                project_permission=PERM_XAACP_MESSAGE_SESSION,
                session_permission=PERM_XAACP_MESSAGE_SESSION,
                operation="xaacp_cross_session_send",
            )
            if not decision.ok:
                _audit_event(
                    project_root,
                    caller_session_id,
                    action_kind="xaacp_cross_session_refused",
                    target_entity=supplied_target,
                    payload={
                        "source_session_id": caller_session_id,
                        "target_session_id": requested_session_id,
                        "target_actor_id": supplied_target,
                        "blocked_by": str(decision.get("blocked_by") or ""),
                        "stage": str(decision.get("stage") or ""),
                        "reason": str(decision.get("reason") or "")[:500],
                    },
                    event_kind="stream_send",
                )
                return _xaacp_unknown_target(
                    session_id=requested_session_id,
                    target_actor_id=supplied_target,
                )
        resolution = xaacp_resolve_send_target(
            project_root,
            session_id=requested_session_id,
            target_actor_id=supplied_target,
        )
        if not resolution.get("ok"):
            return resolution
        target_route = resolution["route"]
        canonical_target = str(target_route.get("actor_id") or "").strip()
        send_kwargs = dict(
            target_route_state=str(resolution.get("route_state") or "live"),
            session_id=requested_session_id,
            # SOURCE ADDRESS IS DERIVED (8d84fdea-4e9 §1): the session the
            # caller is bound to, from its route -- never a request value.
            source_session_id=caller_session_id,
            # PROJECT IDENTITY IS DERIVED TOO (8d84 phase 2B): the canonical
            # ProjectBinding.project_id of THIS dispatch's project, from the one
            # resolver. Local XAACP runs inside one project's store, so source
            # and target are the same project by construction; the ids are
            # recorded ('' = unresolved), never trusted from the request.
            **_xaacp_project_identity(project_root),
            # SENDER IS DERIVED, NEVER SUPPLIED (#1061 security floor): the
            # caller's own canonical route; no ai_msg parameter reaches here.
            sender_actor_id=actor_id,
            sender_actor_kind=str(route.get("actor_kind") or ""),
            target_actor_id=canonical_target,
            # A worker target's row is on its lane; otherwise a worker sender's own lane.
            lane_id=str(target_route.get("lane_id") or route.get("lane_id") or "").strip(),
            message_kind=message_kind,
            body=body,
            correlation_id=correlation_id,
            reply_to_id=reply_to_id,
            metadata=metadata,
            wake=wake,
            ttl_seconds=ttl_seconds,
            subject=subject,
            # #1309 r2: the AUTHORIZED delivery class, derived here from what
            # the server proved (the resolved `parent` alias, the caller's own
            # route kind, the message kind) -- never from a request value.
            delivery_class=_xaacp_send_delivery_class(
                parent_alias=parent_alias,
                sender_actor_kind=str(route.get("actor_kind") or ""),
                message_kind=message_kind,
            ),
        )
        # SEND-TIME PREFLIGHT (xaacp_send_hold): a flagged message is held, not
        # delivered, and the sender is told the rule_ids and spans; an operator
        # intent from this window's own prompt may approve it, once, stamped.
        held = _xaacp_send_preflight_hold(
            project_root, route=route, send=send_kwargs, target_label=supplied_target
        )
        sent = held if held is not None else xaacp_send(project_root, **send_kwargs, nickname_pin=nickname_pin)
        if isinstance(sent, dict) and resolution.get("resolved_via") in {"rank", "nickname"}:
            # The stored row names the resolved actor id; the reply says which
            # alias was resolved, like the role path's resolved_alias.
            sent["resolved_alias"] = resolution.get("resolved_alias", "")
            sent["resolved_via"] = resolution["resolved_via"]
        if isinstance(sent, dict) and parent_alias:
            sent["resolved_alias"] = XAACP_PARENT_ALIAS
            sent["resolved_via"] = XAACP_PARENT_ALIAS
        return sent
    if selected in {"xaacp_inbox", "wait_next"}:
        # The reader's lane is its own derived route: a worker reads its own lane,
        # a lane-less actor spans all of them. No caller can select another (#442).
        requested_lane_id = str(route.get("lane_id") or "").strip()
        stream_op = internal_op
        if selected == "wait_next" and stream_op is not None:
            # #1061 rework: the forwarded two-phase claim/confirm. The reader is
            # THIS dispatcher's derived caller actor -- never a payload value.
            if not isinstance(stream_op, dict) or stream_op.get("op") not in {"claim", "confirm"}:
                return {"ok": False, "status": "invalid", "error": "unknown stream op"}
            if stream_op["op"] == "claim":
                via = str(stream_op.get("surface") or "").strip()
                if not via or via == "wait_next":
                    return {"ok": False, "status": "invalid", "error": "a claim needs a non-wait_next surface"}
                try:
                    op_limit = int(stream_op.get("limit") or 1)
                except (TypeError, ValueError):
                    op_limit = 1
                # A PARKED WAITER OWNS DELIVERY (r0b2 co-sign block, item 2).
                # A cloud-bound local collector cannot see this store's receive
                # lease, so it forwards its tool-result claim even while the
                # actor's wait_next is parked HERE. Take nothing: the waiter
                # gets the entry. Same predicate as the local fast path, which
                # answers False on any fault, so a fault claims as before.
                from .notification_injector import STREAM_NOTICE_SURFACE, xaacp_waiter_parked

                if via == STREAM_NOTICE_SURFACE and xaacp_waiter_parked(
                    project_root,
                    session_id=requested_session_id,
                    actor_id=actor_id,
                    lane_id=requested_lane_id,
                ):
                    return {
                        "ok": True,
                        "status": "empty",
                        "stream_op": "claim",
                        "reader_actor_id": actor_id,
                        "surface": via,
                        "entries": [],
                        "claim_ids": [],
                        "skipped": "waiter_parked",
                    }
                return _stream_claim_local(
                    project_root,
                    session_id=requested_session_id,
                    actor_id=actor_id,
                    lane_id=requested_lane_id,
                    reader_actor_kind=str(route.get("actor_kind") or ""),
                    surface=via,
                    limit=op_limit,
                )
            raw_ids = stream_op.get("claim_ids")
            return _stream_confirm_local(
                project_root,
                session_id=requested_session_id,
                actor_id=actor_id,
                claim_ids=[str(c) for c in raw_ids] if isinstance(raw_ids, list) else [],
            )
        if selected == "wait_next":
            effective_cursor = after_cursor
            if isinstance(metadata, dict) and "_wait_next_after_cursor" in metadata:
                effective_cursor = metadata["_wait_next_after_cursor"]
            floored, floor_fields = _wait_floor(project_root, timeout_seconds)
            return _with_floor(xaacp_wait_next(
                project_root,
                session_id=requested_session_id,
                target_actor_id=actor_id,
                lane_id=requested_lane_id,
                reader_actor_kind=str(route.get("actor_kind") or ""),
                after_cursor=effective_cursor,
                timeout_seconds=floored,
                # #1185: a forwarded park's identity across its slices.
                park_key=(
                    str(metadata.get("_wait_park_key") or "") if isinstance(metadata, dict) else ""
                ),
                park_continuation=bool(
                    isinstance(metadata, dict) and metadata.get("_wait_park_continuation")
                ),
            ), floor_fields)
        return xaacp_inbox(
            project_root,
            session_id=requested_session_id,
            target_actor_id=actor_id,
            lane_id=requested_lane_id,
            reader_actor_kind=str(route.get("actor_kind") or ""),
            unread_only=unread_only,
            # AN AGENT'S INBOX READ IS A READ (operator: any agent path that
            # returns the FULL message marks it read). This door is only ever
            # an agent's; the human/audit listing is the store call itself.
            # READ waits for the echoed receipt (one receipt rule, r0b2) --
            # unless the caller EXPLICITLY asks to mark what it lists read.
            mark_read=mark_read,
            agent_read=True,
            limit=limit,
            pending_only=pending_only,
            message_id=message_id,
        )
    if selected == "xaacp_subjects":
        # The reader is THIS dispatcher's derived route -- never a payload value.
        return xaacp_subjects(
            project_root,
            session_id=requested_session_id,
            actor_id=actor_id,
            lane_id=str(route.get("lane_id") or "").strip(),
            reader_actor_kind=str(route.get("actor_kind") or ""),
            unread_only=unread_only,
            limit=limit,
            offset=offset,
            page_token=page_token,
        )
    if selected == "xaacp_read":
        # The reader is THIS dispatcher's derived route (actor, kind, and a
        # worker's own lane) -- never a payload value.
        return xaacp_read(
            project_root,
            session_id=requested_session_id,
            actor_id=actor_id,
            message_id=message_id,
            lane_id=str(route.get("lane_id") or "").strip(),
            reader_actor_kind=str(route.get("actor_kind") or ""),
            # #1318 I9/I15: the page window, in characters: its OWN argument
            # `page_chars` (0 = as much as fits). `limit` is a list-mode
            # argument and never reaches a read.
            offset=offset,
            limit=max(0, int(page_chars or 0)),
            # #1318 I14: the layout the client's offset was issued under.
            page_layout=page_layout,
        )
    if selected == "xaacp_reply":
        return xaacp_reply(
            project_root,
            message_id=message_id,
            session_id=requested_session_id,
            responder_actor_id=actor_id,
            decision=decision,
            body=body,
        )
    if selected == "xaacp_ack":
        # NO IDENTITY ARGUMENT CROSSES THIS CALL. `xaacp_ack` re-resolves the
        # caller through the same resolver this dispatcher already used, so
        # there is no parameter anywhere by which a caller could name the acker
        # -- not even an internal one a future surface could be talked into
        # forwarding. `body` is the optional ACK text, not a decision.
        return xaacp_ack(
            project_root,
            message_id=message_id,
            session_id=requested_session_id,
            body=body,
        )
    if selected == "xaacp_wait":
        return xaacp_wait(
            project_root,
            message_id=message_id,
            session_id=requested_session_id,
            actor_id=actor_id,
            timeout_seconds=timeout_seconds,
        )
    return xaacp_cancel(
        project_root,
        message_id=message_id,
        session_id=requested_session_id,
        sender_actor_id=actor_id,
        reason=reason,
    )


#: #1061 (d): the role-addressed CHANNEL is retired; these modes are thin views
#: over the ONE actor stream for one compatibility release.
LEGACY_ROLE_MODES_DEPRECATION = (
    "ai_msg send/inbox/reply are deprecated compatibility views over the XAACP "
    "actor stream (#1061) and will be removed next release; use xaacp_send "
    "(target_actor_id may be a role alias such as 'conductor'), xaacp_inbox "
    "and wait_next"
)


def _legacy_role_view(
    project_root: Path,
    *,
    mode: str,
    from_role: str,
    to_roles: object,
    body: str,
    in_reply_to: str,
    message_id: str,
    unread_only: bool,
    mark_read: bool,
    limit: int,
) -> dict:
    """Legacy role send/inbox/reply as VIEWS -- no queue, no read state of their own.

    send  -> one xaacp_send per role alias (resolved at send time to the
             current seat holder of the caller's bound session);
    inbox -> xaacp_inbox of the caller's own actor (its read state IS the
             stream's), plus pre-#1061 role-channel rows as READ-ONLY
             `legacy_history` (never written to, so no second read state);
    reply -> xaacp_send in_reply_to the other participant.
    """
    route = xaacp_resolve_caller_route(project_root)
    session_id = str(route.get("session_id") or "").strip()
    common = {"role": from_role, "deprecated": LEGACY_ROLE_MODES_DEPRECATION}
    if not session_id:
        return {
            **common,
            "sent": False,
            "ok": False,
            "status": "forbidden",
            "reason": (
                "caller has no bound session, and role aliases resolve only inside "
                "the caller's own bound session; ai_session(mode='connect') first"
            ),
            **({"messages": []} if mode == "inbox" else {}),
        }
    if mode == "inbox":
        out = xaacp_dispatch(
            project_root,
            mode="xaacp_inbox",
            session_id=session_id,
            unread_only=unread_only,
            mark_read=mark_read,
            limit=limit,
        )
        legacy = [
            {**item, "legacy": True}
            for item in msg_inbox(
                project_root, role=from_role, unread_only=unread_only, mark_read=False
            )
        ]
        return {**common, **out, "messages": list(out.get("messages") or []), "legacy_history": legacy}

    targets: list[str]
    reply_to = ""
    if mode == "reply":
        with _connect(project_root) as conn:
            row = conn.execute(
                "SELECT direction, session_id, from_role, to_roles_json, sender_actor_id, "
                "target_actor_id FROM messages WHERE id = ?",
                (message_id,),
            ).fetchone()
        if not row:
            return {**common, "sent": False, "reason": f"Message '{message_id}' not found"}
        caller = str(route.get("actor_id") or "").strip()
        if row["direction"] == "xaacp":
            if str(row["session_id"] or "") != session_id:
                return {**common, "sent": False, "status": "not_found", "reason": f"Message '{message_id}' not found"}
            other = (
                str(row["sender_actor_id"] or "")
                if caller == str(row["target_actor_id"] or "")
                else str(row["target_actor_id"] or "")
            )
            targets, reply_to = [other], message_id
        else:
            try:
                listed = json.loads(row["to_roles_json"] or "[]")
            except (TypeError, ValueError):
                listed = []
            targets = []
            for role in [row["from_role"], *listed]:
                if role and role != from_role and role not in targets:
                    targets.append(role)
    else:
        targets = _normalize_to_roles(to_roles)
    results = []
    for target in targets:
        results.append(
            {
                "target": target,
                **xaacp_dispatch(
                    project_root,
                    mode="xaacp_send",
                    session_id=session_id,
                    target_actor_id=target,
                    message_kind="message",
                    body=body,
                    # An INTERNAL producer, so it is the SENDER and names its
                    # message itself (the server never derives a subject).
                    subject=xaacp_derived_subject(body),
                    reply_to_id=reply_to,
                    metadata={
                        "legacy_surface": f"ai_msg.{mode}",
                        "from_role": from_role,
                        "to_roles": targets,
                        **({"legacy_in_reply_to": message_id} if mode == "reply" and not reply_to else {}),
                    },
                ),
            }
        )
    sent = [r for r in results if r.get("ok")]
    first = sent[0] if sent else {}
    return {
        **common,
        "sent": bool(results) and len(sent) == len(results),
        "id": first.get("message_id", ""),
        "thread_id": first.get("correlation_id", ""),
        "to_roles": targets,
        "results": results,
    }


def _protocol_stamped(fn):
    """EVERY ai_msg reply carries the gate protocol marker (xaacp_protocol +
    xaacp_features): it is how a client proves, before relying on subject /
    receipt / page_token, that the answering server honours them instead of
    dropping them (operator decision; see xaacp_protocol). An edge's own
    incompatible_gate refusal is not stamped: it reports the OTHER end."""
    import functools

    @functools.wraps(fn)
    def _wrapper(project_root: Path, **kwargs):
        from .xaacp_protocol import stamp

        out = fn(project_root, **kwargs)
        if isinstance(out, dict) and out.get("status") == "incompatible_gate":
            return out
        return stamp(out)

    return _wrapper


@_protocol_stamped
def ai_msg_dispatch(
    project_root: Path,
    *,
    mode: str,
    to_roles: str = "",
    body: str = "",
    in_reply_to: str = "",
    message_id: str = "",
    unread_only: bool = True,
    mark_read: bool = False,
    limit: int = 50,
    session_id: str = "",
    target_actor_id: str = "",
    message_kind: str = "",
    correlation_id: str = "",
    decision: str = "",
    timeout_seconds: float | None = None,
    after_cursor: int = 0,
    pending_only: bool = False,
    wake: bool = False,
    metadata: dict | None = None,
    ttl_seconds: float | None = None,
    confirm_token: str = "",
    reason: str = "",
    target_project_id: str = "",
    subject: str = "",
    offset: int = 0,
    receipt: str = "",
    page_token: str = "",
    nickname: str = "",
    page_chars: int = 0,
    page_layout: str = "",
) -> dict:
    """Canonical behavior behind the public ai_msg handler."""
    # #1235 THE PUBLIC BOUNDARY: an internal stream op is never tool input, on
    # any mode, on the edge or on the gate. Refused before anything else.
    refused = _caller_stream_op_refusal(metadata)
    if refused is not None:
        return refused
    selected = str(mode or "").strip().lower()
    if selected == "xaacp_send_check":
        # DRY RUN of the send-time preflight (xaacp_send_hold): the verdict and
        # the matched spans for a draft subject+body. Sends and stores nothing,
        # needs no route, and so is answered here, never forwarded.
        from .xaacp_send_hold import check_draft

        return check_draft(project_root, subject=subject, body=body)
    if selected == "xaacp_send":
        refused = _operator_metadata_refused(project_root, session_id, metadata)
        if refused is not None:
            return refused
        # THE SEND SCHEMA (operator: "enforce schema!!"): a send carries a
        # valid subject or is refused before anything is written. The server
        # never derives one (operator decision: no derive policy).
        clean, problem = xaacp_validate_subject(subject)
        if problem:
            return {"ok": False, "status": "invalid", "field": "subject", "error": problem}
        subject = clean
    if selected in _XAACP_MODES:
        return xaacp_dispatch(
            project_root,
            mode=selected,
            subject=subject,
            offset=offset,
            receipt=receipt,
            page_token=page_token,
            session_id=session_id,
            target_actor_id=target_actor_id,
            message_kind=message_kind,
            body=body,
            message_id=message_id,
            correlation_id=correlation_id,
            reply_to_id=in_reply_to,
            decision=decision,
            timeout_seconds=timeout_seconds,
            after_cursor=after_cursor,
            unread_only=unread_only,
            mark_read=mark_read,
            limit=limit,
            pending_only=pending_only,
            wake=wake,
            metadata=metadata,
            ttl_seconds=ttl_seconds,
            confirm_token=confirm_token,
            reason=reason,
            target_project_id=target_project_id,
            # Only its own mode carries it, so every other forward is unchanged.
            **({"nickname": nickname} if selected == "xaacp_nickname" else {}),
            # #1318 I14/I15: likewise only the read carries its page size/layout.
            **({"page_chars": page_chars, "page_layout": page_layout} if selected == "xaacp_read" else {}),
        )

    from_role = msg_resolve_caller_role(project_root)
    if from_role not in MSG_ROLES:
        if selected == "inbox":
            return {"role": from_role, "messages": []}
        if selected in {"send", "reply"}:
            # #640 specimen 2 — THE REMEDY TEXT WAS THE BUG. This refusal used
            # to end "Bind first via ai_seat(mode='enter')." A lane that OBEYS
            # that remedy SEIZES the sitting conductor's seat, so the sentence
            # meant to unblock a caller was an instruction to commit a coup.
            # VOCABULARY RULE: a refusal whose stated cause or remedy is wrong
            # is its own defect, independent of the refusal being correct.
            # The refusal IS correct — a non-seat caller must not post as a
            # seat. What it owed the caller was a channel the caller may
            # actually use. Both named below are open to a lane with no seat
            # and (post-#650) no task.
            return {
                "sent": False,
                "reason": (
                    f"caller is not a bound seat (role={from_role!r}); only the "
                    "conductor / co_conductor / king may post or read seat "
                    "messages. This is not a bind problem and you must NOT "
                    "enter a seat to fix it — a seat is occupied by its host, "
                    "and taking it would evict the sitting conductor. To "
                    "report upward from here: ai_issues(mode='file', "
                    "content=..., confirm='file-issue') for a refusal report "
                    "(needs no seat and no task), or ai_msg(mode='xaacp_send', "
                    "session_id=<your session>, target_actor_id='conductor') "
                    "for actor-routed delivery to the conductor of your own "
                    "session."
                ),
                "remedy_channels": ["ai_issues", "ai_msg:xaacp_send"],
            }
    if selected in {"send", "inbox", "reply"}:
        return _legacy_role_view(
            project_root,
            mode=selected,
            from_role=from_role,
            to_roles=to_roles,
            body=body,
            in_reply_to=in_reply_to,
            message_id=message_id,
            unread_only=unread_only,
            mark_read=mark_read,
            limit=limit,
        )
    # Enumerated literally (not joined from _XAACP_MODES) on purpose: this
    # string is the human-readable dispatch truth for the modes this function
    # forwards, and #54's xaacp_directory was missing from it — a caller who
    # typo'd was told the directory mode does not exist while it did.
    valid = (
        "send|inbox|reply|xaacp_send|xaacp_inbox|xaacp_read|xaacp_subjects|xaacp_ack|xaacp_reply|"
        "xaacp_wait|xaacp_cancel|xaacp_directory|xaacp_attach|wake_enroll|wake_pause|wake_unpause|"
        "wake_deactivate|xaacp_nickname|wait_next"
    )
    return {"error": f"unknown mode: {mode!r} (valid: {valid})"}



def _xaacp_required(**values: str) -> dict | None:
    missing = [name for name, value in values.items() if not str(value or "").strip()]
    if not missing:
        return None
    return {
        "ok": False,
        "status": "invalid",
        "error": "XAACP requires explicit " + ", ".join(missing),
        "missing": missing,
    }




def _xaacp_expire_due(
    conn: sqlite3.Connection,
    *,
    now: float | None = None,
    message_id: str = "",
    session_id: str = "",
) -> int:
    """Apply TTL independently of inbox reads and return rows expired."""
    from . import xaacp_stream

    current = time.time() if now is None else float(now)
    where = (
        "WHERE direction='xaacp' AND status='pending' "
        "AND expires_at IS NOT NULL AND expires_at <= ?"
    )
    params: list[object] = [current]
    if message_id:
        where += " AND id=?"
        params.append(str(message_id).strip())
    if session_id:
        where += " AND session_id=?"
        params.append(str(session_id).strip())
    due = conn.execute(
        "SELECT id, session_id, source_session_id, lane_id, sender_actor_id, target_actor_id, "
        "source_project_id, target_project_id FROM messages "
        + where,
        params,
    ).fetchall()
    if not due:
        return 0
    expired = int(
        conn.execute(
            "UPDATE messages SET status='expired', decision_status='expired', "
            "answered_at=COALESCE(answered_at, ?) " + where,
            [current, *params],
        ).rowcount
        or 0
    )
    # #1061: expiry is an OUTCOME for the sender and voids a never-delivered
    # incoming event, in the same transaction as the status change.
    for row in due:
        xaacp_stream.supersede_undelivered(conn, message_id=str(row["id"]), now=current)
        sender = str(row["sender_actor_id"] or "")
        if sender and sender != str(row["target_actor_id"] or "") and _xaacp_is_cross_project(row):
            # 8d84 phase 3: the sender lives in another project's store; the
            # expiry is owed to its receipt there, like any other outcome.
            _xaacp_enqueue_projection(
                conn, row, kind="decision", state="expired", body="", actor_id="", now=current
            )
            continue
        if sender and sender != str(row["target_actor_id"] or ""):
            xaacp_stream.append(
                conn,
                # The SENDER reads outcomes in its own session (8d84 phase 1);
                # this used the target session, so a cross-session sender
                # never saw its message expire.
                session_id=str(row["source_session_id"] or "") or str(row["session_id"] or ""),
                reader_actor_id=sender,
                message_id=str(row["id"]),
                kind=xaacp_stream.EVENT_OUTCOME,
                lane_id=str(row["lane_id"] or ""),
                state="expired",
                now=current,
            )
    return expired


#: The longest a message SUBJECT may be (one line, operator schema).
XAACP_SUBJECT_MAX_CHARS = 120


#: Unicode categories a subject may never contain (r0b2 residual 3):
#: controls (Cc), invisible format characters (Cf), lone surrogates -- invalid
#: scalars that cannot be UTF-8 encoded (Cs), private use (Co), unassigned
#: code points (Cn), line / paragraph separators (Zl / Zp).
_SUBJECT_REFUSED_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})


def _subject_char_refused(ch: str) -> bool:
    """A refused subject character: a refused category, or any space other
    than the ASCII space (NBSP, ideographic, hair, ... look alike or vanish)."""
    import unicodedata

    category = unicodedata.category(ch)
    return category in _SUBJECT_REFUSED_CATEGORIES or (category == "Zs" and ch != " ")


def xaacp_validate_subject(subject) -> tuple[str, str]:
    """THE subject schema: a non-empty string, one line, at most
    XAACP_SUBJECT_MAX_CHARS after trimming. Returns (clean, "") or ("",
    why-refused). Never coerces a bad value into a good one."""
    import unicodedata

    if not isinstance(subject, str):
        return "", "subject is required: a non-empty one-line string"
    if "\n" in subject or "\r" in subject:
        return "", "subject must be a single line (no line breaks)"
    # STRICT (r0b2): no control character of any kind (Cc: tab, NUL, DEL,
    # NEL, ...), no invisible format character (Cf: zero-width, bidi
    # overrides, BOM) and no line/paragraph separator (Zl/Zp). Printable
    # non-ASCII is allowed, NFC-normalised, and counted in code points.
    for ch in subject:
        if _subject_char_refused(ch):
            return "", f"subject must not contain control, invisible or invalid characters (U+{ord(ch):04X})"
    clean = unicodedata.normalize("NFC", subject).strip()
    if not clean:
        return "", "subject is required: a non-empty one-line string"
    if len(clean) > XAACP_SUBJECT_MAX_CHARS:
        return "", f"subject is {len(clean)} characters; at most {XAACP_SUBJECT_MAX_CHARS}"
    return clean, ""


def xaacp_derived_subject(body) -> str:
    """A SENDER-side helper: a subject built from a body's first non-blank line,
    truncated to XAACP_SUBJECT_MAX_CHARS. The send path never calls it (the
    server refuses a send without a subject); senders call it to name their
    own message, and the read side uses it only to DISPLAY a pre-subject
    legacy row (nothing is stored). Deterministic (the same body always
    derives the same subject) and always schema-valid: control / invisible
    characters become spaces, NFC-normalised, whitespace collapsed."""
    import unicodedata

    for line in str(body or "").splitlines():
        line = "".join(" " if _subject_char_refused(ch) else ch for ch in line)
        line = " ".join(unicodedata.normalize("NFC", line).split())
        if line:
            if len(line) > XAACP_SUBJECT_MAX_CHARS:
                return line[: XAACP_SUBJECT_MAX_CHARS - 1].rstrip() + "…"
            return line
    return "(no subject)"


#: #1318 I13: a send's ``metadata`` is at most this many bytes, measured as
#: the widest way a serving surface renders it (ASCII-escaped JSON, compact or
#: indented). With every id-like field at its own bound and the subject at
#: its cap, a message's fixed fields stay well inside XAACP_WAIT_NEXT_MAX_BYTES.
XAACP_METADATA_MAX_BYTES = 4096
#: #1318 I13: each id-like fixed field of a send (session, actors, lane, kind,
#: correlation, reply-to) is at most this many bytes, measured the same way.
XAACP_FIXED_FIELD_MAX_BYTES = 256


def xaacp_field_rendered_bytes(value) -> int:
    """#1318 I13: the widest rendering of one field value (ASCII-escaped JSON,
    compact and indented) -- the measure for every fixed-field bound."""
    try:
        return max(len(json.dumps(value, ensure_ascii=True, sort_keys=True, default=str)),
                   len(json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2, default=str)))
    except (TypeError, ValueError):
        return len(str(value)) * 12


def _xaacp_fixed_field_refusal(*, metadata, **fields) -> dict | None:
    """#1318 I13: refuse a send whose metadata or id-like fixed field is over
    its bound, before anything is written. Never truncates: the sender learns
    which field and its bound."""
    for name, value in fields.items():
        if xaacp_field_rendered_bytes(str(value or "")) > XAACP_FIXED_FIELD_MAX_BYTES:
            return {"ok": False, "status": "invalid", "field": name,
                    "error": f"{name} is too long (at most {XAACP_FIXED_FIELD_MAX_BYTES} bytes as JSON)"}
    if metadata and xaacp_field_rendered_bytes(dict(metadata)) > XAACP_METADATA_MAX_BYTES:
        return {"ok": False, "status": "invalid", "field": "metadata",
                "error": (f"metadata is too large (at most {XAACP_METADATA_MAX_BYTES} bytes as JSON); "
                          "put long content in the body")}
    return None


def _xaacp_row(row: sqlite3.Row) -> dict:
    try:
        metadata = json.loads(row["metadata_json"] or "{}")
    except (TypeError, ValueError):
        metadata = {}
    return {
        "id": row["id"],
        # Stored, or DERIVED for a legacy row (never written back).
        "subject": (str(row["subject"] or "") if "subject" in set(row.keys()) else "")
        or xaacp_derived_subject(row["content"]),
        "protocol": row["protocol"] or _XAACP_PROTOCOL,
        "session_id": row["session_id"],
        "lane_id": row["lane_id"],
        "message_kind": row["message_kind"] or row["category"],
        "body": row["content"],
        "response": row["response"] or "",
        "status": str(row["decision_status"] or row["status"] or "pending"),
        "sender_actor_id": row["sender_actor_id"],
        "target_actor_id": row["target_actor_id"],
        "correlation_id": row["correlation_id"] or row["thread_id"] or row["id"],
        "reply_to_id": row["reply_to_id"],
        "metadata": metadata if isinstance(metadata, dict) else {},
        "wake_requested": bool(row["wake_requested"]),
        "created_at": row["created_at"],
        "answered_at": row["answered_at"],
        "expires_at": row["expires_at"],
        # DRT-12: projected BESIDE "status", never folded into it. A reader can
        # now tell "received, owner working" from silence while `status` is
        # still "pending" -- and the receipt survives the terminal decision.
        "acked_at": row["acked_at"],
        "acked_by": str(row["acked_by"] or ""),
        "ack_body": str(row["ack_body"] or ""),
    }


def _xaacp_addressed_responder_refusal(
    row: sqlite3.Row,
    responder_actor_id: str,
) -> dict | None:
    """THE addressed-responder check -- one home, no rival copy (DRT-12).

    `xaacp_reply` owned this comparison inline; `xaacp_ack` needs the identical
    rule ("only the actor the message is addressed TO may answer it"), and a
    second hand-written copy is how two surfaces drift into disagreeing about
    who a third party is. Lifted verbatim, so both callers refuse the same way.
    """
    if str(row["target_actor_id"] or "") != str(responder_actor_id or "").strip():
        return {
            "ok": False,
            "message_id": str(row["id"]),
            "status": "forbidden",
        }
    return None


#: The actor kinds that legitimately have NO lane, so a blank ``lane_id`` from
#: one of them is not a missing argument (#732, extended by #1007).
#:
#: "seat" and "agent" are the pre-#1007 vocabulary and stay for compatibility.
#: "conductor" and "subagent" are the names #1007 introduced and
#: ``xaacp_directory`` now EMITS: an actor that reports its own kind honestly
#: was being asked for a lane it does not have, which made every send and every
#: inbox read from a conductor or a subagent fail with "XAACP requires explicit
#: lane_id" — the unfollowable-remedy shape #732 exists to prevent, re-created
#: by a vocabulary change that did not reach this set. Measured 2026-09-04 by
#: the three-leg round-trip harness.
#:
#: "lane_worker" is DELIBERATELY ABSENT: a worker's route IS its lane, so a
#: blank lane_id from one is a real omission and must still refuse.
_XAACP_LANELESS_KINDS = frozenset({"seat", "agent", "conductor", "subagent"})


def _xaacp_spans_all_lanes(reader_actor_kind: str, lane_id: str) -> bool:
    """#1022: does this READ cover every lane addressed to the recipient?

    True only when the reader is a positively lane-less kind AND it named no
    lane. Naming a lane is an explicit request and still narrows; a lane worker
    (or an undeclared kind) never reaches here, because a blank lane_id from
    one is already refused as a missing field. Nothing about this predicate
    touches session_id or target_actor_id -- those stay exact everywhere.
    """
    if str(lane_id or "").strip():
        return False
    return str(reader_actor_kind or "").strip().lower() in _XAACP_LANELESS_KINDS


def _xaacp_authority_refusal(project_root: Path) -> dict | None:
    """#1059/#1033: ONE AUTHORITY SELECTION for every door into the local store.

    `xaacp_dispatch` already forwards every mode through `xaacp_authority_for`,
    but the store functions below are also reachable DIRECTLY (approval
    authority records its verdict via `xaacp_reply`). Without this check such a
    caller wrote a local decision while the project was cloud-bound -- the
    fork `remote_authority_for` exists to refuse. `None` means THIS store is
    the authority (unbound project, or gate-side execution); anything else
    refuses, with the unavailable authority's own reason, never a quiet
    `messages: []`.
    """
    authority = xaacp_authority_for(project_root)
    if authority is None:
        return None
    reason = str(getattr(authority, "reason", "") or "").strip()
    if reason:
        return {"ok": False, "status": "unavailable", "error": reason}
    return {
        "ok": False,
        "status": "not_authority",
        "error": (
            "this local XAACP store is not the authority for this cloud-bound "
            "project; call through ai_msg (xaacp_dispatch), which forwards to it"
        ),
    }


#: Read-ledger prefix for OUTCOME entries (#1059). Keyed on the SENDER and the
#: STATE, so an ack and the later decision are two announcements, and the
#: replier's own `xaacp:` reads can never hide the sender's answer.
_XAACP_OUTCOME_READ_PREFIX = "xaacp-outcome:"
#: wait_next's own once-ledger for outcomes (it has no rowid cursor to advance).
_XAACP_OUTCOME_WAIT_PREFIX = "xaacp-wait-outcome:"


def _xaacp_outcome_state(row: sqlite3.Row) -> str:
    """The sender-visible state of a message it sent, or "" if nothing to say.

    `canceled` is deliberately absent: only the SENDER can cancel, so
    announcing it back to that sender reports its own action as news.
    """
    return _xaacp_stream_states.outcome_state(
        str(row["decision_status"] or row["status"] or "pending"), row["acked_at"]
    )


def _xaacp_entry(row: sqlite3.Row, *, reader_actor_id: str, kind: str, state: str = "") -> dict:
    entry = _xaacp_row(row)
    entry["entry_kind"] = kind
    entry["reader_actor_id"] = reader_actor_id
    entry["thread_id"] = entry["correlation_id"]
    if "seq" in set(row.keys()):
        # #1061: the event's position in the ONE ordered stream, assigned at
        # APPEND time. Delivery is its own fact, reported beside it.
        entry["cursor"] = int(row["seq"])
        entry["delivered_at"] = row["delivered_at"]
        entry["origin"] = str(row["origin"] or "agent")
        entry["causal_ref"] = str(row["causal_ref"] or "")
        if "claim_id" in set(row.keys()):
            entry["claim_id"] = str(row["claim_id"] or "")
            entry["claim_lease_expires_at"] = row["claim_lease_expires_at"]
            entry["reclaim_count"] = int(row["reclaim_count"] or 0)
    if kind == "outcome":
        entry["outcome_state"] = state
        entry["state_at"] = (
            row["acked_at"] if state == "acked" else (row["answered_at"] or row["acked_at"])
        ) or row["created_at"]
        entry["notice_id"] = f"{row['id']}:outcome:{state}"
    else:
        entry["state_at"] = row["created_at"]
        entry["notice_id"] = row["id"]
    return entry


def _xaacp_stream_entry(row: sqlite3.Row, *, reader_actor_id: str) -> dict:
    kind = str(row["event_kind"])
    if kind == "system":
        return _xaacp_system_entry(row, reader_actor_id=reader_actor_id)
    return _xaacp_entry(
        row,
        reader_actor_id=reader_actor_id,
        kind=kind,
        state=str(row["event_state"] or "") if kind == "outcome" else "",
    )


def _xaacp_system_entry(row: sqlite3.Row, *, reader_actor_id: str) -> dict:
    """An AIOS system notice on the stream (notice_bus): server-authored, so
    it carries no sender, no message fields and no peer text."""
    notice_id = str(row["stream_message_id"] or "")
    return {
        "id": notice_id,
        "notice_id": notice_id,
        "entry_kind": "system",
        "notice_kind": str(row["notice_kind"] or ""),
        "source": str(row["notice_source"] or ""),
        "headline": str(row["notice_headline"] or ""),
        "body": str(row["notice_body"] or ""),
        "subject_ref": str(row["notice_subject_ref"] or ""),
        "created_at": row["event_created_at"],
        "state_at": row["event_created_at"],
        "session_id": str(row["stream_session_id"] or ""),
        "reader_actor_id": reader_actor_id,
        "cursor": int(row["seq"]),
        "delivered_at": row["delivered_at"],
        "origin": str(row["origin"] or "system"),
        "causal_ref": "",
        "claim_id": str(row["claim_id"] or ""),
        "claim_lease_expires_at": row["claim_lease_expires_at"],
        "reclaim_count": int(row["reclaim_count"] or 0),
    }


#: The stall watchdog runs on every claim/park pass of the sender, at most this
#: often per (store, session, actor) unless a warning has fallen due since.
_STALL_SWEEP_MIN_INTERVAL_SECONDS = 15.0
_STALL_LAST_SWEEP: dict[tuple[str, str, str], tuple[float, float | None]] = {}


def _xaacp_stall_sweep(project_root: Path, conn: sqlite3.Connection, *, session_id: str, actor_id: str,
                       now: float) -> None:
    """Publish this sender's due stalled-request warnings (xaacp_stall_watch),
    in the caller's transaction. Throttled; never raises."""
    key = (str(_db_path(project_root)), str(session_id), str(actor_id))
    last = _STALL_LAST_SWEEP.get(key)
    if last is not None:
        scanned_at, next_due = last
        if 0 <= now - scanned_at < _STALL_SWEEP_MIN_INTERVAL_SECONDS and (next_due is None or now < next_due):
            return
    try:
        from . import xaacp_stall_watch as _stall

        _due, next_due = _stall.scan(
            conn, session_id=session_id, sender_actor_id=actor_id, cfg=_stall.config(project_root),
            now=now, write=True,
        )
        _STALL_LAST_SWEEP[key] = (now, next_due)
    except Exception:  # noqa: BLE001 -- a warning rail never breaks a delivery
        logger.debug("xaacp stall sweep failed", exc_info=True)


def xaacp_stream_release_claims(
    project_root: Path, *, session_id: str, actor_id: str, claim_ids: list[str]
) -> int:
    """End NOW the rail claims this reader took but did not render (they did
    not fit one tool result), so the next tool result or wait_next takes
    them at once. Local store only: on a cloud-bound project they lapse with
    their lease. Returns rows released; never raises."""
    ids = [c for c in dict.fromkeys(str(x or "").strip() for x in claim_ids or []) if c]
    if not ids:
        return 0
    try:
        if xaacp_authority_for(project_root) is not None:
            return 0
        marks = ",".join("?" * len(ids))
        with _connect(project_root) as conn:
            released = conn.execute(
                "UPDATE xaacp_stream SET claim_lease_expires_at=? WHERE session_id=? AND reader_actor_id=? "
                f"AND delivered_at IS NULL AND claim_id IN ({marks})",
                (time.time(), session_id, actor_id, *ids),
            ).rowcount
            conn.commit()
        return int(released or 0)
    except Exception:  # noqa: BLE001 -- they lapse with their lease instead
        logger.debug("xaacp claim release failed", exc_info=True)
        return 0


def xaacp_wake_is_stale(conn: sqlite3.Connection):
    """The MCP Events worker's ``is_stale``: a wake is pointless once its
    recipient has NO undelivered incoming event left in that session -- the
    message reached it on a tool result (or a wait_next) already, so the
    chat is not woken for it (operator 2026-11-16)."""

    def stale(subscription: sqlite3.Row, newest_message_id: str) -> bool:
        msg = conn.execute(
            "SELECT target_actor_id FROM messages WHERE id=? LIMIT 1", (str(newest_message_id or ""),)
        ).fetchone()
        if msg is None:
            return False
        still_open = conn.execute(
            "SELECT 1 FROM xaacp_stream WHERE session_id=? AND reader_actor_id=? AND event_kind='incoming' "
            "AND delivered_at IS NULL AND superseded_at IS NULL AND abandoned_at IS NULL LIMIT 1",
            (str(subscription["session_id"] or ""), str(msg[0] or "")),
        ).fetchone()
        return still_open is None

    return stale


def _xaacp_incoming_was_read(conn: sqlite3.Connection, row: sqlite3.Row, actor_id: str) -> bool:
    """Has THIS actor read this incoming message? One fact: its read mark.

    READ is not DELIVERED, not DECIDED, not SETTLED -- each is its own word.
    Three shipped tests pin the first of those (test_delivery_does_not_mark_
    read_or_decide, test_rail_surfacing_does_not_hide_an_undecided_message,
    test_notice_does_not_mark_read_or_decide): the rail REPORTING a message
    to an actor is not that actor READING it. A draft of this helper counted
    `delivered_at` as read and flipped all three by implication; that would
    be a product decision about what the rail's surfacing means, taken in a
    helper. So: read means the actor marked it read (`msg_reads`, the same
    key `xaacp_inbox` writes), and nothing else.
    """
    seen = conn.execute(
        "SELECT 1 FROM msg_reads WHERE message_id=? AND role=?",
        (row["id"], "xaacp:" + actor_id),
    ).fetchone()
    return seen is not None


def _xaacp_read_entries(
    conn: sqlite3.Connection,
    *,
    session_id: str,
    actor_id: str,
    lane_id: str,
    span_all_lanes: bool,
    unread_only: bool,
    limit: int,
    pending_only: bool = False,
    message_id: str = "",
) -> tuple[list[dict], list[dict], int]:
    """THE XAACP READ MODEL (#1059 -> #1061): (incoming, outcome) for one actor.

    Both lists are projections of the ONE ordered stream (`xaacp_stream`), in
    stream order -- the very events wait_next claims. NOTHING HERE WRITES: not
    delivery, not read. `unread_only` keeps its #1059 meaning: incoming still
    OUTSTANDING (the decision, not the read flag, decides) and outcomes in
    their CURRENT state not yet read by this actor; without it this is the
    full history. Identity axes stay exact: session exact, actor exact, lane
    as the inbox rule (#1022).
    """
    from . import xaacp_stream

    capped = max(1, min(int(limit), 500))
    rows = xaacp_stream.history(
        conn,
        session_id=session_id,
        actor_id=actor_id,
        lane_id=lane_id,
        span_all_lanes=span_all_lanes,
        limit=0,
    )
    # (is_incoming, entry) in STREAM order: one candidate sequence.
    eligible: list[tuple[bool, dict]] = []
    only_id = str(message_id or "").strip()
    for row in rows:
        if only_id and str(row["id"]) != only_id:
            # An explicit message_id selects that one message's entries, on
            # this reader's own stream only -- never silently ignored, so a
            # new message is reachable behind any backlog and any cap.
            continue
        if row["event_kind"] == xaacp_stream.EVENT_INCOMING:
            # UNREAD MEANS UNREAD (design decision 2026-09-22). This used to
            # filter on the DECISION -- "unread" hid decided messages and kept
            # showing read-but-pending ones, so ten-day-old reviews the actor
            # had already been handed came back under `unread_only=True`.
            # READ is: this actor marked it read, OR the rail already delivered
            # it to this actor. PENDING is a different word; it stays on each
            # entry as `status` and no longer steers this filter.
            if unread_only and _xaacp_incoming_was_read(conn, row, actor_id):
                continue
            # PENDING MEANS PENDING: undecided. Its own predicate, composable
            # with `unread_only` (both set = unread AND undecided), and the
            # only place decision state steers this read model.
            if pending_only and str(row["decision_status"] or row["status"] or "pending") in _XAACP_TERMINAL:
                continue
            eligible.append((True, _xaacp_stream_entry(row, reader_actor_id=actor_id)))
            continue
        state = str(row["event_state"] or "")
        # #1193: PENDING MEANS NO TERMINAL OUTCOME, for EVERY entry kind. An
        # outcome of a message I sent that already reached a terminal state is
        # settled; leaving it in crowded the pending requests out of the cap
        # and listed settled work as pending. A still-pending sent message
        # (its outcome is only `acked`) stays.
        if pending_only and str(row["decision_status"] or row["status"] or "pending") in _XAACP_TERMINAL:
            continue
        if unread_only:
            if state != _xaacp_outcome_state(row):
                continue  # overtaken by a later state of the same message
            seen = conn.execute(
                "SELECT 1 FROM msg_reads WHERE message_id=? AND role=?",
                (row["id"], f"{_XAACP_OUTCOME_READ_PREFIX}{actor_id}:{state}"),
            ).fetchone()
            if seen:
                continue
        eligible.append((False, _xaacp_stream_entry(row, reader_actor_id=actor_id)))
    # A MAILBOX READS OLDEST -> NEWEST, and a cap takes the FRONT of the queue
    # (design decision 2026-09-22: the query reads bottom-up so unread messages
    # show up in order). History keeps the tail, as before. Either way the
    # cut is COUNTED, not hidden: a capped read that looks exhaustive is the
    # partial-as-complete shape Article X forbids, so the caller is told how
    # much it did not see and can widen instead of concluding "that is all".
    #
    # ONE CAP OVER ONE STREAM (r0b2 release hold 352f7557-02f). Incoming and
    # outcomes are filtered into ONE list in stream order and the cap is
    # applied ONCE. Capping each kind separately returned up to 2*limit
    # entries -- not the front of the stream -- and counted `dropped` per
    # bucket.
    dropped = max(0, len(eligible) - capped)
    kept = eligible[:capped] if unread_only else eligible[-capped:]
    incoming = [entry for is_incoming, entry in kept if is_incoming]
    outcomes = [entry for is_incoming, entry in kept if not is_incoming]
    return incoming, outcomes, dropped


def xaacp_send(
    project_root: Path,
    *,
    session_id: str,
    sender_actor_id: str,
    target_actor_id: str,
    lane_id: str,
    message_kind: str,
    body: str,
    sender_actor_kind: str = "",
    correlation_id: str = "",
    reply_to_id: str = "",
    metadata: dict | None = None,
    wake: bool = False,
    ttl_seconds: float | None = None,
    target_route_state: str = "live",
    origin: str = "agent",
    causal_ref: str = "",
    source_session_id: str = "",
    source_project_id: str = "",
    target_project_id: str = "",
    source_project_reason: str = "",
    message_id: str = "",
    cross_project_grant: CrossProjectGrant | None = None,
    effect_digest: str = "",
    subject: str = "",
    nickname_pin: "_NicknamePin | None" = None,
    delivery_class: str = "",
) -> dict:
    """Persist one actor-attributed XAACP message on an exact route.

    ``delivery_class`` (#1309 r2) is server-derived by the dispatcher
    (:func:`_xaacp_send_delivery_class`) and stored on the incoming stream
    row; '' = read-on-render. An unknown value is refused, never coerced.

    ``nickname_pin``: a nickname send's captured holder, revalidated HERE
    before this store's message row is written -- a changed holder or a
    nickname that became an actor id ABORTS (status 'aborted'), never
    substitutes. On a cross-project send the source receipt may already exist
    by then; the caller settles it failed with the abort reason.

    8d84 phase 3: a cross-project pair is written only with a
    `cross_project_grant` covering exactly (source project, target project,
    target session, this root). With a grant, `message_id` is the id the
    dispatcher already stamped on the sender's receipt, so both stores carry
    ONE id; without a grant any supplied `message_id` is ignored.

    8d84fdea-4e9 phase 1: `session_id` is the TARGET session; `source_session_id`
    is the session the sender is bound to (empty = the same session). The
    dispatcher sets it from the derived caller route; a direct caller of this
    function is an operator surface that already resolved its own route.

    8d84 phase 2B: `source_project_id` / `target_project_id` are canonical
    ProjectBinding.project_id values from project_binding_resolver ('' =
    unresolved, never "same"); `source_project_reason` is the resolver's
    discriminated reason when the source is unresolved, recorded in the audit.
    The dispatcher derives all three; nothing here accepts them from metadata.

    #1061: the message is appended to the ONE ordered stream for its target in
    the same transaction. ``target_route_state`` is what the dispatcher proved
    about the target's transport attachment; anything but ``live`` still
    QUEUES durably to the actor and reports ``delivery='deferred'`` -- a
    restart may drop a route, never the mailbox.
    """
    # #732: A SEAT HAS NO LANE. xaacp_directory rosters every seat with
    # lane_id="", so demanding one from EVERY sender made the remedy that the
    # seat refusal NAMES unfollowable -- it names no lane_id, and the caller it
    # names it to cannot supply one. The lane belongs to a WORKER, whose route
    # IS the lane; xaacp_inbox already conditions its lane check the same way,
    # and #640 applied the identical reasoning to the TARGET resolver. Only the
    # sender-side validation was left behind.
    #
    # UNKNOWN STAYS REQUIRED. The skip applies only to a kind positively known
    # to be lane-less, so a caller that forgets to declare its kind keeps the
    # old stricter behaviour instead of silently loosening it.
    invalid = _xaacp_send_preflight(
        session_id=session_id,
        sender_actor_id=sender_actor_id,
        sender_actor_kind=sender_actor_kind,
        target_actor_id=target_actor_id,
        lane_id=lane_id,
        message_kind=message_kind,
        body=body,
        ttl_seconds=ttl_seconds,
    )
    if invalid:
        return invalid
    from . import xaacp_stream as _xs_class

    if delivery_class not in _xs_class.DELIVERY_CLASSES:
        return {"ok": False, "status": "invalid", "field": "delivery_class",
                "error": "unknown delivery class"}
    # SUBJECT: required of EVERY sender, internal producers included, and
    # validated (never coerced). The server never derives one: a sender that
    # wants a body-derived subject derives it itself (xaacp_derived_subject).
    subject, problem = xaacp_validate_subject(subject)
    if problem:
        return {"ok": False, "status": "invalid", "field": "subject", "error": problem}
    # #1318 I13: every other fixed field is bounded too, so no stored message
    # carries a fixed field that cannot fit a read page.
    oversized = _xaacp_fixed_field_refusal(
        metadata=metadata, session_id=session_id, sender_actor_id=sender_actor_id,
        target_actor_id=target_actor_id, lane_id=lane_id, message_kind=message_kind,
        correlation_id=correlation_id, reply_to_id=reply_to_id,
    )
    if oversized is not None:
        return oversized
    refused = _xaacp_authority_refusal(project_root)
    if refused is not None:
        return refused
    aborted = _xaacp_nickname_pin_refusal(nickname_pin, scope_root=Path(project_root), roots=(Path(project_root),))
    if aborted is not None:
        return aborted
    # #1324 r2 I4 / r3 I5: an operator-reader entry is re-judged at the
    # authoritative append, INSIDE the append's own critical section below
    # (_xaacp_operator_publication_check): every publisher, the approved held
    # send included, and no window between the check and the commit.
    operator_target = _xaacp_is_operator_reader(target_actor_id)
    operator_hold, pending_operator_audit = _xaacp_operator_publication_hold(project_root)
    session_id = str(session_id).strip()
    sender_actor_id = str(sender_actor_id).strip()
    target_actor_id = str(target_actor_id).strip()
    lane_id = str(lane_id).strip()
    message_kind = str(message_kind).strip()
    reply_to_id = str(reply_to_id or "").strip()
    requested_correlation = str(correlation_id or "").strip()
    now = time.time()
    source_session = str(source_session_id or "").strip() or session_id
    source_project = str(source_project_id or "").strip()
    target_project = str(target_project_id or "").strip()
    # 8d84 phase 3: the grant opens the floor for EXACTLY its own pair --
    # both ids canonical, different, and matching this target session and this
    # store. Anything else (no grant, another pair, a mixed pair) keeps the
    # phase-2 floor below closed.
    grant_open = (
        cross_project_grant is not None
        and bool(source_project)
        and bool(target_project)
        and source_project != target_project
        and cross_project_grant.covers(
            source_project_id=source_project,
            target_project_id=target_project,
            target_session_id=session_id,
            target_root=Path(project_root),
        )
    )
    stamped = str(message_id or "").strip()
    message_id = stamped if (grant_open and stamped) else str(uuid4())[:12]

    expires_at: float | None = None
    if ttl_seconds is not None:
        try:
            ttl = float(ttl_seconds)
        except (TypeError, ValueError):
            return {
                "ok": False,
                "status": "invalid",
                "error": "ttl_seconds must be a finite non-negative number",
            }
        if ttl < 0 or ttl == float("inf") or ttl == float("-inf") or ttl != ttl:
            return {
                "ok": False,
                "status": "invalid",
                "error": "ttl_seconds must be a finite non-negative number",
            }
        expires_at = now + ttl

    # THE PHASE-2 WRITE FLOOR (8d84, r0b2 7f9bc8df-779). This function is the
    # production write, so "no dispatcher path opens it" is not enough: a NEW
    # message whose two ends are provably in different projects, or pair a
    # canonical id with an unresolved one, is refused HERE, before any INSERT,
    # for every caller. Blank + blank stays the unregistered same-project
    # compatibility state; the same canonical id on both ends is allowed. There
    # is deliberately no bypass parameter: phase 3 opens it only for an
    # internal CrossProjectGrant minted from an ok require_cross_project_session
    # decision for exactly this pair (grant_open above). The refusal does not
    # depend on any stored row, so it reveals nothing about which threads exist.
    src_end = XaacpAddress(project_id=source_project, session_id=source_session, actor_id=sender_actor_id)
    tgt_end = XaacpAddress(project_id=target_project, session_id=session_id, actor_id=target_actor_id)
    crosses = src_end.same_project(tgt_end) is False or bool(source_project) != bool(target_project)
    if crosses and not grant_open:
        _audit_event(
            project_root,
            source_session,
            action_kind="xaacp_cross_project_refused",
            target_entity=target_actor_id,
            payload={
                "source_project_id": source_project,
                "target_project_id": target_project,
                "source_project_reason": str(source_project_reason or ""),
                "reply_to_id": reply_to_id,
                "phase": "8d84 phase 2: no cross-project XAACP until phase 3",
            },
            event_kind="stream_send",
        )
        return {
            "ok": False,
            "status": "forbidden",
            "reason": "cross_project_not_open",
            "error": (
                "the two ends of this message are not proven to be one project; "
                "cross-project XAACP is not open"
            ),
        }

    with operator_hold, _connect(project_root) as conn:
        if operator_target:
            stale = _xaacp_operator_publication_check(
                project_root, conn, operator_hold, pending_operator_audit,
                session_id=session_id, sender_actor_id=sender_actor_id, target_actor_id=target_actor_id,
            )
            if stale is not None:
                return stale
        correlation = requested_correlation or message_id
        if reply_to_id:
            # The parent is either a mailbox row in this store, or -- for a
            # cross-project reply back to the ORIGINAL sender -- that sender's
            # receipt here (direction='xaacp_out'), which carries the same id,
            # endpoints and project ids as the mailbox row in the other store.
            parent = conn.execute(
                "SELECT id, session_id, source_session_id, lane_id, sender_actor_id, "
                "target_actor_id, correlation_id, thread_id, source_project_id, "
                "target_project_id FROM messages "
                "WHERE id=? AND direction IN ('xaacp', ?)",
                (reply_to_id, _XAACP_OUT_DIRECTION),
            ).fetchone()
            # REPLY PINNING (8d84fdea-4e9 §2, r0b 8373e83c-c3d). A reply's two
            # endpoints must be its parent's two endpoints -- session AND actor
            # AND lane, typed as XaacpAddress -- and it may not choose a
            # sibling session, a third actor or another lane.
            #
            # ORDER IS THE SECURITY PROPERTY. Visibility is decided FIRST, on
            # the caller's DERIVED source endpoint only: a caller that is not
            # one of the parent's two endpoints gets the byte-identical answer
            # a nonexistent parent gets. Checking the requested target session
            # first (as the first cut did) let a foreign-session caller pass
            # that check, fail later as `forbidden`, and so tell a real thread
            # from a phantom. Only once the caller is a visible participant may
            # a malformed reply be told why (`forbidden`).
            invisible = {"ok": False, "status": "not_found", "message_id": reply_to_id}
            if parent is None:
                return invisible
            p_lane = str(parent["lane_id"] or "")
            p_target_session = str(parent["session_id"] or "")
            p_source_session = str(parent["source_session_id"] or "") or p_target_session
            p_source_project = str(parent["source_project_id"] or "").strip()
            p_target_project = str(parent["target_project_id"] or "").strip()
            parent_source = XaacpAddress(
                project_id=p_source_project,
                session_id=p_source_session,
                actor_id=str(parent["sender_actor_id"] or "").strip(),
                lane_id=p_lane,
            )
            parent_target = XaacpAddress(
                project_id=p_target_project,
                session_id=p_target_session,
                actor_id=str(parent["target_actor_id"] or "").strip(),
                lane_id=p_lane,
            )
            reply_source = XaacpAddress(
                project_id=source_project,
                session_id=source_session,
                actor_id=sender_actor_id,
                lane_id=lane_id,
            )
            reply_target = XaacpAddress(
                project_id=target_project,
                session_id=session_id,
                actor_id=target_actor_id,
                lane_id=lane_id,
            )
            # Visibility is (session, actor) -- project sameness is a separate
            # question, asked next, so a blank id is never compared as a value.
            if not any(reply_source.same_endpoint(p) for p in (parent_source, parent_target)):
                return invisible
            # CROSS-PROJECT THREADS REFUSE UNTIL PHASE 3 (8d84 phase 2B,
            # done-when 5). A parent whose two ends are not PROVEN to be one
            # project -- two different canonical ids, or one canonical and one
            # unresolved -- is a thread across a project boundary, and so is a
            # reply from a caller whose canonical project differs from the
            # parent's. Phase 2 opens no cross-project path; phase 3 will, only
            # through require_cross_project_session. Both parent ends blank is
            # the unregistered same-project compatibility state: the mailbox
            # (this one project's store) is its scope -- blank is not proof,
            # and it is not consulted as proof here.
            parent_same = parent_source.same_project(parent_target)
            mixed_parent = bool(p_source_project) != bool(p_target_project)
            caller_vs_parent = [
                reply_source.same_project(p) for p in (parent_source, parent_target)
            ]
            # Phase 3: a thread between two canonical projects is followable
            # ONLY under a grant for exactly that pair (the dispatcher re-ran
            # authority in THIS direction to mint it). A mixed thread never is.
            granted_thread = (
                grant_open
                and not mixed_parent
                and {p_source_project, p_target_project} == {source_project, target_project}
            )
            if not granted_thread and (
                parent_same is False or mixed_parent or False in caller_vs_parent
            ):
                _audit_event(
                    project_root,
                    source_session,
                    action_kind="xaacp_cross_project_refused",
                    target_entity=target_actor_id,
                    payload={
                        "reply_to_id": reply_to_id,
                        "parent_source_project_id": p_source_project,
                        "parent_target_project_id": p_target_project,
                        "caller_project_id": source_project,
                        "caller_project_reason": str(source_project_reason or ""),
                        "phase": "8d84 phase 2: no cross-project XAACP until phase 3",
                    },
                    event_kind="stream_send",
                )
                return {
                    "ok": False,
                    "status": "forbidden",
                    "reason": "cross_project_not_open",
                    "error": (
                        "this thread crosses a project boundary (its endpoints are not "
                        "proven to be one project); cross-project XAACP is not open"
                    ),
                    "message_id": reply_to_id,
                }
            if p_lane != lane_id:
                return {
                    "ok": False,
                    "status": "forbidden",
                    "error": "XAACP replies cannot cross lane routes",
                    "message_id": reply_to_id,
                }
            # THE INVARIANT (r0b ruling 4ce0409e-5c0): reply pair == parent
            # endpoint pair (unordered); caller source must be one parent
            # endpoint; target must be the other; self-send forbidden. It is
            # thread membership, not alternation: the original sender may
            # follow up along its own pair (the pre-phase-1 same-session law),
            # and a cross-session follow-up still re-runs the messaging
            # authority against its target session in the dispatcher. Do not
            # describe this as "a reply reverses endpoints" -- that is stronger
            # than the law and was ruled out.
            # Compared on route_key (session, actor, lane): project sameness was
            # settled above, and a blank id must never be compared as a value.
            reply_keys = {reply_source.route_key(), reply_target.route_key()}
            if reply_source.route_key() == reply_target.route_key() or reply_keys != {
                parent_source.route_key(),
                parent_target.route_key(),
            }:
                return {
                    "ok": False,
                    "status": "forbidden",
                    "error": "XAACP reply endpoints must be the parent's two endpoints",
                    "message_id": reply_to_id,
                }
            parent_correlation = str(
                parent["correlation_id"] or parent["thread_id"] or parent["id"]
            ).strip()
            if requested_correlation and requested_correlation != parent_correlation:
                return {
                    "ok": False,
                    "status": "invalid",
                    "error": "correlation_id cannot fork an in_reply_to thread",
                    "message_id": reply_to_id,
                    "correlation_id": parent_correlation,
                }
            correlation = parent_correlation

        try:
            conn.execute(
                "INSERT INTO messages "
                "(id, lane_id, session_id, direction, category, content, status, "
                "created_at, protocol, message_kind, sender_actor_id, target_actor_id, "
                "correlation_id, reply_to_id, metadata_json, wake_requested, expires_at, "
                "thread_id, source_session_id, source_project_id, target_project_id, "
                "effect_digest, subject) "
                "VALUES (?, ?, ?, 'xaacp', ?, ?, 'pending', "
                "?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    message_id,
                    lane_id,
                    session_id,
                    message_kind,
                    str(body),
                    now,
                    _XAACP_PROTOCOL,
                    message_kind,
                    sender_actor_id,
                    target_actor_id,
                    correlation,
                    reply_to_id,
                    json.dumps(dict(metadata or {}), sort_keys=True, default=str),
                    1 if wake else 0,
                    expires_at,
                    correlation,
                    source_session,
                    source_project,
                    target_project,
                    # Only a granted cross-project write carries an effect
                    # digest; it is proof material for the sender's receipt.
                    str(effect_digest or "") if grant_open else "",
                    subject,
                ),
            )
        except sqlite3.IntegrityError:
            if not grant_open:
                raise
            conn.rollback()
            # WHAT DID THE KEY COLLIDE WITH? (r0b2 439ca4c7-367). Only a void
            # marker proves reconciliation claimed this id; that, and only
            # that, is delivery_voided. Anything else is a CONFLICT the
            # database did not explain -- reported as such, never turned into
            # "undelivered" for the sender.
            clash = conn.execute(
                "SELECT direction FROM messages WHERE id=?", (message_id,)
            ).fetchone()
            if clash is not None and str(clash["direction"]) == _XAACP_VOID_DIRECTION:
                return {
                    "ok": False,
                    "status": "void",
                    "reason": "delivery_voided",
                    "message_id": message_id,
                    "error": "this delivery attempt was already judged undelivered; nothing was written",
                }
            return {
                "ok": False,
                "status": "conflict",
                "reason": "delivery_conflict",
                "message_id": message_id,
                "error": "the target already holds a different row under this message id; nothing was written",
            }
        from . import xaacp_stream

        stream_cursor = xaacp_stream.append(
            conn,
            session_id=session_id,
            reader_actor_id=target_actor_id,
            message_id=message_id,
            kind=xaacp_stream.EVENT_INCOMING,
            lane_id=lane_id,
            now=now,
            # SERVER-SET provenance: the dispatcher never forwards a caller
            # value here; an operator surface calls xaacp_send directly.
            origin=origin,
            causal_ref=causal_ref,
            delivery_class=delivery_class,
        )
        # #1226 Lane 1: nudge a subscribed ChatGPT Work chat (MCP Events). A HINT,
        # written in this same transaction inside SAVEPOINT wake: any failure is
        # contained and only degrades the wake; the message above commits anyway --
        # an unimportable wake module included (r0b1 74ca81ac-796).
        wake_degraded: list[str] = []

        def _wake_degraded(exc: BaseException) -> None:
            wake_degraded.append(type(exc).__name__)
            logger.warning("XAACP MCP Events wake degraded for message %s: %s", message_id, type(exc).__name__)

        wake_events = 0
        try:
            from .mcp_events_store import note_message_fail_open
        except Exception as exc:  # noqa: BLE001 - an optional feature never blocks a send
            _wake_degraded(exc)
        else:
            wake_events = note_message_fail_open(
                conn,
                session_id=session_id,
                recipient_actor_id=target_actor_id,
                sender_actor_id=sender_actor_id,
                message_id=message_id,
                now=now,
                wake=bool(wake),
                on_error=_wake_degraded,
            )
        conn.commit()
    route_state = str(target_route_state or "live").strip() or "live"
    delivery = "immediate" if route_state == "live" else "deferred"
    if wake_events:
        # 2026-11-16 (Argus): a subscribed ChatGPT chat gets the message only when
        # a woken run reads it. "immediate" claimed a delivery that had not
        # happened. wake_events counts subscriptions whose outbox row was
        # ENQUEUED (opened or coalesced) here; no POST has happened yet, so the
        # honest answer is "wake_queued" (bd1e0f2a0 said "wake_sent": Argus BLOCK).
        # Claimed / posted / accepted / redeemed are read later, per message.
        delivery = "wake_queued"

    wake_queued = False
    mailbox_id = 0
    if wake:
        try:
            from .lane_mailbox_store import LaneMailboxStore
            from .session_lane_agents_store import SessionLaneAgentsStore

            exact_worker = next(
                (
                    worker
                    for worker in SessionLaneAgentsStore().get_lane_agents(
                        project_root, session_id
                    )
                    if str(worker.get("worker_id") or "") == target_actor_id
                    and str(worker.get("lane_id") or "") == lane_id
                ),
                None,
            )
            if exact_worker is not None:
                mailbox_id = LaneMailboxStore().put(
                    project_root,
                    worker_id=target_actor_id,
                    session_id=session_id,
                    prompt=str(body),
                    author_session_id=session_id,
                    protocol=_XAACP_PROTOCOL,
                    message_id=message_id,
                    correlation_id=correlation,
                    sender_actor_id=sender_actor_id,
                    target_actor_id=target_actor_id,
                    lane_id=lane_id,
                    message_kind=message_kind,
                )
                wake_queued = bool(mailbox_id)
        except Exception:
            logger.exception("XAACP wake projection failed for message %s", message_id)

    audit_payload = {
        "protocol": _XAACP_PROTOCOL,
        "message_id": message_id,
        "session_id": session_id,
        "lane_id": lane_id,
        "message_kind": message_kind,
        "sender_actor_id": sender_actor_id,
        "target_actor_id": target_actor_id,
        "correlation_id": correlation,
        "reply_to_id": reply_to_id,
        "wake_requested": bool(wake),
        "wake_queued": wake_queued,
        "wake_events": wake_events,
        "wake_degraded": wake_degraded[0] if wake_degraded else "",
        "mailbox_id": mailbox_id,
        "expires_at": expires_at,
        "stream_cursor": stream_cursor,
        "target_route_state": route_state,
        "delivery": delivery,
        "source_session_id": source_session,
        "source_project_id": source_project,
        "target_project_id": target_project,
        "source_project_reason": str(source_project_reason or ""),
    }
    _audit_event(
        project_root,
        session_id,
        action_kind="xaacp_send",
        target_entity=target_actor_id,
        payload=audit_payload,
        event_kind="stream_send",
    )
    if source_session != session_id and not grant_open:
        # BOTH ENDS AUDITED (8d84fdea-4e9 §4): the target session's row above
        # says a foreign message was admitted; the source session's row says
        # who sent it and where. One without the other is half a trail.
        # (Cross-project: the source's row is written in the SOURCE store by
        # the dispatcher; writing it here would file it in the wrong project.)
        _audit_event(
            project_root,
            source_session,
            action_kind="xaacp_send",
            target_entity=target_actor_id,
            payload={**audit_payload, "cross_session": True, "target_session_id": session_id},
            event_kind="stream_send",
        )
    result = {
        "ok": True,
        "message_id": message_id,
        "correlation_id": correlation,
        "source_session_id": source_session,
        "status": "pending",
        # wake_queued is the LANE-MAILBOX projection only (a lane worker target);
        # wake_events is how many subscribed chats (MCP Events) were woken.
        "wake_queued": wake_queued,
        "wake_events": wake_events,
        "wake_degraded": wake_degraded[0] if wake_degraded else "",
        "mailbox_id": mailbox_id,
        "expires_at": expires_at,
        "stream_cursor": stream_cursor,
        "delivery": delivery,
        "target_route_state": route_state,
    }
    if delivery == "wake_queued":
        result["delivery_note"] = (
            f"a wake is queued for {wake_events} subscribed chat(s); the gate's delivery "
            "worker POSTs it, and the message is delivered when a woken run calls "
            "ai_wake_resume and reads it. Reading this message back (xaacp_read) shows "
            "each wake as queued, claimed, post_failed, accepted_unredeemed or redeemed"
        )
    elif delivery == "deferred":
        result["delivery_note"] = (
            "queued to the durable actor mailbox; the target's route is "
            f"{route_state!r}, so it is delivered on that actor's next read "
            "(wait_next / inbox / next tool-result notice)"
        )
    return result


def xaacp_inbox(
    project_root: Path,
    *,
    session_id: str,
    target_actor_id: str,
    lane_id: str,
    unread_only: bool = True,
    mark_read: bool = False,
    reader_actor_kind: str = "",
    limit: int = 50,
    pending_only: bool = False,
    message_id: str = "",
    agent_read: bool = False,
) -> dict:
    """Read one exact XAACP route; never broaden across any identity axis.

    ``message_id`` narrows the read to that one message's own entries.
    ``agent_read`` (the ai_msg door only): the AGENT got the full text, so
    the returned messages are server-delivered and received as well as read.

    TWO WORDS, TWO PREDICATES (design decision 2026-09-22). `unread_only`:
    this actor has not read it (no read mark). `pending_only`: no terminal
    decision yet. They compose. Neither hides history; `unread_only=False,
    pending_only=False` is the full stream. Oldest first; `limit` takes the
    front of the queue and the reply says when it cut.
    """
    # #732, READ side: the same rule as the send path. A SEAT has no lane, so
    # requiring one to read its OWN mailbox locked the seat out of the very
    # messages the remedy told it to exchange -- the send was accepted and then
    # unreadable, which is a worse shape than refusing the send outright.
    # Unknown kind stays strict; the route's lane scoping for WORKERS is
    # enforced by the caller-vs-requested lane check in the dispatcher and is
    # untouched here.
    required = {
        "session_id": session_id,
        "target_actor_id": target_actor_id,
    }
    if str(reader_actor_kind or "").strip().lower() not in _XAACP_LANELESS_KINDS:
        required["lane_id"] = lane_id
    invalid = _xaacp_required(**required)
    if invalid:
        return {**invalid, "messages": []}
    refused = _xaacp_authority_refusal(project_root)
    if refused is not None:
        # AN INBOX THAT CANNOT BE READ IS NOT AN EMPTY INBOX: no `messages` key.
        return refused
    session_id = str(session_id).strip()
    target_actor_id = str(target_actor_id).strip()
    lane_id = str(lane_id).strip()
    # #1022: a lane-less reader naming no lane spans every lane addressed to
    # it; session_id and target_actor_id stay EXACT either way.
    span_all_lanes = _xaacp_spans_all_lanes(reader_actor_kind, lane_id)
    reader_key = "xaacp:" + target_actor_id
    now = time.time()
    with _connect(project_root) as conn:
        _xaacp_expire_due(conn, now=now, session_id=session_id)
        # ONE READ MODEL (#1059). `unread_only` means OUTSTANDING for incoming
        # (the decision, not the read flag, decides visibility) and
        # NOT-YET-READ-IN-THIS-STATE for outcomes of messages I sent.
        incoming, outcomes, dropped = _xaacp_read_entries(
            conn,
            session_id=session_id,
            actor_id=target_actor_id,
            lane_id=lane_id,
            span_all_lanes=span_all_lanes,
            unread_only=unread_only,
            limit=limit,
            pending_only=pending_only,
            message_id=message_id,
        )
        if agent_read and (incoming or outcomes):
            # ONE RECEIPT RULE (r0b2 re-review P0-2): an AGENT's full-body
            # inbox read is SERVER-delivered under a receipt lease with a token
            # per entry -- never read or received until the token is echoed
            # (or acked). A dropped inbox response hides nothing.
            from . import xaacp_stream as _xs

            for entry in incoming + outcomes:
                tokens = _xs.issue_receipts(
                    conn, session_id=session_id, actor_id=target_actor_id, lane_id=lane_id,
                    span_all_lanes=span_all_lanes, message_id=str(entry["id"]), via="xaacp_inbox", now=now,
                )
                if tokens:
                    entry["receipt_token"] = ",".join(tokens)
        if mark_read and (incoming or outcomes):
            conn.executemany(
                "INSERT OR IGNORE INTO msg_reads (message_id, role, read_at) "
                "VALUES (?, ?, ?)",
                [(m["id"], reader_key, now) for m in incoming]
                + [
                    (
                        m["id"],
                        f"{_XAACP_OUTCOME_READ_PREFIX}{target_actor_id}:{m['outcome_state']}",
                        now,
                    )
                    for m in outcomes
                ],
            )
        conn.commit()
    # #1061: ONE ORDER -- the stream's, across sends, replies and outcomes.
    messages = sorted(incoming + outcomes, key=lambda item: int(item.get("cursor") or 0))
    _with_states(project_root, messages, target_actor_id)
    if mark_read and messages:
        _audit_event(
            project_root,
            session_id,
            action_kind="xaacp_read",
            target_entity=target_actor_id,
            payload={
                "session_id": session_id,
                "lane_id": lane_id,
                "target_actor_id": target_actor_id,
                "message_ids": [item["id"] for item in messages],
                "stream_cursors": [item.get("cursor") for item in messages],
            },
            event_kind="stream_read",
        )
    # #1063: a capped read says so. `outstanding_total` is what the view holds;
    # `truncated` is whether this answer is all of it. Without these a small
    # `limit` reads as "that is everything", which is the one thing it is not.
    out = {
        "ok": True,
        "messages": messages,
        "truncated": dropped > 0,
        "outstanding_total": len(messages) + dropped,
    }
    receipt = ",".join(str(m["receipt_token"]) for m in messages if m.get("receipt_token"))
    if receipt:
        out["receipt"] = receipt
    return out


def _subjects_token(ts: float, mid: str) -> str:
    return f"{float(ts)!r}|{mid}"


#: Bounds on a subject-list page token (time repr + '|' + a message id).
_SUBJECTS_TOKEN_MAX_CHARS = 160
_SUBJECTS_TOKEN_ID_MAX_CHARS = 64


def _subjects_cursor(token: str) -> tuple[float, str] | None:
    """Parse a page token: an UNAUTHENTICATED, scope-preserving pagination
    CURSOR -- plain `<time>|<message id>`, not signed and not proof that this
    list issued it. It can only narrow the caller's OWN scoped query (rows
    strictly older than the cursor), so a forged one reveals nothing extra.
    Refused (None): oversized, NaN / infinite time, empty or oversized id."""
    import math

    raw = str(token or "")
    if len(raw) > _SUBJECTS_TOKEN_MAX_CHARS:
        return None
    ts_text, sep, mid = raw.partition("|")
    if not sep or not mid or len(mid) > _SUBJECTS_TOKEN_ID_MAX_CHARS:
        return None
    try:
        ts = float(ts_text)
    except (TypeError, ValueError):
        return None
    return (ts, mid) if math.isfinite(ts) else None


def xaacp_subjects(
    project_root: Path,
    *,
    session_id: str,
    actor_id: str,
    lane_id: str = "",
    reader_actor_kind: str = "",
    unread_only: bool = True,
    limit: int = 50,
    offset: int = 0,
    page_token: str = "",
) -> dict:
    """THE SUBJECT LIST (operator: "a title aka subject list tool"): for the
    caller's OWN messages only -- id, created_at, sender, subject and the
    closed `state` -- NEWEST FIRST, unread only by default; with
    unread_only=False the caller's FULL history (messages to it and messages
    it sent). PURE: no read mark, no delivery, nothing written.

    BOUNDED (r0b2 re-review P1-1): indexed SQL with KEYSET pagination --
    `page_token` (returned as next_page_token) resumes after the last row --
    LIMIT-ed in SQL, and the state computed in BULK for the page only. A
    page costs a constant number of statements however long the history.
    `offset` (deprecated) still works, bounded by offset + limit.
    """
    from . import xaacp_stream

    invalid = _xaacp_required(session_id=session_id, actor_id=actor_id)
    if invalid:
        return invalid
    refused = _xaacp_authority_refusal(project_root)
    if refused is not None:
        return refused
    sid, aid, lane = str(session_id).strip(), str(actor_id).strip(), str(lane_id or "").strip()
    span = _xaacp_spans_all_lanes(reader_actor_kind, lane)
    try:
        size = max(1, min(int(limit or 50), 500))
        start = 0 if page_token else max(0, int(offset or 0))
    except (TypeError, ValueError):
        return {"ok": False, "status": "invalid", "error": "limit and offset must be integers"}
    cursor = _subjects_cursor(page_token) if page_token else None
    if page_token and cursor is None:
        return {"ok": False, "status": "invalid",
                "error": "page_token is malformed (expected <finite time>|<message id>, bounded)"}
    want = start + size + 1
    where, params, _ = xaacp_stream._scope(sid, aid, lane, span)
    s_where = " AND ".join(f"s.{c.strip()}" for c in where.split(" AND "))
    with _connect(project_root) as conn:
        # SOURCE 1: this reader's stream -- its NEWEST event per message.
        # FULL HISTORY (r0b2 residual 1) keeps every message once, a
        # superseded one included (cancelled / expired before delivery) --
        # its newest event of any kind. The UNREAD list takes the newest
        # LIVE event: a superseded event is not news, and it must not hide an
        # earlier live state of the same message either.
        live = " AND n.superseded_at IS NULL" if unread_only else ""
        sql = (
            f"SELECT s.message_id, s.created_at FROM xaacp_stream s WHERE {s_where} "
            + ("AND s.superseded_at IS NULL " if unread_only else "")
            + "AND NOT EXISTS (SELECT 1 FROM xaacp_stream n "
            "WHERE n.session_id=s.session_id AND n.reader_actor_id=s.reader_actor_id "
            f"AND n.message_id=s.message_id AND n.seq>s.seq{live})"
        )
        args: list = list(params)
        if unread_only:
            sql += (
                " AND ((s.event_kind='incoming' AND NOT EXISTS (SELECT 1 FROM msg_reads r "
                "WHERE r.message_id=s.message_id AND r.role=?)) OR (s.event_kind='outcome' "
                "AND NOT EXISTS (SELECT 1 FROM msg_reads r WHERE r.message_id=s.message_id "
                "AND r.role=(? || s.state))))"
            )
            args += ["xaacp:" + aid, f"{_XAACP_OUTCOME_READ_PREFIX}{aid}:"]
        if cursor is not None:
            sql += " AND (s.created_at<? OR (s.created_at=? AND s.message_id<?))"
            args += [cursor[0], cursor[0], cursor[1]]
        sql += " ORDER BY s.created_at DESC, s.message_id DESC LIMIT ?"
        args.append(want)
        rows = [(str(r[0]), float(r[1] or 0.0)) for r in conn.execute(sql, args).fetchall()]
        if not unread_only:
            # SOURCE 2: messages I SENT that have no event for me yet.
            sent_sql = (
                "SELECT m.id, m.created_at FROM messages m WHERE m.sender_actor_id=? "
                "AND m.direction IN ('xaacp', ?) AND COALESCE(NULLIF(m.source_session_id, ''), m.session_id)=? "
                "AND NOT EXISTS (SELECT 1 FROM xaacp_stream x WHERE x.session_id=? "
                "AND x.reader_actor_id=? AND x.message_id=m.id)"
            )
            sent_args: list = [aid, _XAACP_OUT_DIRECTION, sid, sid, aid]
            if cursor is not None:
                sent_sql += " AND (m.created_at<? OR (m.created_at=? AND m.id<?))"
                sent_args += [cursor[0], cursor[0], cursor[1]]
            sent_sql += " ORDER BY m.created_at DESC, m.id DESC LIMIT ?"
            sent_args.append(want)
            rows += [(str(r[0]), float(r[1] or 0.0)) for r in conn.execute(sent_sql, sent_args).fetchall()]
        # ONE total order, the same as the SQL's: (time, id) descending.
        merged = sorted(dict.fromkeys(rows), key=lambda r: (r[1], r[0]), reverse=True)
        page = merged[start:start + size]
        has_more = len(merged) > start + size
        details = _subjects_details(conn, [mid for mid, _ in page])
        states = xaacp_message_states(conn, message_ids=[mid for mid, _ in page], actor_id=aid)
    listed = []
    for mid, _at in page:
        row = details.get(mid)
        if row is None or mid not in states:
            continue
        listed.append({
            "id": mid,
            "created_at": row["created_at"],
            "sender": str(row["sender_actor_id"] or ""),
            "subject": str(row["subject"] or "") or xaacp_derived_subject(row["head"]),
            "state": states[mid],
        })
    return {
        "ok": True,
        "subjects": listed,
        "limit": size,
        "offset": start,
        "has_more": has_more,
        "next_page_token": _subjects_token(page[-1][1], page[-1][0]) if has_more and page else None,
        "next_offset": start + size if has_more else None,
    }


def _subjects_details(conn: sqlite3.Connection, ids: list[str]) -> dict[str, sqlite3.Row]:
    """ONE statement: the listing fields for a page of ids (body head only)."""
    if not ids:
        return {}
    marks = ",".join("?" * len(ids))
    out: dict[str, sqlite3.Row] = {}
    for row in conn.execute(
        f"SELECT id, created_at, sender_actor_id, subject, substr(content, 1, 2000) AS head, direction "
        f"FROM messages WHERE id IN ({marks}) AND direction IN ('xaacp', ?) ORDER BY direction='xaacp'",
        [*ids, _XAACP_OUT_DIRECTION],
    ).fetchall():
        out[str(row["id"])] = row
    return out


def xaacp_read(
    project_root: Path,
    *,
    session_id: str,
    actor_id: str,
    message_id: str,
    lane_id: str = "",
    reader_actor_kind: str = "",
    audit_read: bool = False,
    offset: int = 0,
    limit: int = 0,
    paged: bool = True,
    page_layout: str = "",
) -> dict:
    """THE EXACT-ID FULL READ: one message, its whole body/response/ack_body.

    ``paged=False`` is for in-process callers only (the operator thread view).
    No ai_msg argument reaches it, the same as ``audit_read``. It returns the
    whole result unpaged, because those callers never cross the MCP wire.

    #1318 I9 PAGED: the long text fields (_XAACP_READ_PAGED_FIELDS) are served
    as the window ``[offset, offset + limit)`` (characters), cut further so
    the WHOLE result fits XAACP_WAIT_NEXT_MAX_BYTES as the serving surface
    renders it (the same renderer and rail reserve as wait_next). ``limit``
    <= 0 means "as much as fits". The reply carries ``offset``,
    ``next_offset`` (None on the last page) and ``total_len``; repeat with
    ``offset=next_offset`` to reassemble the text exactly.

    #1318 I14: every page names its ``layout`` (which fixed fields moved into
    the window -- a pure function of the stored row). A continuation
    (offset > 0) that echoes a different ``page_layout`` gets
    :func:`xaacp_read_restart` -- no text, no lease -- never a suffix cut
    from another layout.

    #1318 I16/I17: the ``layout`` value is the CONTINUATION TOKEN
    (:func:`xaacp_read_version`): the moved-field layout PLUS the content of
    every paged field, computed ONCE from the stored projection (never the
    _with_states decorations) and used for both the stale check and the fit.
    A reply or ACK landing mid-read therefore restarts the read instead of a
    shared offset skipping the new text.

    What a tool-result POINTER ("use ai_msg to read message <ID>") points at.
    Readable only by an actor the message concerns, on its own route: one with
    a stream event for it (the addressee, or the sender holding an outcome)
    or its sender in its own session. Anyone else -- and any id that does not
    exist -- gets the same `not_found`, so a refusal reveals nothing.

    AN AGENT READ MARKS READ (operator: "wait_next or direct message read that
    the notification says mark read"): the message gets this actor's read
    mark -- and nothing else. It never claims, delivers, acks, decides or
    moves a cursor; only wait_next delivers and only an explicit ack acks.
    ``audit_read=True`` is the HUMAN/operator audit read ("human reads MUST
    NOT mark as read ... human read is audit"): fully pure. It is a
    store-level flag for the operator surface only -- no ai_msg argument
    reaches it, so an agent cannot read without the read counting. The read
    is audited either way. Works for historical (already-delivered) messages
    and under a live claim alike.
    """
    from . import xaacp_stream

    invalid = _xaacp_required(session_id=session_id, actor_id=actor_id, message_id=message_id)
    if invalid:
        return invalid
    refused = _xaacp_authority_refusal(project_root)
    if refused is not None:
        return refused
    sid, aid, mid = str(session_id).strip(), str(actor_id).strip(), str(message_id).strip()
    lane = str(lane_id or "").strip()
    span = _xaacp_spans_all_lanes(reader_actor_kind, lane)
    invisible = {"ok": False, "status": "not_found", "message_id": mid}

    def _refused() -> dict:
        # EVERY read is audited (r0b2 / b0e2c53a), a refused one included --
        # internally, naming the reader and the id. The CALLER still gets the
        # one non-enumerating answer, identical for foreign and missing ids.
        _audit_event(
            project_root,
            sid,
            action_kind="xaacp_read_refused",
            target_entity=aid,
            payload={"session_id": sid, "target_actor_id": aid, "message_ids": [mid],
                     "reason": "not_visible", "audit_read": bool(audit_read)},
            event_kind="stream_read",
        )
        return dict(invisible)

    scope = {"session_id": sid, "actor_id": aid, "lane_id": lane, "span_all_lanes": span, "message_id": mid}
    with _connect(project_root) as conn:
        events = xaacp_stream.message_events(conn, **scope)
        row = conn.execute(
            "SELECT * FROM messages WHERE id=? AND direction IN ('xaacp', ?) "
            "ORDER BY direction='xaacp' DESC LIMIT 1",
            (mid, _XAACP_OUT_DIRECTION),
        ).fetchone()
        if row is None:
            # #1318 I8: a SYSTEM NOTICE is readable by its id too -- only by the
            # reader it was published to (a stream event of its own), so a
            # notice cut to a preview or a pointer never loses its text.
            # #1318 I11: the ROW is bound to the authenticated session and
            # reader too -- publish keeps an existing row while appending an
            # event, so an event of the caller's own is not proof the row's
            # text was published to it.
            notice = None
            if any(e["event_kind"] == xaacp_stream.EVENT_SYSTEM for e in events):
                notice = conn.execute(
                    "SELECT notice_id, kind, source, headline, body, subject_ref FROM aios_notices "
                    "WHERE notice_id=? AND session_id=? AND reader_actor_id=?",
                    (mid, sid, aid),
                ).fetchone()
            if notice is None:
                return _refused()
            entry = {
                "id": str(notice[0]), "entry_kind": "system", "notice_kind": str(notice[1] or ""),
                "source": str(notice[2] or ""), "headline": str(notice[3] or ""),
                "body": str(notice[4] or ""), "subject_ref": str(notice[5] or ""),
            }
            _audit_event(
                project_root,
                sid,
                action_kind="xaacp_read_audit" if audit_read else "xaacp_read_exact",
                target_entity=aid,
                payload={"session_id": sid, "target_actor_id": aid, "message_ids": [mid],
                         "entry_kind": "system", "pure": bool(audit_read), "marked_read": False},
                event_kind="stream_read",
            )
            # A read is never a delivery: the notice's receipt is the one its
            # wait_next hand-out carried. Paged, never clipped (#1318 I9).
            notice_out = {"ok": True, "status": "message", "message": entry, "truncated": False}
            if not paged:
                return notice_out
            # #1318 I16/I17: one layout and one continuation token, from the
            # stored notice, for both the check and the fit.
            moved = _xaacp_read_layout(entry)
            version = xaacp_read_version(entry, moved)
            stale = _xaacp_read_stale_layout(version, offset=offset, page_layout=page_layout)
            if stale:
                return xaacp_read_restart(mid, stale)
            return _xaacp_read_page(notice_out, offset=offset, limit=limit, moved=moved, version=version)
        addressed = any(e["event_kind"] == xaacp_stream.EVENT_INCOMING for e in events)
        sender_session = str(row["source_session_id"] or "") or str(row["session_id"] or "")
        sent = str(row["sender_actor_id"] or "") == aid and sender_session == sid
        if not events and not sent:
            return _refused()
        state = "" if addressed else _xaacp_outcome_state(row)
        kind = "incoming" if addressed else ("outcome" if state else "sent")
        entry = _xaacp_entry(row, reader_actor_id=aid, kind=kind, state=state)
        # #1318 I16: the layout and the continuation token are computed ONCE,
        # here, from the STORED projection -- before the receipt and the
        # _with_states decorations -- and that one value serves the stale
        # check, the trial fit and the served fit alike. (Unpaged reads need
        # neither.)
        moved = _xaacp_read_layout(entry) if paged else []
        version = xaacp_read_version(entry, moved) if paged else ""
        tokens: list[str] = []
        if paged:
            # #1318 I14/I17: a continuation under a token this row's layout or
            # paged content no longer has restarts -- decided before any
            # lease, so nothing is issued.
            stale = _xaacp_read_stale_layout(version, offset=offset, page_layout=page_layout)
            if stale:
                return xaacp_read_restart(mid, stale)
        if not audit_read:
            # #1318 I13 PAGE FIRST: decide that a page will be served BEFORE
            # any receipt lease is issued. A page that cannot be served leaves
            # the entry exactly as it was -- claimable, no lease stuck.
            due = xaacp_stream.receipts_due(conn, **scope) if paged else 0
            if due and not _xaacp_read_trial_fits(project_root, entry, aid, due, offset=offset, limit=limit,
                                                  moved=moved, version=version):
                return xaacp_read_page_failure()
            # ONE RECEIPT RULE (r0b2 re-review P0-1): the server returning this
            # text proves nothing -- a dropped response would otherwise leave
            # it read and received for ever. It is SERVER-delivered under a
            # receipt lease with a token; READ + RECEIVED wait for the echoed
            # token (or an ack / decision). Unproven -> redelivered.
            tokens = xaacp_stream.issue_receipts(conn, **scope, via="xaacp_read", now=time.time())
            conn.commit()
        if tokens:
            entry["receipt_token"] = ",".join(tokens)
        read_key = ""  # kept for the audit payload below: a read is never pre-marked
    _audit_event(
        project_root,
        sid,
        action_kind="xaacp_read_audit" if audit_read else "xaacp_read_exact",
        target_entity=aid,
        payload={"session_id": sid, "target_actor_id": aid, "message_ids": [mid],
                 "entry_kind": kind, "pure": bool(audit_read), "marked_read": bool(read_key)},
        event_kind="stream_read",
    )
    _with_states(project_root, [entry], aid)
    # Never clipped: a bounded PAGE of the whole text (#1318 I9) or a refusal.
    out = {"ok": True, "status": "message", "message": entry, "truncated": False}
    if entry.get("receipt_token"):
        out["receipt"] = entry["receipt_token"]
    if not paged:
        return out
    page = _xaacp_read_page(out, offset=offset, limit=limit, moved=moved, version=version)
    if page.get("ok") is not True and tokens:
        # #1318 I13 backstop: decided first, this cannot normally happen; if
        # it does, the lease just issued ends NOW so the entry is retryable.
        wait_next_release_receipt(project_root, ",".join(tokens))
    return page


#: #1318 I13: the trial page is fit this many bytes tighter than the served
#: one, so the real page (real tokens and states) fits whenever the trial did.
_XAACP_READ_TRIAL_SLACK = 256


def _xaacp_read_trial_fits(project_root: Path, entry: dict, actor_id: str, due: int, *,
                           offset: int, limit: int, moved: list[str], version: str) -> bool:
    """#1318 I13: would this read's page be served? Measured BEFORE any lease
    on a copy of the entry carrying a placeholder receipt of the size the
    ``due`` tokens will have, with its states, under a tighter budget."""
    trial = dict(entry)
    placeholder = ",".join(["0" * 16] * max(1, int(due)))
    trial["receipt_token"] = placeholder
    _with_states(project_root, [trial], actor_id)
    out = {"ok": True, "status": "message", "message": trial, "truncated": False, "receipt": placeholder}
    return _xaacp_read_page(out, offset=offset, limit=limit, slack=_XAACP_READ_TRIAL_SLACK, moved=moved,
                            version=version).get("ok") is True


#: #1318 I9: the long text fields xaacp_read pages (a notice's text is ``body``).
_XAACP_READ_PAGED_FIELDS = ("body", "response", "ack_body")


def xaacp_read_page_failure() -> dict:
    """#1318 I9: the bounded failure for a read whose envelope (the message's
    fixed fields, receipt and protocol stamp) leaves no room for one character
    of the requested window. No text is served."""
    return {
        "ok": False,
        "status": "unavailable",
        "reason": "page_too_large",
        "error": (
            "xaacp_read cannot fit even one character of the requested window within the "
            "result bound; nothing was served. Retry with a shorter request id."
        ),
    }


def xaacp_read_restart(message_id: str, layout: str) -> dict:
    """#1318 I14/I17: the answer to a continuation (offset > 0) whose echoed
    ``page_layout`` is not the continuation token this read computes -- only
    a CHANGED stored row can cause it (its moved-field layout or the text of
    a paged field: a reply or ACK mid-read), since the token is a pure
    function of the stored row. ``reason`` stays ``layout_changed`` for
    round-8 clients.
    No text and no lease: the client restarts at offset 0 under ``layout``
    instead of receiving a suffix cut from a different field layout."""
    return {
        "ok": False,
        "status": "restart",
        "reason": "layout_changed",
        "message_id": str(message_id),
        "layout": str(layout),
        "offset": 0,
        "error": (
            "the message's paged field layout or paged text (a reply or ack) changed since your "
            "offset was issued; nothing was served. Read it again from offset=0."
        ),
    }


#: #1318 I13: a fixed (unpaged) field of a read entry wider than this
#: (xaacp_field_rendered_bytes) is moved into the paged window -- never
#: hit by a message sent within the send bounds.
_XAACP_READ_FIXED_FIELD_MAX_BYTES = XAACP_METADATA_MAX_BYTES
#: #1318 I14: fields this narrow or narrower are never moved (each is bounded
#: and the entry's key set is fixed, so together they are a small constant).
_XAACP_READ_FIXED_FIELD_MIN_BYTES = 64
#: #1318 I14: the unmoved movable fields wider than the minimum, TOGETHER, are
#: at most this many bytes (xaacp_field_rendered_bytes). Chosen so the unmoved
#: part fits the result bound under the worst-case envelope -- a 256-character
#: request id, a multi-token receipt, every byte a JSON escape on the gate's
#: text copy plus structuredContent -- with room for the window, so no page
#: ever needs a move of its own.
_XAACP_READ_FIXED_AGGREGATE_MAX_BYTES = 6144
#: #1318 I13/I14: entry fields that are never moved: identity, the receipt
#: and the reader's closed state (bounded, and per-request -- it must never
#: enter the layout).
_XAACP_READ_FIXED_KEEP = ("id", "entry_kind", "receipt_token", "truncated", "state")
#: #1318 I16: the per-request DECORATIONS ``_with_states`` adds to a read
#: entry AFTER the stored projection -- wake outcomes, identity labels and the
#: ingress warning. They never move, never enter the layout and never enter
#: the continuation token (:func:`xaacp_read_version`): each page carries
#: them whole as non-paged overhead within the page budget, exactly like
#: ``state`` and the receipt, so one appearing between pages changes nothing.
_XAACP_READ_DECORATIONS = ("wake", "sender_rank", "sender_nickname", "target_rank",
                           "target_nickname", "content_warning")
#: #1318 I16: a paged read's ``wake`` decoration is at most this many bytes
#: (xaacp_field_rendered_bytes): the newest outcomes that fit are kept and
#: ``outcomes_total`` counts them all, so the decorations stay a small bounded
#: overhead (the labels and the warning are bounded by construction).
_XAACP_READ_WAKE_MAX_BYTES = 1024


def _xaacp_read_layout(entry: dict) -> list[str]:
    """#1318 I14: the fixed fields of ``entry`` that a paged read moves into
    the window -- a PURE function of the stored entry, never of the request
    (its id, receipt, read state or renderer budget), so every page of one
    read has the same layout. Fields widest first (ties by name): every field
    over _XAACP_READ_FIXED_FIELD_MAX_BYTES moves, then the widest remaining
    ones until the unmoved fields over _XAACP_READ_FIXED_FIELD_MIN_BYTES are
    together within _XAACP_READ_FIXED_AGGREGATE_MAX_BYTES.

    #1318 I16: the per-request decorations (_XAACP_READ_DECORATIONS) are
    excluded, so the layout of a decorated entry is the layout of its stored
    projection."""
    sized = sorted(
        ((xaacp_field_rendered_bytes(v), k) for k, v in entry.items()
         if k not in _XAACP_READ_FIXED_KEEP and k not in _XAACP_READ_DECORATIONS
         and k not in _XAACP_READ_PAGED_FIELDS),
        key=lambda sk: (-sk[0], sk[1]),
    )
    sized = [(size, k) for size, k in sized if size > _XAACP_READ_FIXED_FIELD_MIN_BYTES]
    remaining = sum(size for size, _k in sized)
    moved: list[str] = []
    for size, key in sized:
        if size <= _XAACP_READ_FIXED_FIELD_MAX_BYTES and remaining <= _XAACP_READ_FIXED_AGGREGATE_MAX_BYTES:
            break
        moved.append(key)
        remaining -= size
    return moved


def xaacp_read_layout_id(moved: list[str]) -> str:
    """#1318 I14: the short id of a moved-field list."""
    import hashlib

    return hashlib.sha256(json.dumps(list(moved)).encode("utf-8")).hexdigest()[:12]


def _xaacp_read_sources(entry: dict, moved: list[str]) -> tuple[dict, dict]:
    """#1318 I16/I17: ``(base, fields)`` of a paged read under ``moved``.
    ``fields`` are the paged text sources -- body, response, ack_body and
    every moved field (a string under its own name, any other value as its
    JSON under ``<field>_text``); ``base`` is the entry with each moved
    non-string value emptied (``{}`` / ``[]`` / None)."""
    base = dict(entry)
    fields = {f: base[f] for f in _XAACP_READ_PAGED_FIELDS if isinstance(base.get(f), str)}
    for key in moved:
        if key not in base:
            continue
        value = base[key]
        if isinstance(value, str):
            fields[key] = value
        else:
            fields[f"{key}_text"] = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
            base[key] = {} if isinstance(value, dict) else ([] if isinstance(value, list) else None)
    return base, fields


def xaacp_read_version(entry: dict, moved: list[str]) -> str:
    """#1318 I17 THE CONTINUATION TOKEN. Served as every page's ``layout``
    and echoed by the client as ``page_layout`` (the key names are kept from
    round 8; the value now binds CONTENT too): the first 12 hex characters of
    a sha256 over the layout id of ``moved`` PLUS the full text of every
    paged field (:func:`_xaacp_read_sources`). A reply or ACK landing mid-read
    changes ``response`` / ``ack_body`` and so the token: the continuation
    answers ``restart`` instead of a shared offset silently skipping the new
    text. Deterministic; decorations and per-request values never enter it."""
    import hashlib

    _base, fields = _xaacp_read_sources(entry, moved)
    blob = json.dumps({"layout": xaacp_read_layout_id(moved), "fields": fields},
                      ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(blob.encode("utf-8", "surrogatepass")).hexdigest()[:12]


def _xaacp_read_stale_layout(version: str, *, offset: int, page_layout: str) -> str:
    """#1318 I14/I17: ``version`` (this read's continuation token, computed
    ONCE from the stored projection) when it differs from the client's echoed
    ``page_layout`` on a continuation (offset > 0); '' when the read may
    proceed."""
    echoed = str(page_layout or "").strip()
    if not echoed or int(offset or 0) <= 0:
        return ""
    return version if version != echoed else ""


def _xaacp_read_bounded_wake(wake):
    """#1318 I16: the ``wake`` decoration within _XAACP_READ_WAKE_MAX_BYTES --
    the newest outcomes that fit, with ``outcomes_total`` -- unchanged when it
    already fits (or is not a wake dict)."""
    if not isinstance(wake, dict) or xaacp_field_rendered_bytes(wake) <= _XAACP_READ_WAKE_MAX_BYTES:
        return wake
    outcomes = list(wake.get("outcomes") or [])
    kept: list = []
    for outcome in reversed(outcomes):
        trial = {**wake, "outcomes": [outcome, *kept], "outcomes_total": len(outcomes)}
        if xaacp_field_rendered_bytes(trial) > _XAACP_READ_WAKE_MAX_BYTES:
            break
        kept.insert(0, outcome)
    return {"status": wake.get("status"), "outcomes": kept, "outcomes_total": len(outcomes)}


def _xaacp_read_page(result: dict, *, offset: int, limit: int, slack: int = 0,
                     moved: list[str] | None = None, version: str = "") -> dict:
    """#1318 I9: ``result`` (an xaacp_read reply) with each paged field cut to
    the SAME character window ``[offset, offset + n)``: ``n`` is ``limit``
    (when > 0) or the rest of the longest field, reduced -- by bisection,
    measured with ``wait_next_rendered_bytes`` (the serving surface's own
    renderer) -- until the whole reply fits the wait_next result budget (the
    rail stub reserve kept, less ``slack``). Every page names ``offset``,
    ``next_offset`` (None when no field has more), ``total_len`` (the longest
    field) and ``layout`` (the continuation token, :func:`xaacp_read_version`).

    #1318 I13/I14: an oversized FIXED field is paged too, so no fixed-field
    size makes a read impossible. A string field is cut to the same window
    under its own name; any other value (``metadata``) is served as ``{}`` /
    None with its JSON paged as ``<field>_text``. Moved fields are named in
    the message's ``truncated`` list. WHICH fields move is
    :func:`_xaacp_read_layout` of the entry alone -- never this request's
    budget -- so the layout is identical on every page; a page that cannot
    fit one character under it is the bounded failure, never another layout.

    #1318 I16: :func:`xaacp_read` passes ``moved`` and ``version`` computed
    ONCE from the stored projection -- the same values its stale check used;
    the decorations then ride the page whole as per-request overhead."""
    entry = result.get("message") if isinstance(result.get("message"), dict) else {}
    if moved is None:
        moved = _xaacp_read_layout(entry)
    if not version:
        version = xaacp_read_version(entry, moved)
    page = _xaacp_read_page_fit(result, entry, moved, version, offset=offset, limit=limit, slack=slack)
    return page if page is not None else xaacp_read_page_failure()


def _xaacp_read_page_fit(result: dict, entry: dict, moved: list[str], version: str, *, offset: int,
                         limit: int, slack: int) -> dict | None:
    """One fit of :func:`_xaacp_read_page` with the fixed fields in ``moved``
    paged; None when not one character of the window fits."""
    base, fields = _xaacp_read_sources(entry, moved)
    if "wake" in base:
        base["wake"] = _xaacp_read_bounded_wake(base["wake"])
    if moved:
        base["truncated"] = list(moved)
    total = max((len(v) for v in fields.values()), default=0)
    start = max(0, int(offset or 0))
    rest = max(0, total - start)
    want = min(rest, int(limit)) if int(limit or 0) > 0 else rest

    def _page(n: int) -> dict:
        end = start + n
        message = {**base, **{f: v[start:end] for f, v in fields.items()}}
        return {**result, "message": message, "offset": start,
                "next_offset": end if end < total else None, "total_len": total,
                "layout": version, "truncated": end < total or start > 0}

    budget = _wait_next_result_budget() - max(0, int(slack or 0))
    page = _page(want)
    if wait_next_rendered_bytes(page) <= budget:
        return page
    lo, hi = 0, want - 1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if wait_next_rendered_bytes(_page(mid)) <= budget:
            lo = mid
        else:
            hi = mid - 1
    page = _page(lo)
    if lo == 0 or wait_next_rendered_bytes(page) > budget:
        return None
    return page


# ── The operator's own XAACP view (operator messaging design, slice S1) ──────
#
# The operator is NOT a parked agent: it never claims, never receives through
# wait_next and is never issued a receipt. Its reads are pure (xaacp_subjects,
# xaacp_read audit_read=True) and its "seen" state is an explicit mark under its
# OWN read keys only. Every helper here takes the reader as
# ``operator_actor_id`` and refuses anything that is not ``operator:<uid>``:
# the gate derives it from the verified principal, so no agent can present it.

#: The prefix of the operator's actor id, ``operator:<user_id>``.
XAACP_OPERATOR_ACTOR_PREFIX = "operator:"
#: A thread read lists at most this many messages.
XAACP_OPERATOR_THREAD_LIMIT = 200
#: One mark-read call marks at most this many messages.
XAACP_OPERATOR_MARK_LIMIT = 200
#: The operator reads span every lane addressed to it (it has none of its own).
_XAACP_OPERATOR_READER_KIND = "seat"


def _xaacp_operator_reader_refusal(session_id: str, operator_actor_id: str) -> dict | None:
    sid = str(session_id or "").strip()
    aid = str(operator_actor_id or "").strip()
    if not sid or not aid.startswith(XAACP_OPERATOR_ACTOR_PREFIX) or aid == XAACP_OPERATOR_ACTOR_PREFIX:
        return {"ok": False, "status": "invalid", "error": "an operator:<user_id> reader and a session are required"}
    return None


def _xaacp_operator_unread(conn: sqlite3.Connection, *, session_id: str, actor_id: str,
                           ids: list[str]) -> dict[str, bool]:
    """Per message: is the operator's NEWEST live stream event for it unread
    under the operator's own key? A message with no event (sent, no answer
    yet) has nothing new to read. Two statements for the page."""
    if not ids:
        return {}
    marks = ",".join("?" * len(ids))
    newest: dict[str, tuple[str, str]] = {}
    for row in conn.execute(
        f"SELECT message_id, event_kind, state FROM xaacp_stream WHERE session_id=? AND reader_actor_id=? "
        f"AND message_id IN ({marks}) AND superseded_at IS NULL ORDER BY seq",
        [session_id, actor_id, *ids],
    ).fetchall():
        newest[str(row[0])] = (str(row[1]), str(row[2] or ""))
    read = {
        (str(r[0]), str(r[1]))
        for r in conn.execute(
            f"SELECT message_id, role FROM msg_reads WHERE message_id IN ({marks})", ids
        ).fetchall()
    }
    out: dict[str, bool] = {}
    for mid in ids:
        kind, state = newest.get(mid, ("", ""))
        key = _xaacp_read_key(actor_id, kind, state)
        out[mid] = bool(key) and (mid, key) not in read
    return out


def xaacp_operator_threads(
    project_root: Path,
    *,
    session_id: str,
    operator_actor_id: str,
    unread_only: bool = False,
    limit: int = 50,
    page_token: str = "",
) -> dict:
    """The operator's OWN messages in one session, newest first: what it sent
    and what came back to it. ``xaacp_subjects`` for the operator reader, plus
    per row ``counterpart_actor_id``, ``thread_id`` (the correlation id) and
    ``unread`` (its own read key absent). PURE: writes nothing."""
    refused = _xaacp_operator_reader_refusal(session_id, operator_actor_id)
    if refused is not None:
        return refused
    sid, aid = str(session_id).strip(), str(operator_actor_id).strip()
    try:
        size = max(1, min(int(limit or 50), 100))
    except (TypeError, ValueError):
        return {"ok": False, "status": "invalid", "error": "limit must be an integer"}
    listed = xaacp_subjects(
        project_root, session_id=sid, actor_id=aid, reader_actor_kind=_XAACP_OPERATOR_READER_KIND,
        unread_only=bool(unread_only), limit=size, page_token=str(page_token or ""),
    )
    if not listed.get("ok"):
        return listed
    ids = [str(s["id"]) for s in listed.get("subjects") or []]
    threads: list[dict] = []
    with _connect(project_root) as conn:
        routes: dict[str, sqlite3.Row] = {}
        if ids:
            marks = ",".join("?" * len(ids))
            for row in conn.execute(
                f"SELECT id, sender_actor_id, target_actor_id, correlation_id, thread_id FROM messages "
                f"WHERE id IN ({marks}) AND direction='xaacp'",
                ids,
            ).fetchall():
                routes[str(row["id"])] = row
        unread = _xaacp_operator_unread(conn, session_id=sid, actor_id=aid, ids=ids)
        counterparts = []
        for s in listed.get("subjects") or []:
            row = routes.get(str(s["id"]))
            sender = str(row["sender_actor_id"] or "") if row is not None else str(s.get("sender") or "")
            target = str(row["target_actor_id"] or "") if row is not None else ""
            counterpart = target if sender == aid else sender
            counterparts.append(counterpart)
            threads.append({
                **s,
                "counterpart_actor_id": counterpart,
                "thread_id": (str(row["correlation_id"] or row["thread_id"] or "") if row is not None else "")
                or str(s["id"]),
                "unread": bool(unread.get(str(s["id"]))),
            })
        from .xaacp_ranks import identities as _identities

        labels = _identities(conn, sid, [c for c in counterparts if c])
    for entry in threads:
        label = labels.get(entry["counterpart_actor_id"], {})
        entry["counterpart_rank"] = label.get("rank", "")
        entry["counterpart_nickname"] = label.get("nickname", "")
    return {
        "ok": True,
        "session_id": sid,
        "reader_actor_id": aid,
        "threads": threads,
        "limit": listed.get("limit", size),
        "has_more": bool(listed.get("has_more")),
        "next_page_token": listed.get("next_page_token"),
    }


def xaacp_operator_thread(
    project_root: Path,
    *,
    session_id: str,
    operator_actor_id: str,
    message_id: str = "",
    thread_id: str = "",
) -> dict:
    """One message, or one thread, as the operator sees it: full body,
    response and ack body per message, oldest first, each with its stream
    ``origin``. Exactly one of ``message_id`` / ``thread_id``.

    Visibility stays PER MESSAGE: every id is read through
    ``xaacp_read(audit_read=True)`` as the operator, so a message the operator
    is no party to answers the same ``not_found`` as one that does not exist,
    and nothing is marked, delivered or receipted. A thread lists only the
    messages whose sender or target is the operator, at most
    ``XAACP_OPERATOR_THREAD_LIMIT``."""
    refused = _xaacp_operator_reader_refusal(session_id, operator_actor_id)
    if refused is not None:
        return refused
    sid, aid = str(session_id).strip(), str(operator_actor_id).strip()
    mid, tid = str(message_id or "").strip(), str(thread_id or "").strip()
    if bool(mid) == bool(tid):
        return {"ok": False, "status": "invalid", "error": "exactly one of message_id or thread_id"}
    if mid:
        ids, truncated = [mid], False
    else:
        with _connect(project_root) as conn:
            rows = conn.execute(
                "SELECT id FROM messages WHERE direction='xaacp' AND session_id=? "
                "AND (correlation_id=? OR (correlation_id='' AND id=?)) "
                "AND (sender_actor_id=? OR target_actor_id=?) ORDER BY created_at, id LIMIT ?",
                (sid, tid, tid, aid, aid, XAACP_OPERATOR_THREAD_LIMIT + 1),
            ).fetchall()
        ids = [str(r[0]) for r in rows][:XAACP_OPERATOR_THREAD_LIMIT]
        truncated = len(rows) > XAACP_OPERATOR_THREAD_LIMIT
    messages: list[dict] = []
    for one in ids:
        read = xaacp_read(
            project_root, session_id=sid, actor_id=aid, message_id=one,
            reader_actor_kind=_XAACP_OPERATOR_READER_KIND, audit_read=True,
            paged=False,
        )
        if read.get("ok") and isinstance(read.get("message"), dict):
            messages.append(read["message"])
    if mid and not messages:
        return {"ok": False, "status": "not_found", "message_id": mid}
    if messages:
        # The provenance of each message is its INCOMING event's origin
        # (operator / agent / hook), whoever the reader is.
        got = [str(m["id"]) for m in messages]
        marks = ",".join("?" * len(got))
        with _connect(project_root) as conn:
            origins = {
                str(r[0]): str(r[1] or "agent")
                for r in conn.execute(
                    f"SELECT message_id, origin FROM xaacp_stream WHERE session_id=? AND event_kind='incoming' "
                    f"AND message_id IN ({marks}) ORDER BY seq",
                    [sid, *got],
                ).fetchall()
            }
        for m in messages:
            m["origin"] = origins.get(str(m["id"]), str(m.get("origin") or "agent"))
    messages.sort(key=lambda m: (float(m.get("created_at") or 0.0), str(m["id"])))
    return {
        "ok": True,
        "session_id": sid,
        "reader_actor_id": aid,
        "thread_id": tid or (str(messages[0].get("correlation_id") or "") if messages else ""),
        "messages": messages,
        "truncated": truncated,
    }


def xaacp_operator_mark_read(
    project_root: Path,
    *,
    session_id: str,
    operator_actor_id: str,
    message_ids: list[str],
) -> dict:
    """Record "the operator saw it in the dashboard": its OWN read keys only.

    For each id, every live stream event the OPERATOR holds for it gets the
    operator's key (``xaacp:operator:<uid>`` for an incoming event,
    ``xaacp-outcome:operator:<uid>:<state>`` for an outcome). Nothing else:
    no other actor's key, no ``delivered_at`` / ``received_at``, no receipt, no
    cursor. An id the operator holds no event for marks nothing. Audited like
    a stream read (ids only)."""
    refused = _xaacp_operator_reader_refusal(session_id, operator_actor_id)
    if refused is not None:
        return refused
    sid, aid = str(session_id).strip(), str(operator_actor_id).strip()
    ids = list(dict.fromkeys(str(m).strip() for m in (message_ids or []) if str(m or "").strip()))
    if len(ids) > XAACP_OPERATOR_MARK_LIMIT:
        return {"ok": False, "status": "invalid", "error": f"at most {XAACP_OPERATOR_MARK_LIMIT} message ids"}
    if not ids:
        return {"ok": True, "marked": 0, "message_ids": []}
    marks = ",".join("?" * len(ids))
    now = time.time()
    with _connect(project_root) as conn:
        keys = [
            (str(r[0]), key, now)
            for r in conn.execute(
                f"SELECT message_id, event_kind, state FROM xaacp_stream WHERE session_id=? AND reader_actor_id=? "
                f"AND message_id IN ({marks}) AND superseded_at IS NULL",
                [sid, aid, *ids],
            ).fetchall()
            if (key := _xaacp_read_key(aid, str(r[1]), str(r[2] or "")))
        ]
        before = conn.total_changes
        if keys:
            conn.executemany("INSERT OR IGNORE INTO msg_reads (message_id, role, read_at) VALUES (?, ?, ?)", keys)
        marked = conn.total_changes - before
        conn.commit()
    marked_ids = sorted({k[0] for k in keys})
    _audit_event(
        project_root,
        sid,
        action_kind="xaacp_operator_mark_read",
        target_entity=aid,
        payload={"session_id": sid, "target_actor_id": aid, "message_ids": marked_ids, "marked": marked},
        event_kind="stream_read",
    )
    return {"ok": True, "marked": marked, "message_ids": marked_ids}


def _xaacp_confirm_receipt(project_root: Path, *, session_id: str, actor_id: str, tokens: str) -> int:
    """Confirm this actor's deliveries named by echoed receipt tokens: received
    + read. Returns how many were confirmed."""
    from . import xaacp_stream

    wanted = [t.strip() for t in str(tokens).split(",") if t.strip()]
    if not wanted:
        return 0
    now = time.time()
    with _connect(project_root) as conn:
        confirmed = xaacp_stream.confirm_by_tokens(
            conn, session_id=session_id, actor_id=actor_id, tokens=wanted, now=now
        )
        marks = [
            (mid, key, now)
            for mid, kind, state in confirmed
            if (key := _xaacp_read_key(actor_id, kind, state))
        ]
        if marks:
            conn.executemany(
                "INSERT OR IGNORE INTO msg_reads (message_id, role, read_at) VALUES (?, ?, ?)", marks
            )
        conn.commit()
    return len(confirmed)


def xaacp_message_states(conn: sqlite3.Connection, *, message_ids: list[str], actor_id: str) -> dict[str, dict]:
    """THE explicit state of each message for one actor, validated against
    xaacp_stream.XAACP_STATE_SCHEMA (closed; an unknown value raises).
    READ-ONLY and BULK: three statements for any number of ids (messages,
    read marks, stream events). Ids that do not exist are absent."""
    from . import xaacp_stream

    ids = list(dict.fromkeys(str(m) for m in message_ids if m))
    if not ids:
        return {}
    marks = ",".join("?" * len(ids))
    messages: dict[str, sqlite3.Row] = {}
    for row in conn.execute(
        f"SELECT id, decision_status, status, acked_at, target_actor_id, direction FROM messages "
        f"WHERE id IN ({marks}) AND direction IN ('xaacp', ?) ORDER BY direction='xaacp'",
        [*ids, _XAACP_OUT_DIRECTION],
    ).fetchall():
        messages[str(row["id"])] = row  # the 'xaacp' row wins (ordered last)
    reads: set[tuple[str, str]] = {
        (str(r[0]), str(r[1]))
        for r in conn.execute(
            f"SELECT message_id, role FROM msg_reads WHERE message_id IN ({marks}) AND (role=? OR role LIKE ?)",
            [*ids, "xaacp:" + actor_id, f"{_XAACP_OUTCOME_READ_PREFIX}{actor_id}:%"],
        ).fetchall()
    }
    events: dict[str, list] = {}
    for r in conn.execute(
        f"SELECT message_id, delivered_at, received_at, receipt_lease_expires_at, notified_at, superseded_at "
        f"FROM xaacp_stream WHERE message_id IN ({marks}) AND reader_actor_id=?",
        [*ids, actor_id],
    ).fetchall():
        events.setdefault(str(r[0]), []).append(r)
    out: dict[str, dict] = {}
    for mid, row in messages.items():
        stored = str(row["decision_status"] or row["status"] or "pending")
        # VALIDATE THE STORED VALUE (r0b2 P1-4): canonical, explicitly mapped
        # legacy, or CORRUPT -- a corrupt one answers to no response/lifecycle
        # and is flagged, never projected to a clean-looking state.
        status, integrity = xaacp_stream.canonical_status(stored)
        role = "recipient" if str(row["target_actor_id"] or "") == actor_id else "sender"
        current = xaacp_stream.outcome_state(status, row["acked_at"])
        outcome_seen = bool(role == "sender" and current and
                            (mid, f"{_XAACP_OUTCOME_READ_PREFIX}{actor_id}:{current}") in reads)
        evs = events.get(mid, [])
        out[mid] = xaacp_stream.validate_state({
            "role": role,
            "read": (mid, "xaacp:" + actor_id) in reads if role == "recipient" else outcome_seen,
            "ack": "acked" if row["acked_at"] else "unacked",
            "response": status if status in _XAACP_DECISIONS else "none",
            "lifecycle": "cancelled" if status == "canceled" else (
                "expired" if status == "expired" else "open"),
            "delivered": any(e[1] is not None for e in evs),
            "received": any(e[2] is not None for e in evs),
            # An overtaken (superseded) event is no longer owed: never in flight.
            "in_flight": any(e[1] is not None and e[2] is None and e[3] is not None and e[5] is None for e in evs),
            "notified": any(e[4] is not None for e in evs),
            "outcome_seen": outcome_seen,
            "integrity": integrity,
            "stored_status": stored,
        })
    return out


def _with_identities(project_root: Path, entries: list[dict]) -> None:
    """Attach sender_/target_ rank and nickname (display labels, read-only).

    Looked up in each entry's own session (the mailbox the row belongs to).
    Existing fields are untouched; a failed lookup leaves them ''."""
    from .xaacp_ranks import identities

    by_session: dict[str, set[str]] = {}
    for entry in entries:
        sid = str(entry.get("session_id") or "")
        by_session.setdefault(sid, set()).update(
            {str(entry.get("sender_actor_id") or ""), str(entry.get("target_actor_id") or "")}
        )
    labels: dict[str, dict] = {}
    try:
        with _connect(project_root) as conn:
            for sid, ids in by_session.items():
                labels[sid] = identities(conn, sid, ids, project_root=project_root)
    except sqlite3.Error:
        logger.debug("xaacp identity projection failed", exc_info=True)
    for entry in entries:
        known = labels.get(str(entry.get("session_id") or ""), {})
        for side in ("sender", "target"):
            label = known.get(str(entry.get(f"{side}_actor_id") or ""), {})
            entry[f"{side}_rank"] = label.get("rank", "")
            entry[f"{side}_nickname"] = label.get("nickname", "")


def _with_wake_outcomes(project_root: Path, entries: list[dict], actor_id: str) -> None:
    """2026-11-16: the SENDER's view of a message carries its wakes' delivery
    outcomes (mcp_events_store.message_wake_outcomes) as `wake`: {status:
    redeemed | accepted_unredeemed | post_failed | claimed | queued | failed,
    outcomes: [...]} -- queued, claimed_by_worker, posted, accepted and redeemed
    are separate facts per wake (Argus, bd1e0f2a0). Only on a
    message this actor sent and that a wake carried; read-only, best effort."""
    mine = [
        e for e in entries
        if str(e.get("id") or "")
        and str((e.get("state") or {}).get("role") or "") in ("sender", "")
        and str(e.get("target_actor_id") or "") != actor_id
    ]
    if not mine:
        return
    try:
        from .mcp_events_store import message_wake_outcomes, wake_summary

        with _connect(project_root) as conn:
            outcomes = message_wake_outcomes(conn, message_ids=[str(e["id"]) for e in mine])
    except (sqlite3.Error, ImportError):
        logger.debug("xaacp wake-outcome projection failed", exc_info=True)
        return
    for entry in mine:
        got = outcomes.get(str(entry["id"]))
        if got:
            entry["wake"] = {"status": wake_summary(got), "outcomes": got}


def _with_states(project_root: Path, entries: list[dict], actor_id: str) -> list[dict]:
    """Attach each entry's explicit `state` for this actor (read-only)."""
    if not entries:
        return entries
    try:
        with _connect(project_root) as conn:
            states = xaacp_message_states(
                conn, message_ids=[str(e.get("id") or "") for e in entries], actor_id=actor_id
            )
        for entry in entries:
            state = states.get(str(entry.get("id") or ""))
            if state is not None:
                entry["state"] = state
    except sqlite3.Error:
        logger.debug("xaacp state projection failed", exc_info=True)
    _with_wake_outcomes(project_root, entries, actor_id)
    _with_identities(project_root, entries)
    _judge_ingress_once(project_root, entries, actor_id)
    return entries


def _ingress_audit_landed(project_root: Path, event_id: str) -> bool:
    """Is the hostile-ingress audit row for ``event_id`` already in the ledger?

    A read-only primary-key lookup. Raises on a ledger fault so the caller can
    choose to audit anyway; a missing ledger file is simply "not landed"."""
    from .execution_index_store import ExecutionIndexStore

    store = ExecutionIndexStore()
    if not store.db_path(project_root).is_file():
        return False
    conn = store.connect(project_root)
    try:
        row = conn.execute(
            "SELECT 1 FROM execution_events WHERE event_id = ? LIMIT 1", (event_id,)
        ).fetchone()
    finally:
        conn.close()
    return row is not None


def _judge_ingress_once(project_root: Path, entries: list[dict], actor_id: str) -> None:
    """r0b2 verdict B: every full-text door (inbox, exact read, wait_next) hands
    peer text over through _with_states, so it is judged HERE -- verdict cached
    best-effort per immutable message id + digest, the body left inert, a
    source-labelled ``content_warning`` attached when hostile. Advisory only:
    no freeze, no block, no grant. Never raises.

    Audited once; judging is idempotent and may repeat under concurrency. The
    AUDIT is the execution-ledger row itself: it is written under the stable
    ``audit_event_id`` for (message_id, digest), and the ledger's
    ``ON CONFLICT(event_id) DO NOTHING`` keeps that id to ONE row across
    threads and processes. "Audited" means that row exists. Every hostile
    delivery (cache hits included) checks for it and writes it when absent, so
    a crash or a failed write before it landed is retried by the next delivery.
    A ledger read fault audits anyway: a duplicate attempt is collapsed by the
    unique id, a lost audit is not acceptable."""
    try:
        from .xaacp_ingress_verdict import annotate_entries

        hits = annotate_entries(project_root, entries)
    except Exception:  # noqa: BLE001 -- a judge fault never breaks a delivery door
        logger.debug("xaacp ingress judgement failed", exc_info=True)
        return
    for hit in hits:
        try:
            event_id = str(hit.get("audit_event_id") or "")
            try:
                if event_id and _ingress_audit_landed(project_root, event_id):
                    continue
            except Exception:  # noqa: BLE001 -- unknown -> audit; the id dedupes
                logger.debug("xaacp ingress audit lookup failed", exc_info=True)
            sid = next(
                (str(e.get("session_id") or "") for e in entries if e.get("id") == hit["message_id"]),
                "",
            )
            _audit_event(
                project_root,
                sid,
                # A stamp that failed verification (xaacp_send_hold) audits
                # under its own kind; every other hit is a hostile delivery.
                action_kind=str(hit.get("action_kind") or "xaacp_ingress_hostile"),
                target_entity=actor_id,
                payload={"reader_actor_id": actor_id, **hit},
                event_kind="stream_read",
                event_id=event_id or None,
            )
        except Exception:  # noqa: BLE001 -- an audit fault never breaks a delivery door
            logger.debug("xaacp ingress audit failed", exc_info=True)


def _xaacp_read_key(actor_id: str, entry_kind: str, outcome_state: str = "") -> str:
    """The ONE read-mark key for an agent's read of an entry (msg_reads.role):
    an incoming message per actor; an outcome per actor AND state (an ack and
    the later decision are two announcements). "" = nothing to mark."""
    if entry_kind == "incoming":
        return "xaacp:" + actor_id
    if entry_kind == "outcome" and outcome_state:
        return f"{_XAACP_OUTCOME_READ_PREFIX}{actor_id}:{outcome_state}"
    return ""


def _xaacp_park_record(
    project_root: Path,
    session_id: str,
    actor_id: str,
    *,
    enter: bool,
    return_kind: str = "",
    requested_seconds: float | None = None,
    granted_seconds: float | None = None,
    return_reason: str = "",
    elapsed_seconds: float | None = None,
    park_id: str = "",
    park_key: str = "",
    continuation: bool = False,
) -> str:
    """Best-effort park bookkeeping; never alters a delivery.

    #1185: this row IS the one-live-park-per-actor registry. An enter makes its
    id the actor's CURRENT park; every older park sees it is no longer current
    (``_xaacp_park_is_current``) and returns "superseded". ``park_key`` is a
    forwarded park's identity across its slices: the first slice takes over,
    a ``continuation`` slice only renews the row while its key is still current
    (a newer park's key in the row leaves it untouched, and the slice's own
    currentness check then supersedes it).

    An enter mints
    and returns this park's id and records the park length requested and
    granted (after the cap); a return records WHY it returned and how long it
    ran -- but only if it is still the CURRENT park (an overtaken park's
    return is dropped, so it can never close a newer park or record a
    negative duration)."""
    if enter:
        return _xaacp_park_register(
            project_root, session_id, actor_id, requested_seconds=requested_seconds,
            granted_seconds=granted_seconds, park_key=park_key, continuation=continuation,
        )[0]
    try:
        now = time.time()
        with _connect(project_root) as conn:
            if not park_id:
                # NO UNQUALIFIED SETTLE (r0b2 P1-3): a park whose arm failed has
                # no id, and must not close or relabel whatever park is current.
                return ""
            sql = (
                "UPDATE xaacp_park_log SET last_park_return_at=MAX(?, COALESCE(last_park_enter_at, ?)), "
                "last_return_kind=?, last_return_reason=?, last_elapsed_seconds=?, updated_at=? "
                "WHERE session_id=? AND actor_id=?"
            )
            params: list = [now, now, return_kind, str(return_reason or ""),
                            None if elapsed_seconds is None else max(0.0, float(elapsed_seconds)),
                            now, session_id, actor_id, park_id]
            sql += " AND last_park_id=?"
            conn.execute(sql, params)
            conn.commit()
    except Exception:
        logger.debug("xaacp park bookkeeping failed", exc_info=True)
    return ""


def _xaacp_park_register(
    project_root: Path,
    session_id: str,
    actor_id: str,
    *,
    requested_seconds: float | None = None,
    granted_seconds: float | None = None,
    park_key: str = "",
    continuation: bool = False,
) -> tuple[str, int | None, str]:
    """#1185: register a park in the authoritative park log;
    ``(park_id, generation, epoch)``.

    ``park_id`` is an IDENTITY only (a forwarded park's client-minted key, or a
    fresh random id); it carries no order. The GENERATION is assigned here, by
    the server, in the registering statement itself (``last_park_gen + 1`` in
    the same UPSERT, read back with RETURNING), so registration order IS
    generation order whatever any client or host clock says. A continuation
    slice renewing its own current park keeps that park's generation; one
    whose park was overtaken changes nothing and gets ``None`` (it owns no
    generation, so it mutates no lease). ``epoch`` is the park log's durable
    random id (``xaacp_stream.ensure_park_epoch``), read in the same write:
    generations compare only within one epoch, so a recreated park log (new
    epoch, generations from 1) can never be wedged behind a lease armed under
    the old one. A fault returns ``("", None, "")``."""
    from .xaacp_stream import ensure_park_epoch

    try:
        now = time.time()
        pid = str(park_key or "").strip()[:64] or uuid4().hex[:16]
        renew = bool(continuation and park_key)
        with _connect(project_root) as conn:
            conn.execute("BEGIN IMMEDIATE")
            epoch = ensure_park_epoch(conn)
            prior = conn.execute(
                "SELECT last_park_id, last_park_return_at FROM xaacp_park_log WHERE session_id=? AND actor_id=?",
                (session_id, actor_id),
            ).fetchone()
            row = conn.execute(
                "INSERT INTO xaacp_park_log (session_id, actor_id, last_park_enter_at, "
                "last_park_requested_seconds, last_park_granted_seconds, last_park_id, "
                "last_park_gen, updated_at, last_park_forwarded) "
                "VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?) ON CONFLICT(session_id, actor_id) DO UPDATE SET "
                "last_park_enter_at=excluded.last_park_enter_at, "
                "last_park_forwarded=excluded.last_park_forwarded, "
                "last_park_requested_seconds=excluded.last_park_requested_seconds, "
                "last_park_granted_seconds=excluded.last_park_granted_seconds, "
                "last_park_id=excluded.last_park_id, "
                "last_park_return_at=NULL, "
                + (
                    # the same park's next slice: same generation, and only
                    # while its key is still the current one
                    "last_park_gen=xaacp_park_log.last_park_gen, updated_at=excluded.updated_at "
                    "WHERE xaacp_park_log.last_park_id=excluded.last_park_id "
                    if renew
                    else "last_park_gen=COALESCE(xaacp_park_log.last_park_gen, 0) + 1, "
                    "updated_at=excluded.updated_at "
                )
                + "RETURNING last_park_gen",
                (session_id, actor_id, now, requested_seconds, granted_seconds, pid, now, int(bool(park_key))),
            ).fetchone()
            if (
                not renew and row is not None and prior is not None
                and str(prior[0] or "") and str(prior[0]) != pid and prior[1] is None
            ):
                # #1309: a DIFFERENT park supersedes one that was still live
                # (it never recorded a return), so nothing it handed out can
                # have reached the client through it: release its unproven
                # hand-outs NOW (the #1287 mechanism, scoped to that park) and
                # this park redelivers them at once. Same transaction.
                from .xaacp_stream import release_park_handouts

                release_park_handouts(conn, session_id=session_id, actor_id=actor_id,
                                      park_id=str(prior[0]), now=now)
            conn.commit()
        gen = int(row[0]) if row is not None and row[0] is not None else 0
        return pid, (gen if gen > 0 else None), epoch
    except Exception:
        logger.debug("xaacp park registration failed", exc_info=True)
        return "", None, ""


def _xaacp_park_is_current(conn, session_id: str, actor_id: str, park_id: str) -> bool | None:
    """#1185: is ``park_id`` still the actor's newest park?

    True = yes, False = a newer park owns the actor. None = UNKNOWN (no park
    id, a missing row, a read fault). Unknown is FAIL-CLOSED for every caller:
    no claim, no lease settle -- ownership that cannot be proven is not held."""
    if not park_id:
        return None
    try:
        row = conn.execute(
            "SELECT last_park_id FROM xaacp_park_log WHERE session_id=? AND actor_id=?",
            (session_id, actor_id),
        ).fetchone()
    except Exception:
        return None
    if row is None or not str(row[0] or ""):
        return None
    return str(row[0]) == park_id


def _park_owned_now(project_root: Path, session_id: str, actor_id: str, park_id: str) -> bool | None:
    """Tri-state ownership on a fresh connection (see ``_xaacp_park_is_current``)."""
    try:
        with _connect(project_root) as own:
            return _xaacp_park_is_current(own, session_id, actor_id, park_id)
    except Exception:
        return None


#: Upper bound on events one wait_next return hands over (design rule: all
#: pending ones, in order, bounded). #1318: the rest stay queued and page out
#: through later wait_next calls.
XAACP_WAIT_NEXT_BATCH = 10
#: #1318: upper bound on one serialized wait_next result, every host. Each
#: entry is cut to XAACP_WAIT_NEXT_ENTRY_MAX_BYTES, so BATCH entries plus the
#: top-level fields (receipt, cursor, protocol stamp) stay under it. A
#: smaller batch gives each entry a larger share of the same budget. The
#: tool-result rail attaches to a park reply only the notices that keep the
#: whole result under it (notification_injector.fit_park_notices).
#: #1318 I10: on the gate the bound is measured on the SERVED JSON-RPC body,
#: which echoes the request id once -- an id ingress has already capped at
#: outer_gate_transport._OGT_REQUEST_ID_MAX_CHARS (256) characters; a longer
#: id is refused before dispatch. xaacp_read pages (#1318 I9) share the bound.
XAACP_WAIT_NEXT_MAX_BYTES = 24 * 1024
#: Room kept for the top-level fields of a wait_next result.
_WAIT_NEXT_RESULT_RESERVE_BYTES = 4 * 1024
XAACP_WAIT_NEXT_ENTRY_MAX_BYTES = (
    XAACP_WAIT_NEXT_MAX_BYTES - _WAIT_NEXT_RESULT_RESERVE_BYTES
) // XAACP_WAIT_NEXT_BATCH
#: Preview length (characters) a wait_next entry always cuts these fields to.
#: An outcome's ``response`` / ``ack_body`` is a preview on every delivery.
_WAIT_NEXT_PREVIEW_CHARS = {
    "response": 600, "ack_body": 300,
    "subject": 200, "headline": 200, "subject_ref": 200, "acked_by": 120,
}
#: Text fields cut further, longest first, while an entry is over its share
#: of the result budget. ``body`` is kept whole when it fits that share.
_WAIT_NEXT_SHRINKABLE = (*_WAIT_NEXT_PREVIEW_CHARS, "body")
_WAIT_NEXT_ELLIPSIS = "…"
#: A text field at or under this length is never cut further.
_WAIT_NEXT_MIN_CHARS = 16
#: Room the base batch leaves under XAACP_WAIT_NEXT_MAX_BYTES for the
#: tool-result rail's "N notice(s) pending" stub.
_WAIT_NEXT_RAIL_RESERVE_BYTES = 1024
#: Smallest per-entry share tried when a single entry must shrink to fit.
_WAIT_NEXT_MIN_ENTRY_BYTES = 256


def wait_next_local_render_bytes(result: dict) -> int:
    """The local surface's size of a wait_next result: its JSON, measured
    ASCII-escaped, compact and indented, whichever is larger."""
    return max(
        len(json.dumps(result, ensure_ascii=True, default=str)),
        len(json.dumps(result, ensure_ascii=True, indent=2, default=str)),
    )


#: #1318: how the SURFACE returning this request serializes a wait_next
#: result (``callable(dict) -> bytes``); unset = the local surface. The gate
#: transport sets its own renderer around the call (``wait_next_render``).
_WAIT_NEXT_RENDER: contextvars.ContextVar = contextvars.ContextVar("aidocs_wait_next_render", default=None)


@contextlib.contextmanager
def wait_next_render(render):
    """Measure wait_next results in this context with ``render``."""
    token = _WAIT_NEXT_RENDER.set(render)
    try:
        yield
    finally:
        _WAIT_NEXT_RENDER.reset(token)


def wait_next_rendered_bytes(result: dict) -> int:
    """Size of ``result`` as the current surface will serialize it, with the
    ai_msg protocol stamp applied (it is added after the park returns)."""
    from .xaacp_protocol import stamp

    render = _WAIT_NEXT_RENDER.get() or wait_next_local_render_bytes
    stamped = stamp(dict(result))
    try:
        return int(render(stamped))
    except Exception:  # noqa: BLE001 -- an unusable renderer falls back to the local measure
        return wait_next_local_render_bytes(stamped)


def xaacp_stream_activity_marker(
    project_root: Path,
    *,
    session_id: str,
    actor_id: str,
) -> dict:
    """THE CAUSAL ACTIVITY MARKER (#1061, for lane-consul-stop). Read-only.

    `marker` changes iff the actor's stream saw activity: an event addressed to
    it (incoming or outcome) or an event created by a message it sent. An idle
    wait_next timeout leaves it unchanged, so a Stop that re-parks can compare
    markers and emit NO duplicate turn mirror. Session-scoped, exact actor.
    """
    sid = str(session_id or "").strip()
    aid = str(actor_id or "").strip()
    if not sid or not aid:
        return {"ok": False, "status": "invalid", "error": "session_id and actor_id required"}
    with _connect(project_root) as conn:
        received = conn.execute(
            "SELECT COALESCE(MAX(seq), 0) FROM xaacp_stream WHERE session_id=? AND reader_actor_id=?",
            (sid, aid),
        ).fetchone()[0]
        sent = conn.execute(
            "SELECT COALESCE(MAX(s.seq), 0) FROM xaacp_stream s JOIN messages m ON m.id = s.message_id "
            "WHERE s.session_id=? AND m.sender_actor_id=? AND s.event_kind='incoming'",
            (sid, aid),
        ).fetchone()[0]
    received, sent = int(received or 0), int(sent or 0)
    return {
        "ok": True,
        "session_id": sid,
        "actor_id": aid,
        "last_received_cursor": received,
        "last_sent_cursor": sent,
        "marker": f"{sid}:{aid}:{max(received, sent)}",
    }


#: wait_next is ACTOR-SCOPED and MINIMAL (a deliberate breaking contract
#: change): it returns only the id of the message being answered plus the
#: response, or other messages that reached the agent. These are
#: the ONLY per-entry fields the caller gets. Everything else -- the transport
#: bookkeeping (claim_id, lease, reclaim_count, notice_id, delivered_at), the
#: per-entry `state` block, protocol/session/lane/metadata/rank noise -- stays
#: on the stream ROW and in the full entry the server audits and judges, and
#: is one `xaacp_read(message_id)` away in full.
#:
#: OUTCOME (an ack / reply / decision on a message THIS actor sent): the id it
#: answers, what it was about, and the answer. Never the caller's own body.
_WAIT_NEXT_OUTCOME_FIELDS = (
    "id", "entry_kind", "subject", "message_kind", "outcome_state", "response", "ack_body",
    "acked_by", "acked_at", "answered_at", "thread_id", "correlation_id", "content_warning",
    # #1309: an outcome keeps the receipt rule too.
    "redelivery", "original_receipt", "receipt_token",
)
#: INCOMING (a new message to this actor): what it needs to act on it.
#: `entry_kind` tells an incoming entry from an outcome in the one list;
#: `origin` is the server-attested provenance (agent / operator / hook) that
#: cannot be spoofed by a sender, and an operator prompt is acted on
#: differently from a peer's untrusted text.
_WAIT_NEXT_INCOMING_FIELDS = (
    "id", "entry_kind", "subject", "body", "message_kind", "sender_actor_id", "origin",
    "correlation_id", "thread_id", "reply_to_id", "created_at", "content_warning",
    "redelivery", "original_receipt", "receipt_token",
)
#: SYSTEM (an AIOS notice for this actor, notice_bus): what happened and what
#: to do about it. Server-authored; never a sender, never peer text. It keeps
#: the receipt rule of an incoming entry (no message row to re-read): echo the
#: receipt, or wait_next hands it out again, flagged as a redelivery.
_WAIT_NEXT_SYSTEM_FIELDS = (
    "id", "entry_kind", "notice_kind", "source", "headline", "body", "subject_ref", "created_at",
    "redelivery", "original_receipt", "receipt_token",
)


def _wait_next_entry_bytes(entry: dict) -> int:
    """Serialized size of one wait_next entry, measured the widest way a host
    may render it: ASCII-escaped (a non-ASCII character costs up to 12
    bytes) and indented as it sits inside the result."""
    return len(json.dumps(entry, ensure_ascii=True, indent=6))


def _wait_next_cut(entry: dict, field: str, keep: int, cut: list[str]) -> None:
    text = str(entry[field])
    if text.endswith(_WAIT_NEXT_ELLIPSIS) and field in cut:
        text = text[: -len(_WAIT_NEXT_ELLIPSIS)]
    entry[field] = text[: max(0, keep)] + _WAIT_NEXT_ELLIPSIS
    if field not in cut:
        cut.append(field)


def _xaacp_full_text_door(message_id: str) -> str:
    """#1318 I9: the PAGED full-text call a cut entry or a pointer names."""
    return (
        f"ai_msg(mode='xaacp_read', message_id='{message_id}', offset=0) -- paged: "
        "repeat with offset=next_offset until next_offset is null"
    )


def _wait_next_bounded(entry: dict, budget: int = XAACP_WAIT_NEXT_ENTRY_MAX_BYTES) -> dict:
    """#1318: one wait_next entry cut to at most ``budget`` serialized bytes
    (_wait_next_entry_bytes). The _WAIT_NEXT_PREVIEW_CHARS fields always
    become a preview; while the entry is still over budget the longest
    _WAIT_NEXT_SHRINKABLE field (and then a content warning's notice text)
    is cut in proportion to the overrun. A cut entry names the cut fields in
    ``truncated`` and, for a message or outcome, the ``full_text`` door
    (xaacp_read) that returns them whole. An entry that cannot fit even so
    keeps only its identity, state and receipt fields."""
    out = dict(entry)
    cut: list[str] = []
    for field, limit in _WAIT_NEXT_PREVIEW_CHARS.items():
        value = out.get(field)
        if isinstance(value, str) and len(value) > limit:
            _wait_next_cut(out, field, limit, cut)

    def _pointer(target: dict) -> dict:
        if cut:
            target["truncated"] = list(cut)
            # #1318 I8: a system notice is readable by id too (xaacp_read).
            if target.get("entry_kind") in ("incoming", "outcome", "system") and target.get("id"):
                target["full_text"] = _xaacp_full_text_door(str(target["id"]))
        return target

    while (size := _wait_next_entry_bytes(_pointer(dict(out)))) > budget:
        candidates = [
            (len(str(out[f])), f) for f in _WAIT_NEXT_SHRINKABLE
            if isinstance(out.get(f), str) and len(str(out[f])) > _WAIT_NEXT_MIN_CHARS
        ]
        warning = out.get("content_warning")
        if not candidates and isinstance(warning, dict) and isinstance(warning.get("notice"), str) \
                and len(warning["notice"]) > _WAIT_NEXT_MIN_CHARS * 8:
            candidates.append((len(warning["notice"]), "content_warning.notice"))
        if not candidates:
            break
        length, field = max(candidates)
        keep = min(length - 1, int(length * max(0.1, min(0.9, budget / size))))
        if field == "content_warning.notice":
            notice = dict(out["content_warning"])
            notice["notice"] = str(notice["notice"])[:keep] + _WAIT_NEXT_ELLIPSIS
            out["content_warning"] = notice
            if "content_warning" not in cut:
                cut.append("content_warning")
        else:
            _wait_next_cut(out, field, keep, cut)
    bounded = _pointer(out)
    if _wait_next_entry_bytes(bounded) <= budget:
        return bounded
    keep_fields = ("id", "entry_kind", "message_kind", "outcome_state", "notice_kind", "origin",
                   "redelivery", "original_receipt", "receipt_token")
    minimal = {k: out[k] for k in keep_fields if k in out and len(json.dumps(out[k])) <= 80}
    if isinstance(out.get("content_warning"), dict):
        minimal["content_warning"] = {"status": str(out["content_warning"].get("status") or "")[:40],
                                      "untrusted": True}
    cut[:] = [f for f in entry if f not in minimal]
    return _pointer(minimal)


def _wait_next_lean(entries: list[dict], receipt: str, entry_budget: int | None = None) -> list[dict]:
    """The AGENT-facing projection of wait_next entries (see the field lists
    above). An entry's `receipt_token` is kept only where it differs from the
    top-level `receipt` (a multi-entry reply). #1309: an OUTCOME follows the
    same receipt rule as an incoming entry -- unproven, it is redelivered
    (flagged) after its receipt lease, unless the state it reports was
    overtaken. #1318: each entry is bounded to an equal share of the result
    budget (never less than XAACP_WAIT_NEXT_ENTRY_MAX_BYTES), so the whole
    list fits XAACP_WAIT_NEXT_MAX_BYTES. xaacp_inbox and xaacp_read build
    their own replies and are not projected here. ``entry_budget`` overrides
    the share (xaacp_wait_next's cut to the surface's rendered budget)."""
    budget = entry_budget if entry_budget is not None else _wait_next_default_share(len(entries))
    return [_wait_next_bounded(_wait_next_projected(entry, receipt), budget) for entry in entries]


def _wait_next_projected(entry: dict, receipt: str) -> dict:
    """One entry reduced to its kind's agent-facing fields (see the field
    lists above), uncut. Its `receipt_token` is dropped where it equals the
    top-level `receipt` (a single-entry reply)."""
    kind = entry.get("entry_kind")
    fields = (
        _WAIT_NEXT_OUTCOME_FIELDS if kind == "outcome"
        else _WAIT_NEXT_SYSTEM_FIELDS if kind == "system"
        else _WAIT_NEXT_INCOMING_FIELDS
    )
    out = {k: entry[k] for k in fields if k in entry}
    if out.get("receipt_token") == receipt:
        out.pop("receipt_token", None)
    return out


def _wait_next_default_share(count: int) -> int:
    """The per-entry byte share of a ``count``-entry result: an equal part
    of the result budget, never less than XAACP_WAIT_NEXT_ENTRY_MAX_BYTES."""
    return max(
        XAACP_WAIT_NEXT_ENTRY_MAX_BYTES,
        (XAACP_WAIT_NEXT_MAX_BYTES - _WAIT_NEXT_RESULT_RESERVE_BYTES) // max(1, count),
    )


#: #1318 I6: a POINTER entry's subject (a system notice's headline) is cut
#: to this many characters.
_WAIT_NEXT_POINTER_SUBJECT_CHARS = 200
#: #1318 I6: no other field of a POINTER entry is longer than this.
_WAIT_NEXT_POINTER_FIELD_CHARS = 120
_WAIT_NEXT_POINTER_IDENTITY = ("id", "entry_kind", "message_kind", "outcome_state", "notice_kind")
_WAIT_NEXT_POINTER_RECEIPT = ("receipt_token", "redelivery", "original_receipt")


def _wait_next_pointer(entry: dict) -> dict:
    """#1318 I6: the FIXED-SIZE pointer form of one wait_next entry -- what an
    entry that does not fit even at the minimum share is delivered as, and
    what the gate swaps in when a served body is still over budget. It
    carries the entry's identity (id, entry_kind, message_kind,
    outcome_state / notice_kind when present), its subject (headline for a
    system notice) cut to _WAIT_NEXT_POINTER_SUBJECT_CHARS characters, its
    RECEIPT (receipt_token / redelivery / original_receipt, so the receipt
    stays echoable), the ``full_text`` door (xaacp_read: a message, an
    outcome or a system notice), and in ``truncated`` the names of the
    fields left out. Every field is bounded, whatever the input."""
    out: dict = {}
    for key in _WAIT_NEXT_POINTER_IDENTITY:
        value = entry.get(key)
        if isinstance(value, str) and value:
            out[key] = value[:_WAIT_NEXT_POINTER_FIELD_CHARS]
    text_key = "headline" if out.get("entry_kind") == "system" else "subject"
    text = entry.get(text_key)
    if isinstance(text, str) and text:
        if len(text) > _WAIT_NEXT_POINTER_SUBJECT_CHARS:
            text = text[: _WAIT_NEXT_POINTER_SUBJECT_CHARS - len(_WAIT_NEXT_ELLIPSIS)] + _WAIT_NEXT_ELLIPSIS
        out[text_key] = text
    if out.get("entry_kind") in ("incoming", "outcome", "system") and out.get("id"):
        # #1318 I8: every kind -- a system notice included -- keeps a durable
        # full-text door, so a receipted pointer never closes a delivery
        # whose text is gone.
        out["full_text"] = _xaacp_full_text_door(out["id"])
    for key in _WAIT_NEXT_POINTER_RECEIPT:
        value = entry.get(key)
        if isinstance(value, bool):
            out[key] = value
        elif isinstance(value, str) and value:
            out[key] = value[:_WAIT_NEXT_POINTER_FIELD_CHARS]
    left_out = [str(k)[:40] for k in entry if k not in out and k not in ("truncated", "full_text")]
    if left_out:
        out["truncated"] = left_out[:32]
    return out


def wait_next_pointer_only(result: dict) -> dict:
    """#1318 I6: ``result`` (a wait_next park reply) with every entry swapped
    for its POINTER form; the receipt and every other top-level field are
    kept as they are."""
    out = dict(result)
    out["messages"] = [_wait_next_pointer(m) for m in result.get("messages") or [] if isinstance(m, dict)]
    return out


#: #1318 I7: a wait_next park reply's own top-level fields -- what the gate's
#: last fallback keeps (plus the ``xaacp_*`` protocol stamp).
_WAIT_NEXT_CORE_FIELDS = ("ok", "status", "receipt", "cursor", "durable_receive_cursor", "messages")


def wait_next_core_fields(result: dict) -> dict:
    """#1318 I7: ``result`` reduced to the park's own fields and the protocol
    stamp -- everything a later shaping step added is dropped."""
    return {k: v for k, v in result.items() if k in _WAIT_NEXT_CORE_FIELDS or str(k).startswith("xaacp_")}


def wait_next_envelope_failure() -> dict:
    """#1318 I7: the bounded failure for a request whose irreducible envelope
    (its id, the protocol stamp, one pointer entry and its receipt) does not
    fit XAACP_WAIT_NEXT_MAX_BYTES. Nothing is delivered and no receipt given."""
    return {
        "ok": False,
        "status": "unavailable",
        "reason": "envelope_too_large",
        "error": (
            "wait_next cannot fit even one entry with this request's envelope (request id, "
            "protocol stamp, receipt) within the result bound; nothing was delivered. "
            "Retry with a shorter request id."
        ),
    }


def wait_next_release_receipt(project_root: Path, receipt: str) -> int:
    """#1318 I7: end NOW the receipt lease of the unproven hand-outs named by
    ``receipt`` (comma-joined claim ids) -- used when the gate could not
    serve the batch within its bound, so the next wait_next redelivers them
    at once instead of after RECEIPT_LEASE_SECONDS. Never raises; returns the
    rows released."""
    tokens = [t for t in dict.fromkeys(s.strip() for s in str(receipt or "").split(",")) if t]
    if not tokens:
        return 0
    try:
        with _connect(project_root) as conn:
            now = time.time()
            released = conn.execute(
                f"UPDATE xaacp_stream SET receipt_lease_expires_at=? WHERE claim_id IN "
                f"({','.join('?' * len(tokens))}) AND delivered_at IS NOT NULL AND received_at IS NULL "
                "AND receipt_lease_expires_at>?",
                (now, *tokens, now),
            ).rowcount
            conn.commit()
        return int(released or 0)
    except sqlite3.Error:
        logger.debug("wait_next receipt release failed", exc_info=True)
        return 0


def _wait_next_result_budget() -> int:
    """The base result budget: XAACP_WAIT_NEXT_MAX_BYTES less the rail stub."""
    return XAACP_WAIT_NEXT_MAX_BYTES - _WAIT_NEXT_RAIL_RESERVE_BYTES


def _wait_next_trial(receipt: str, messages: list[dict]) -> dict:
    return {"ok": True, "status": "message", "receipt": receipt, "cursor": 0,
            "durable_receive_cursor": 0, "messages": messages}


def _wait_next_receipt(entries: list[dict]) -> str:
    return ",".join(str(e.get("receipt_token") or "") for e in entries if e.get("receipt_token"))


def _wait_next_fit(entries: list[dict]) -> tuple[int, int]:
    """#1318 I5 step 2, FIT: how many of ``entries`` (in order) one wait_next
    result carries, and at what per-entry share, so the result -- as the
    current surface renders it (wait_next_rendered_bytes) -- stays within
    _wait_next_result_budget(). All of them at their normal share when they fit;
    otherwise each keeps the minimum share and entries are dropped from the
    tail; a single entry that still does not fit gets a smaller share, down
    to _WAIT_NEXT_MIN_ENTRY_BYTES. Never fewer than one entry. Decided on
    entries that are NOT claimed yet: only the rows counted here are
    claimed afterwards (see xaacp_wait_next). A single entry that fits at
    no share is served as a POINTER (_wait_next_messages, I6).

    I7: a count is accepted only if the POINTER-only form of those entries,
    with this request's whole envelope, fits too (the gate's fallback may
    serve it). ``(0, 0)`` = not even one pointer fits: claim nothing."""
    budget = _wait_next_result_budget()

    def _pointers_fit(count: int) -> bool:
        # I7: the gate may serve ANY batch in its pointer-only form, so that
        # form -- with this request's envelope, measured by the surface's own
        # renderer (request id included) -- must fit before anything is claimed.
        subset = entries[:count]
        receipt = _wait_next_receipt(subset)
        pointers = [_wait_next_pointer(_wait_next_projected(e, receipt)) for e in subset]
        return wait_next_rendered_bytes(_wait_next_trial(receipt, pointers)) <= budget

    def _fits(count: int, share: int) -> bool:
        subset = entries[:count]
        receipt = _wait_next_receipt(subset)
        lean = _wait_next_lean(subset, receipt, share)
        return wait_next_rendered_bytes(_wait_next_trial(receipt, lean)) <= budget and _pointers_fit(count)

    if not entries or not _pointers_fit(1):
        return 0, 0  # I7: not even one pointer fits this envelope -- claim nothing
    share = _wait_next_default_share(len(entries))
    if _fits(len(entries), share):
        return len(entries), share
    count, share = len(entries), XAACP_WAIT_NEXT_ENTRY_MAX_BYTES
    while not _fits(count, share):
        if count > 1:
            count -= 1
        elif share > _WAIT_NEXT_MIN_ENTRY_BYTES:
            share = max(_WAIT_NEXT_MIN_ENTRY_BYTES, share // 2)
        else:
            break
    return count, share


def _wait_next_messages(entries: list[dict], share: int) -> list[dict]:
    """#1318: the projection of the DELIVERED ``entries`` at the fitted
    ``share``. I6 NO-FIT IS BOUNDED: if that result is still over budget
    (an entry no share fits), every entry is served in its fixed-size
    POINTER form instead, receipt kept."""
    receipt = _wait_next_receipt(entries)
    messages = _wait_next_lean(entries, receipt, share)
    if wait_next_rendered_bytes(_wait_next_trial(receipt, messages)) <= _wait_next_result_budget():
        return messages
    return [_wait_next_pointer(_wait_next_projected(e, receipt)) for e in entries]


def _wait_next_walk(
    conn: sqlite3.Connection,
    *,
    session_id: str,
    actor_id: str,
    lane_id: str,
    span_all_lanes: bool,
    park_id: str,
    now: float,
    cancel: threading.Event | None,
    limit: int,
    notes: list,
    accept=None,
) -> list:
    """The wait_next claim walk on ``conn``'s open transaction: up to
    ``limit`` claims, each its own CAS (xaacp_stream.claim_next) conditional
    on this park still owning the actor. Each claim runs in a SAVEPOINT; a
    claimed row ``accept(seq)`` refuses (a row that was not fitted) is
    rolled back to that savepoint -- with every side effect of its claim --
    and the walk stops. ``notes`` collects the kept claims' notes."""
    from . import xaacp_stream

    events: list = []
    floor = 0
    while len(events) < limit:
        if cancel is not None and cancel.is_set():
            # Checked before EVERY claim (r0b2 4c1a668f-39c): a cancelled
            # request claims nothing more.
            break
        step: list = []
        conn.execute("SAVEPOINT wait_next_claim")
        claimed = xaacp_stream.claim_next(
            conn,
            session_id=session_id,
            actor_id=actor_id,
            lane_id=lane_id,
            span_all_lanes=span_all_lanes,
            after_cursor=floor,
            via="wait_next",
            now=now,
            audit=step,
            park_guard=(park_id, ""),
        )
        if claimed is not None and accept is not None and not accept(int(claimed["seq"])):
            conn.execute("ROLLBACK TO SAVEPOINT wait_next_claim")
            conn.execute("RELEASE SAVEPOINT wait_next_claim")
            break
        conn.execute("RELEASE SAVEPOINT wait_next_claim")
        notes.extend(step)
        if claimed is None:
            break
        events.append(claimed)
        floor = int(claimed["seq"])
    return events


def _wait_next_select(
    conn: sqlite3.Connection,
    *,
    session_id: str,
    actor_id: str,
    lane_id: str,
    span_all_lanes: bool,
    park_id: str,
    now: float,
    cancel: threading.Event | None,
) -> tuple[list, list]:
    """#1318 I5 step 1, SELECT -- READ-ONLY: the rows the next claim walk
    would hand out, in order, and that walk's notes. The REAL walk runs (so
    the selection is exactly claim_next's: redeliveries first, overtaken
    outcomes and void notices stepped over), inside a transaction that is
    ALWAYS rolled back: no write it makes is ever committed or visible to
    another connection. Nothing is claimed here."""
    from . import xaacp_stream

    notes: list = []
    if conn.in_transaction:
        conn.commit()
    # #1318 I12: the walk below is rolled back, so the claim walk's skip of an
    # unowned system event would never stick; supersede those DURABLY first.
    xaacp_stream.supersede_unowned_notices(conn, session_id=session_id, actor_id=actor_id, now=now)
    if conn.in_transaction:
        conn.commit()
    conn.execute("BEGIN IMMEDIATE")
    try:
        rows = _wait_next_walk(
            conn, session_id=session_id, actor_id=actor_id, lane_id=lane_id,
            span_all_lanes=span_all_lanes, park_id=park_id, now=now, cancel=cancel,
            limit=XAACP_WAIT_NEXT_BATCH, notes=notes,
        )
    finally:
        conn.rollback()
    return rows, notes


def _wait_next_mark(entries: list[dict], events: list, notes: list) -> list[dict]:
    """Stamp each entry with its event's receipt token and redelivery flag.

    ONE RECEIPT TOKEN PER DELIVERY: echo `receipt` on your next ai_msg call
    (receipt=...) to prove these arrived; until then they stay in flight and
    are redelivered (with new tokens) after the lease. #1204: a REDELIVERY
    is never passed off as a new entry: it says so and names the receipt it
    replaces (the one it was first sent with)."""
    redelivery_of = {int(n[1]): str(n[2] or "") for n in notes if n[0] == "redelivery_of"}
    for entry, event in zip(entries, events, strict=True):
        entry["receipt_token"] = str(event["claim_id"] or "")
        seq = int(event["seq"])
        entry["redelivery"] = seq in redelivery_of
        entry.pop("original_receipt", None)
        if seq in redelivery_of:
            entry["original_receipt"] = redelivery_of[seq]
    return entries


def _sqlite_contended(exc: BaseException) -> bool:
    text = str(exc).lower()
    return isinstance(exc, sqlite3.OperationalError) and ("locked" in text or "busy" in text)


def xaacp_wait_next(
    project_root: Path,
    *,
    session_id: str,
    target_actor_id: str,
    lane_id: str,
    reader_actor_kind: str = "",
    after_cursor: int = 0,
    timeout_seconds: float | None = None,
    poll_interval_seconds: float = 0.25,
    park_key: str = "",
    park_continuation: bool = False,
) -> dict:
    """Block for the next event on the caller's ONE ordered stream (#1061).

    #1185: ONE live park per (session, actor). A new park supersedes any older
    one: the older returns promptly with status "superseded", having claimed,
    delivered and read nothing. ``park_key``/``park_continuation`` are a
    forwarded park's identity across its hub slices (see ``_xaacp_park_record``).

    Returns the oldest undelivered stream event (incoming message or outcome of
    a message the caller sent) with ``cursor > durable_receive_cursor``,
    claiming its delivery atomically. ``after_cursor`` is DEPRECATED, ignored
    for delivery, and accepted for compatibility until removed (#1104); an
    already-handed-out event is never returned again, whatever cursor is
    passed. Not lossless: see the receive cursor contract below. History and replay belong to ``xaacp_inbox``. Returning an event
    does NOT mark it read or decide it.
    """
    required = {
        "session_id": session_id,
        "target_actor_id": target_actor_id,
    }
    if str(reader_actor_kind or "").strip().lower() not in _XAACP_LANELESS_KINDS:
        required["lane_id"] = lane_id
    invalid = _xaacp_required(**required)
    if invalid:
        return {**invalid, "cursor": after_cursor}
    refused = _xaacp_authority_refusal(project_root)
    if refused is not None:
        return {**refused, "cursor": after_cursor}

    session_id = str(session_id).strip()
    target_actor_id = str(target_actor_id).strip()
    lane_id = str(lane_id).strip()
    # #1022: a blocking wait must see exactly what the polled inbox sees --
    # otherwise a conductor parked on wait_next sleeps through the very lane
    # report it is waiting for. Same predicate, same rule, same exact
    # session_id/target_actor_id on both sides.
    span_all_lanes = _xaacp_spans_all_lanes(reader_actor_kind, lane_id)
    try:
        cursor = int(after_cursor)
        # OMITTED = the caller's HOST default, never 0 (an explicit 0 is a poll).
        timeout = _wait_requested_seconds(project_root, timeout_seconds)
        poll_interval = float(poll_interval_seconds)
    except (TypeError, ValueError):
        return {
            "ok": False,
            "status": "invalid",
            "error": "after_cursor must be an integer and timeout values must be finite numbers",
            "cursor": after_cursor,
        }
    if cursor < 0 or timeout != timeout or poll_interval != poll_interval or timeout in {float("inf"), float("-inf")} or poll_interval in {float("inf"), float("-inf")}:
        return {
            "ok": False,
            "status": "invalid",
            "error": "after_cursor must be non-negative and timeout values must be finite numbers",
            "cursor": cursor,
        }

    # ── DRT-11/13: THE PARK IS THE LEASE'S ARM AND ITS SETTLE ────────────
    # `ReceiveLeaseStore.settle` HAD NO PRODUCTION CALLER. Every lease armed
    # at Stop therefore aged into `rearm_overdue` EVEN WHEN THE ACTOR PARKED
    # CORRECTLY, which makes the first thing the observability surface ships a
    # FALSE-ALARM GENERATOR: a dashboard reporting every actor delinquent,
    # including the ones doing exactly the right thing. That had to be closed
    # before anything consumes `overdue` / `claim_alarm`, because an alarm
    # surface that cries wolf on its first day is one an operator learns to
    # ignore permanently.
    #
    # ARM BEFORE THE PARK CAN BLOCK, SETTLE AT EVERY RETURN. The arm goes
    # here -- after validation, before the backlog probe -- rather than next
    # to `deadline` below, because the backlog probe can RETURN a message
    # without ever reaching `deadline`; arming later would leave that whole
    # path unaccounted. All three exits (backlog, message, timeout) settle.
    #
    # ENTIRELY INSIDE try/except: this is bookkeeping wrapped around a
    # delivery rail. A broken lease ledger must never be able to fail, delay
    # or alter a message delivery -- the lease describes the park, it does
    # not govern it.
    effective, cancel = _wait_next_budget(project_root, timeout)
    _lease_route = {
        "session_id": session_id,
        "actor_id": target_actor_id,
        "lane_id": lane_id,
        "actor_kind": str(reader_actor_kind or ""),
    }
    # #1185: the lease belongs to the actor's CURRENT park. It is armed after
    # the park registers, and only when this park owns the actor.
    def _arm_lease() -> None:
        try:
            from .receive_lease_store import ReceiveLeaseStore as _ReceiveLeaseStore

            _ReceiveLeaseStore().arm(
                project_root,
                # The lease covers the park actually granted, not the one asked.
                lease_seconds=max(effective, 1.0) + 30.0,
                cursor=cursor,
                # The compare-and-set on the SERVER generation is in the arm's
                # OWN statement (#1185).
                park_gen=park_gen,
                park_epoch=park_epoch,
                **_lease_route,
            )
        except Exception:
            pass

    # #1061 consul-stop: the AUTHORITY's own park bookkeeping (this function
    # runs gate-side for cloud actors), readable via xaacp_last_park.
    park_id = ""
    park_gen: int | None = None
    park_epoch = ""
    for _attempt in range(5):
        park_id, park_gen, park_epoch = _xaacp_park_register(
            project_root, session_id, target_actor_id,
            requested_seconds=timeout, granted_seconds=effective,
            park_key=str(park_key or ""), continuation=bool(park_continuation),
        )
        if park_id:
            break
        time.sleep(0.05 * (_attempt + 1))
    if not park_id:
        # FAIL CLOSED (#1185): a park that cannot register owns nothing and
        # must claim nothing.
        return {
            "ok": False,
            "status": "unavailable",
            "reason": "park_ownership_unknown",
            "error": "wait_next could not register its park; nothing was claimed",
            "cursor": cursor,
        }
    if park_gen is not None:  # no generation (an overtaken slice): no lease write
        _arm_lease()
    _audit_event(
        project_root,
        session_id,
        action_kind="wait_next_park_enter",
        target_entity=target_actor_id,
        payload={
            "session_id": session_id,
            "actor_id": target_actor_id,
            "lane_id": lane_id,
            "actor_kind": str(reader_actor_kind or ""),
            "after_cursor": cursor,
            "timeout_seconds": timeout,
        },
        event_kind="consul_park_enter",
    )

    def _lease_settle(return_kind: str, delivered: int, outcome: dict | None = None) -> None:
        # The SAME outcome the caller gets, written where the operator sees it
        # too (operator: "i want to know what happened in the waits, me and
        # agent alike"): the park log and the audit log.
        info = dict(outcome or {})
        info.setdefault("reason", return_kind)
        info.setdefault("elapsed_seconds", round(time.monotonic() - park_started, 3))
        _xaacp_park_record(
            project_root, session_id, target_actor_id, enter=False, return_kind=return_kind,
            return_reason=str(info.get("reason") or ""), elapsed_seconds=info.get("elapsed_seconds"),
            park_id=park_id,
        )
        _audit_event(
            project_root,
            session_id,
            action_kind="wait_next_outcome",
            target_entity=target_actor_id,
            payload={
                "session_id": session_id,
                "actor_id": target_actor_id,
                "lane_id": lane_id,
                "status": return_kind,
                "delivered": int(info.pop("delivered", 0) or 0),
                "requested_seconds": timeout,
                "granted_seconds": effective,
                **info,
            },
            event_kind="stream_deliver",
        )
        # #1185: ONLY the actor's current park settles its receive lease; the
        # ownership test is inside the settle's own statement (the server
        # generation), so a superseded or ownership-unknown park mutates nothing.
        if park_gen is None:
            return
        try:
            from .receive_lease_store import ReceiveLeaseStore as _RLS

            _RLS().settle(
                project_root,
                session_id=_lease_route["session_id"],
                actor_id=_lease_route["actor_id"],
                lane_id=_lease_route["lane_id"],
                return_kind=return_kind,
                cursor=int(delivered),
                park_gen=park_gen,
                park_epoch=park_epoch,
            )
        except Exception:
            pass

    # THE RECEIVE CURSOR CONTRACT (#1061 r0b 2026-09-14; restated #1104).
    # The stream event's `seq` is assigned at APPEND time. A return CLAIMS, in
    # seq order, the undelivered events with seq > the server-held
    # durable_receive_cursor, each by compare-and-set on `delivered_at IS
    # NULL`, so none can be handed out twice -- not to this waiter, not to a
    # concurrent notice rail. `after_cursor` is DEPRECATED, IGNORED FOR
    # DELIVERY, and accepted for compatibility until removed: it never moves
    # the scanner, the timeout cursor, the remote park or the durable cursor
    # (it is only validated and recorded in the park bookkeeping/audit). The
    # returned `cursor` is the seq of the last event handed out, or on timeout
    # the durable watermark -- never a position past an undelivered event. A
    # stored durable cursor found past an open event is healed DOWN, audited.
    # NOT LOSSLESS: a claim is stamped delivered when the server hands the
    # event out, before the response is known to reach the consumer, so a
    # response lost in transport loses that delivery (separately filed risk).
    # Measured
    # defects this replaces: (1) after_cursor=0 bootstrapped on the oldest
    # OUTSTANDING row, and an ACKED-but-undecided row is outstanding, so it
    # replayed; (2) cursor>0 then walked every later ROWID regardless of state,
    # replaying hours-old decided rows in order (45 -> 48 -> 49 -> 52 -> 53);
    # (3) outcome entries had no position of their own and were returned with
    # the CALLER'S cursor echoed back, so two different events both came back
    # "at cursor 55". Delivery, read and decision stay three facts: a claim
    # never marks read and never decides.
    from . import xaacp_stream

    park_started = time.monotonic()
    deadline = park_started + effective
    poll_interval = max(0.01, min(poll_interval, 1.0))
    # IDLE POLLS ARE READ-ONLY (r0b2 d0f57457-223, prototype): the write path
    # below (expiry, claims, cursor upkeep) runs on the first pass, whenever a
    # read-only probe sees something claimable or due to expire, and once at
    # the deadline (so a timeout reports the exact watermark). Every other
    # poll takes no write lock. A "database is locked" on the write path is
    # retried, never fatal to the park.
    full_pass_due = True
    durable = 0
    idle = _IdleProbe(
        project_root,
        session_id=session_id,
        actor_id=target_actor_id,
        lane_id=lane_id,
        span_all_lanes=span_all_lanes,
    )

    progress_pacer = _WaitProgressPacer(effective)
    heartbeat = {"at": time.monotonic()}

    def _park_heartbeat() -> None:
        # The park proves it is still IN FLIGHT (the lease's park_live_until),
        # so a live park is never asked to re-arm, and one whose process died
        # stops reading live within one TTL rather than at its requested
        # timeout. Only this park's generation renews; never fatal.
        if park_gen is None or time.monotonic() - heartbeat["at"] < XAACP_PARK_HEARTBEAT_SECONDS:
            return
        heartbeat["at"] = time.monotonic()
        try:
            from .receive_lease_store import ReceiveLeaseStore as _RLS

            _RLS().renew_park(
                project_root,
                session_id=_lease_route["session_id"],
                actor_id=_lease_route["actor_id"],
                lane_id=_lease_route["lane_id"],
                park_gen=park_gen,
                park_epoch=park_epoch,
            )
        except Exception:  # noqa: BLE001
            pass

    def _park_sleep() -> None:
        # Every wait in the park: backed off with the park's age, never past
        # the deadline, and woken at once when the request is cancelled.
        progress_pacer.tick(time.monotonic() - park_started)  # MCP progress, paced
        _park_heartbeat()
        interval = _wait_poll_interval(time.monotonic() - park_started, poll_interval)
        interval = min(interval, max(0.0, deadline - time.monotonic()))
        if cancel is not None:
            cancel.wait(interval)
        else:
            time.sleep(interval)
    def _park_current(conn=None) -> bool | None:
        # Tri-state: True owned / False superseded / None unknown (fail closed).
        if conn is None:
            return _park_owned_now(project_root, session_id, target_actor_id, park_id)
        return _xaacp_park_is_current(conn, session_id, target_actor_id, park_id)

    def _ownership_unknown_return() -> dict:
        return {
            "ok": False,
            "status": "unavailable",
            "reason": "park_ownership_unknown",
            "error": "wait_next could not prove it owns this actor's park; nothing was claimed",
            "cursor": cursor,
        }

    def _superseded_return() -> dict:
        # #1185: a NEWER park for this actor took over. Claim nothing, mark
        # nothing, and do NOT settle the receive lease (the newer park owns it;
        # the park log already drops this park's return by id).
        outcome = {
            "reason": "superseded",
            "elapsed_seconds": round(time.monotonic() - park_started, 3),
            "requested_seconds": timeout,
            "granted_seconds": effective,
        }
        _audit_event(
            project_root,
            session_id,
            action_kind="wait_next_outcome",
            target_entity=target_actor_id,
            payload={
                "session_id": session_id,
                "actor_id": target_actor_id,
                "lane_id": lane_id,
                "status": "superseded",
                "delivered": 0,
                **outcome,
            },
            event_kind="stream_deliver",
        )
        return {
            "ok": True,
            "status": "superseded",
            "cursor": cursor,
            "note": (
                "a newer wait_next from this actor superseded this park; nothing was "
                "claimed. Do not re-arm because of this status."
            ),
            **outcome,
        }

    while True:
        if cancel is not None and cancel.is_set():
            # The request is gone: return WITHOUT claiming anything, so the
            # next live waiter gets every undelivered event.
            outcome = _wait_outcome("cancelled", timeout, effective, time.monotonic() - park_started)
            _lease_settle("cancelled", cursor, outcome)
            return {"ok": False, "status": "cancelled", "cursor": cursor, **outcome}
        owned = _park_current()
        if owned is False:
            return _superseded_return()
        if owned is None:
            return _ownership_unknown_return()
        now = time.time()
        at_deadline = time.monotonic() >= deadline
        if not (full_pass_due or at_deadline) and not idle.has_work(now):
            _park_sleep()
            continue
        events = []
        notes: list = []
        candidates: list = []
        probe_notes: list = []
        try:
            with _connect(project_root) as conn:
                _xaacp_expire_due(conn, now=now, session_id=session_id)
                # The parked actor's own stalled requests warn it HERE, so the
                # park wakes on them (xaacp_stall_watch).
                _xaacp_stall_sweep(project_root, conn, session_id=session_id,
                                   actor_id=target_actor_id, now=now)
                in_txn_owned = _park_current(conn)
                if in_txn_owned is False:
                    return _superseded_return()
                if in_txn_owned is None:
                    return _ownership_unknown_return()
                # A wait_next delivery is READ once its RECEIPT is proven (the
                # echoed receipt token, an ack, a by-id read) -- never at
                # hand-out, whose reply may be lost (r0b2 block). #1309: no
                # exception for an OUTCOME any more -- its outcome_seen mark is
                # written by the echoed receipt (confirm_by_tokens), never here.
                durable = xaacp_stream.receive_cursor(
                    conn,
                    session_id=session_id,
                    actor_id=target_actor_id,
                    lane_id=lane_id,
                    span_all_lanes=span_all_lanes,
                    now=now,
                    audit=notes,
                )
                conn.commit()
                # DESIGN DECISION (2026-09-14): wait_next is a blocking read that
                # hands the reader ALL its pending undelivered events, in order,
                # bounded -- then unblocks. Each is its own CAS claim.
                # #1104: the scan starts at the server-held watermark, NEVER at the
                # caller's after_cursor. Using after_cursor as a floor skipped every
                # undelivered event below it -- and callers pass the stream_cursor a
                # SEND returned, which is a position in the TARGET's stream, so an
                # entry that landed for this reader just before its own send was
                # never delivered. Dedup is the delivery CAS, not the caller's cursor.
                #
                # #1318 I5 FIT BEFORE CLAIM, step 1 -- SELECT, read-only: the rows
                # the claim walk would hand out (rolled back, nothing claimed).
                candidates, probe_notes = _wait_next_select(
                    conn, session_id=session_id, actor_id=target_actor_id, lane_id=lane_id,
                    span_all_lanes=span_all_lanes, park_id=park_id, now=now, cancel=cancel,
                )
        except sqlite3.OperationalError as exc:
            if not _sqlite_contended(exc):
                raise
            # The transaction rolled back (nothing claimed). Retry the write
            # path on the next poll; at the deadline, time out with the last
            # watermark read (never past an undelivered event).
            candidates, notes = [], []
            if not at_deadline:
                full_pass_due = True
                _park_sleep()
                continue
        else:
            full_pass_due = False
        entries: list[dict] = []
        messages: list[dict] = []
        if candidates:
            # Step 2 -- FIT: measure the selected rows with the SURFACE's own
            # renderer (wait_next_rendered_bytes) and decide how many fit, and
            # at what share. Nothing is claimed yet.
            probe = _wait_next_mark(
                _with_states(
                    project_root,
                    [_xaacp_stream_entry(e, reader_actor_id=target_actor_id) for e in candidates],
                    target_actor_id,
                ),
                candidates,
                probe_notes,
            )
            count, share = _wait_next_fit(probe)
            if count == 0:
                # #1318 I7: this request's envelope cannot carry even one
                # pointer entry: a bounded failure, NOTHING claimed.
                return {**wait_next_envelope_failure(), "cursor": cursor}
            fitted = {int(c["seq"]): e for c, e in zip(candidates[:count], probe[:count], strict=True)}
            # Step 3 -- CLAIM exactly the fitted rows, in ONE transaction, with
            # every claim side effect. A row the walk reaches that was NOT
            # fitted (a concurrent change) is rolled back and the walk stops:
            # never more than was fitted is claimed, and a fitted row another
            # surface took meanwhile is simply not delivered here. Any error
            # rolls the WHOLE transaction back: no row claimed, no receipt.
            claim_notes: list = []
            try:
                with _connect(project_root) as conn:
                    try:
                        if conn.in_transaction:
                            conn.commit()
                        conn.execute("BEGIN IMMEDIATE")
                        owned_now = _park_current(conn)
                        if owned_now is not True:
                            conn.rollback()
                            return _superseded_return() if owned_now is False else _ownership_unknown_return()
                        events = _wait_next_walk(
                            conn, session_id=session_id, actor_id=target_actor_id, lane_id=lane_id,
                            span_all_lanes=span_all_lanes, park_id=park_id, now=now, cancel=cancel,
                            limit=len(fitted), notes=claim_notes, accept=fitted.__contains__,
                        )
                        durable = xaacp_stream.receive_cursor(
                            conn,
                            session_id=session_id,
                            actor_id=target_actor_id,
                            lane_id=lane_id,
                            span_all_lanes=span_all_lanes,
                            now=now,
                            audit=claim_notes,
                        )
                        conn.commit()
                    except BaseException:
                        conn.rollback()
                        raise
            except sqlite3.Error as exc:
                events, claim_notes = [], []
                if not _sqlite_contended(exc):
                    logger.warning("wait_next claim transaction failed; nothing was claimed", exc_info=True)
                    return {
                        "ok": False,
                        "status": "unavailable",
                        "reason": "claim_failed",
                        "error": (
                            "wait_next could not claim its batch: the claim transaction rolled back, "
                            "so nothing was claimed or delivered. Call wait_next again."
                        ),
                        "cursor": cursor,
                    }
                if not at_deadline:
                    full_pass_due = True
                    _park_sleep()
                    continue
            notes.extend(claim_notes)
            # The delivered entries are the FITTED projections of exactly the
            # rows claimed, stamped with this claim's receipt tokens.
            entries = _wait_next_mark([dict(fitted[int(e["seq"])]) for e in events], events, claim_notes)
            messages = _wait_next_messages(entries, share)
        event = events[0] if events else None
        # #1104: a healed (poisoned) receive cursor is an audited CONTRACT MOVE.
        _stream_transition_audit(
            project_root, session_id, target_actor_id, "wait_next",
            [n for n in notes if n[0] == "cursor_healed"],
        )
        if event is not None:
            receipt = _wait_next_receipt(entries)
            delivered_cursor = int(events[-1]["seq"])
            _audit_event(
                project_root,
                session_id,
                action_kind="wait_next_deliver",
                target_entity=target_actor_id,
                payload={
                    "session_id": session_id,
                    "lane_id": lane_id,
                    "reader_actor_id": target_actor_id,
                    "deliveries": [
                        {
                            "message_id": item["id"],
                            "entry_kind": item["entry_kind"],
                            "outcome_state": item.get("outcome_state", ""),
                            "stream_cursor": item.get("cursor"),
                            "origin": item.get("origin", ""),
                        }
                        for item in entries
                    ],
                    "durable_receive_cursor": durable,
                    "surface": "wait_next",
                },
                event_kind="stream_deliver",
            )
            # SETTLE SITE 1 of 2 -- a delivery (backlog or wake) ended the park.
            _lease_settle("message", delivered_cursor, {"reason": "message", "delivered": len(entries)})
            return {
                "ok": True,
                "status": "message",
                "receipt": receipt,
                "cursor": delivered_cursor,
                "durable_receive_cursor": durable,
                # ONE LIST, ACTOR-SCOPED AND MINIMAL (design decision, a
                # deliberate breaking change): every event this call delivered,
                # once, in order. There is no `message` key on any return.
                "messages": messages,
            }
        if time.monotonic() >= deadline:
            # SETTLE SITE 2 of 2 -- the park expired with nothing delivered.
            # A timeout does NOT end the receive obligation (RETURN_KINDS'
            # whole point): the actor is still active, so it still owes
            # another arm. `settle` moves it to `working`, which is what
            # makes a never-re-arming actor become `rearm_overdue` instead of
            # sitting in `waiting` looking permanently healthy.
            # #1104: report the server-held watermark, never max(after_cursor,
            # durable): echoing a larger caller cursor claimed a position past
            # events that were never delivered.
            resume = durable
            outcome = _wait_outcome(
                _timeout_reason(timeout, effective), timeout, effective,
                time.monotonic() - park_started,
            )
            _lease_settle("timeout", resume, outcome)
            return {
                "ok": True,
                "status": "timeout",
                "cursor": resume,
                "durable_receive_cursor": durable,
                **outcome,
            }
        _park_sleep()


def _wait_next_probe(
    project_root: Path,
    *,
    session_id: str,
    actor_id: str,
    lane_id: str,
    span_all_lanes: bool,
    now: float,
) -> tuple[bool, float | None]:
    """READ-ONLY idle probe for wait_next: (could the write path deliver or
    expire anything right now?, the next time-based change). A superset of
    what the write path acts on - an event of this reader that is claimable,
    or a pending message of this session whose TTL is due - so a False never
    hides work. The second value is the earliest future moment a claim lease
    runs out or a TTL falls due (None if none): until then, and while the
    database files are unchanged, nothing can become claimable. No schema
    pass, no write lock. Any doubt (no database yet, an error) answers True."""
    from . import xaacp_stream

    path = _db_path(project_root)
    if not path.is_file():
        return True, None
    try:
        conn = _canonical_connect(str(path), read_only=True, row_factory=False, timeout=5)
    except sqlite3.Error:
        return True, None
    try:
        if xaacp_stream.has_claimable(
            conn, session_id=session_id, actor_id=actor_id, lane_id=lane_id,
            span_all_lanes=span_all_lanes, now=now,
        ):
            return True, None
        due = conn.execute(
            "SELECT 1 FROM messages WHERE direction='xaacp' AND status='pending' "
            "AND expires_at IS NOT NULL AND expires_at <= ? AND session_id=? LIMIT 1",
            (now, session_id),
        ).fetchone()
        if due is not None:
            return True, None
        # A stalled-request warning that has fallen due is work too: without
        # this a parked sender would sleep through it (xaacp_stall_watch).
        stall_next = None
        try:
            from . import xaacp_stall_watch as _stall

            stall_due, stall_next = _stall.scan(
                conn, session_id=session_id, sender_actor_id=actor_id,
                cfg=_stall.config(project_root), now=now, write=False,
            )
        except sqlite3.Error:
            stall_due = True
        if stall_due:
            return True, None
        ttl = conn.execute(
            "SELECT MIN(expires_at) FROM messages WHERE direction='xaacp' AND status='pending' "
            "AND expires_at IS NOT NULL AND expires_at > ? AND session_id=?",
            (now, session_id),
        ).fetchone()[0]
        lease = xaacp_stream.next_claim_lease_expiry(
            conn, session_id=session_id, actor_id=actor_id, lane_id=lane_id,
            span_all_lanes=span_all_lanes, now=now,
        )
        nexts = [float(v) for v in (ttl, lease, stall_next) if v is not None]
        return False, (min(nexts) if nexts else None)
    except sqlite3.Error:
        return True, None
    finally:
        conn.close()


class _IdleProbe:
    """One park's idle probe (r0b2 d0f57457-223). The SQL probe opens a
    connection - measured ~4 ms CPU, so 100 parks probing 4x/s still burned
    1.7 cores. Between probes nothing can become claimable unless a commit
    landed (the database or its WAL file changed size or mtime) or a known
    lease / TTL deadline passed; so an unchanged file signature before that
    deadline skips the SQL. A real probe still runs at least every
    FORCE_EVERY seconds (coarse-mtime filesystems)."""

    FORCE_EVERY = 2.0

    def __init__(self, project_root: Path, **scope) -> None:
        self.project_root = project_root
        self.scope = scope
        self.signature: tuple | None = None
        self.next_due: float | None = None
        self.last_probe = float("-inf")

    def _files(self) -> tuple:
        base = str(_db_path(self.project_root))
        out = []
        for suffix in ("", "-wal"):
            try:
                st = os.stat(base + suffix)
                out.append((st.st_size, st.st_mtime_ns))
            except OSError:
                out.append(None)
        return tuple(out)

    def has_work(self, now: float) -> bool:
        signature = self._files()  # BEFORE the query: a commit after it re-probes next time
        mono = time.monotonic()
        if (
            signature == self.signature
            and (self.next_due is None or now < self.next_due)
            and mono - self.last_probe < self.FORCE_EVERY
        ):
            return False
        work, next_due = _wait_next_probe(self.project_root, now=now, **self.scope)
        self.signature, self.next_due, self.last_probe = signature, next_due, mono
        return work


def _xaacp_stream_record_action(
    conn: sqlite3.Connection,
    row: sqlite3.Row,
    *,
    actor_id: str,
    state: str,
    now: float,
    body: str = "",
) -> None:
    """#1061: the addressee acted (ack / decision) -- one home for both doors.

    Two stream facts, same transaction as the row update: the addressee's
    incoming event is DELIVERED (it cannot act on what it never received --
    delivery only, never read), and the sender gets an OUTCOME event appended
    at its true position in the ordered stream.

    8d84 phase 3: on a CROSS-PROJECT message the sender's stream is in another
    project's store. The outcome is then not appended here (nobody reads it
    here) but ENQUEUED as a projection obligation in this same transaction,
    and discharged into the sender's receipt by xaacp_drain_projections.
    """
    from . import xaacp_stream

    message_id = str(row["id"])
    xaacp_stream.mark_delivered_by_action(
        conn, message_id=message_id, reader_actor_id=actor_id, via=f"action:{state}", now=now
    )
    # Acting on it (ack / decision) is id-bound PROOF the actor received it,
    # and so a read: the read mark lands with the receipt.
    conn.execute(
        "INSERT OR IGNORE INTO msg_reads (message_id, role, read_at) VALUES (?, ?, ?)",
        (message_id, "xaacp:" + actor_id, now),
    )
    sender = str(row["sender_actor_id"] or "")
    if sender and sender != str(row["target_actor_id"] or "") and _xaacp_is_cross_project(row):
        _xaacp_enqueue_projection(
            conn,
            row,
            kind="ack" if state == XAACP_ACK_STATUS else "decision",
            state=state,
            body=body,
            actor_id=actor_id,
            now=now,
        )
        return
    if sender and sender != str(row["target_actor_id"] or ""):
        # 8d84fdea-4e9: the sender reads outcomes in ITS OWN session. For a
        # cross-session message the row lives in the target's session; the
        # outcome event must land where the sender's stream is read, or the
        # sender never learns its message was answered.
        keys = set(row.keys())
        source_session = (
            str(row["source_session_id"] or "") if "source_session_id" in keys else ""
        ) or str(row["session_id"] or "")
        xaacp_stream.append(
            conn,
            session_id=source_session,
            reader_actor_id=sender,
            message_id=message_id,
            kind=xaacp_stream.EVENT_OUTCOME,
            lane_id=str(row["lane_id"] or ""),
            state=state,
            now=now,
        )


def _xaacp_decided_reply(
    *, message_id: str, current: str, stored_response: str, sender_actor_id: str, decision: str, body: str
) -> dict:
    """#1324 I3: a reply on a message that is ALREADY decided.

    An identical replay (same decision, same body) is the idempotent ok it
    always was. Anything else used to answer ok with the FIRST response while
    the new body vanished; it is now REFUSED by name (``already_decided``),
    with the standing decision and a hint to send the follow-up as a new
    message. Refusing (not appending a second decision) keeps one decision
    per message, so no reader's outcome state changes under it."""
    if (current == decision and stored_response == body) or current not in _XAACP_DECISIONS:
        # An identical replay, or a lifecycle end that is not a decision
        # (expired / canceled): the standing answer, unchanged (pinned by
        # test_war4_xaacp_work_graph / the 8d84 receipt-cancel test).
        return {"ok": True, "message_id": message_id, "status": current, "response": stored_response}
    sender = str(sender_actor_id or "").strip()
    to = XAACP_OPERATOR_ALIAS if sender.startswith(XAACP_OPERATOR_ACTOR_PREFIX) else sender
    # ``status`` stays the STANDING decision (what every caller already reads);
    # ``ok`` and ``reason`` say the new reply was not recorded.
    return {
        "ok": False,
        "message_id": message_id,
        "status": current,
        "reason": "already_decided",
        "decision_status": current,
        "response": stored_response,
        "error": "this message already has a decision; a second reply would be dropped, so it was refused",
        "hint": (
            f"send the follow-up as a new message: ai_msg(mode='xaacp_send', target_actor_id='{to}', "
            f"in_reply_to='{message_id}', ...) -- to this session's operator use "
            f"target_actor_id='{XAACP_OPERATOR_ALIAS}'"
        ),
    }


def xaacp_reply(
    project_root: Path,
    *,
    message_id: str,
    session_id: str,
    responder_actor_id: str,
    decision: str,
    body: str = "",
) -> dict:
    invalid = _xaacp_required(
        message_id=message_id,
        session_id=session_id,
        responder_actor_id=responder_actor_id,
        decision=decision,
    )
    if invalid:
        return invalid
    message_id = str(message_id).strip()
    session_id = str(session_id).strip()
    responder_actor_id = str(responder_actor_id).strip()
    # THE CLOSED STATE SCHEMA: an unknown (or mis-cased) decision is refused,
    # never coerced into a known one.
    decision = str(decision).strip()
    try:
        _xaacp_stream_states.validate_state_value("response", decision)
    except ValueError:
        decision = ""
    if decision not in _XAACP_DECISIONS:
        return {
            "ok": False,
            "status": "invalid",
            "error": f"decision must be one of {sorted(_XAACP_DECISIONS)}",
        }
    refused = _xaacp_authority_refusal(project_root)
    if refused is not None:
        return {**refused, "message_id": message_id}
    with _connect(project_root) as conn:
        _xaacp_expire_due(
            conn,
            message_id=message_id,
            session_id=session_id,
        )
        row = conn.execute(
            "SELECT * FROM messages WHERE id=? AND session_id=? "
            "AND direction='xaacp'",
            (message_id, session_id),
        ).fetchone()
        if row is None:
            return {
                "ok": False,
                "message_id": message_id,
                "status": "not_found",
            }
        forbidden = _xaacp_addressed_responder_refusal(row, responder_actor_id)
        if forbidden is not None:
            return forbidden
        current = str(row["decision_status"] or row["status"] or "pending")
        if current in _XAACP_TERMINAL:
            conn.commit()
            return _xaacp_decided_reply(
                message_id=message_id, current=current, stored_response=str(row["response"] or ""),
                sender_actor_id=str(row["sender_actor_id"] or ""), decision=decision, body=str(body),
            )
        answered_at = time.time()
        updated = conn.execute(
            "UPDATE messages SET response=?, status=?, decision_status=?, "
            "answered_at=? WHERE id=? AND session_id=? AND direction='xaacp' "
            "AND status='pending' AND COALESCE(decision_status, '') IN ('', 'pending')",
            (str(body), decision, decision, answered_at, message_id, session_id),
        ).rowcount
        if not updated:
            raced = conn.execute(
                "SELECT status, decision_status, response FROM messages "
                "WHERE id=? AND session_id=? AND direction='xaacp'",
                (message_id, session_id),
            ).fetchone()
            conn.commit()
            if raced is None:
                return {
                    "ok": False,
                    "message_id": message_id,
                    "status": "not_found",
                }
            return _xaacp_decided_reply(
                message_id=message_id,
                current=str(raced["decision_status"] or raced["status"] or "pending"),
                stored_response=str(raced["response"] or ""),
                sender_actor_id=str(row["sender_actor_id"] or ""),
                decision=decision,
                body=str(body),
            )
        _xaacp_stream_record_action(
            conn, row, actor_id=responder_actor_id, state=decision, now=answered_at, body=str(body)
        )
        # DECIDING IS PROOF OF EXPOSURE (r0b closure shape, 2026-09-22): one
        # explicit transition may set two facts. The responder read what it
        # decided, so its read mark lands in the same transaction as the
        # decision. The unread QUERY never infers read from terminal status --
        # a message decided by someone else stays unread for an actor who
        # never saw it.
        conn.execute(
            "INSERT OR IGNORE INTO msg_reads (message_id, role, read_at) VALUES (?, ?, ?)",
            (message_id, "xaacp:" + responder_actor_id, answered_at),
        )
        conn.commit()
    # 8d84 phase 3: discharge the projection this decision just committed (a
    # no-op for a same-project message). A failure leaves it pending, never lost.
    xaacp_drain_projections(project_root)

    _audit_event(
        project_root,
        session_id,
        event_kind="stream_decide",
        action_kind="xaacp_reply",
        target_entity=str(row["sender_actor_id"]),
        payload={
            "message_id": message_id,
            "session_id": session_id,
            "lane_id": str(row["lane_id"]),
            "sender_actor_id": str(row["sender_actor_id"]),
            "target_actor_id": str(row["target_actor_id"]),
            "responder_actor_id": responder_actor_id,
            "correlation_id": str(row["correlation_id"]),
            "decision": decision,
        },
    )
    return {
        "ok": True,
        "message_id": message_id,
        "status": decision,
        "response": str(body),
    }


def xaacp_ack(
    project_root: Path,
    *,
    message_id: str,
    session_id: str,
    body: str = "",
) -> dict:
    """Acknowledge RECEIPT of one message WITHOUT concluding it (DRT-12).

    The defect this closes: every `xaacp_reply` decision is in
    `_XAACP_TERMINAL`, so `accepted` could never mean "I have this and I own the
    response" -- the same message could then never reach `completed` or
    `blocked`. The fast-ACK meaning was unusable, and receipt, responsibility
    and outcome were one column. This writes the MIDDLE fact and nothing else:
    `status` / `decision_status` / `answered_at` / `response` are untouched, so
    the terminal decision still lands on the same row afterwards.

    IDENTITY IS DERIVED, NEVER CLAIMED. There is deliberately no parameter for
    the acker -- it comes from `xaacp_resolve_caller_route`, the same resolver
    `ai_msg` uses for sender attribution, and an unresolvable caller is NOBODY
    (unknown is not pass). `xaacp_reply` still accepts a
    `responder_actor_id` because its only caller is the dispatcher that derived
    it; this surface is reachable directly, so it takes the stricter shape of
    `approval_authority.decide_approval`.

    ACK FIRES ONCE (design decision 2026-09-10: notifications fire once so
    agents do not get confused). The fire-once guard is the `acked_at IS NULL`
    clause ON the UPDATE, not a read-then-write -- two actors racing a SELECT
    would both see "not acked" and both announce. A second ACK returns the
    STANDING receipt with `ack_announced=False`, announces nothing, and writes
    no second audit row.

    ACK AFTER A TERMINAL DECISION IS REFUSED, not absorbed. The work already
    concluded; acknowledging receipt afterwards means nothing, and accepting it
    would let an actor launder a late ACK into apparent responsiveness.

    ACK DOES NOT END THE RECEIVE OBLIGATION (DRT-13). Nothing here tears down a
    wait, clears a cursor or retires an actor: an active actor's duty to re-arm
    `wait_next` survives ACK exactly as it survives a response or a timeout.
    """
    invalid = _xaacp_required(message_id=message_id, session_id=session_id)
    if invalid:
        return invalid
    message_id = str(message_id).strip()
    session_id = str(session_id).strip()
    refused = _xaacp_authority_refusal(project_root)
    if refused is not None:
        return {**refused, "message_id": message_id}

    try:
        route = xaacp_resolve_caller_route(project_root)
    except Exception:  # pragma: no cover - the resolver is defensive already
        logger.exception("XAACP ack caller resolution failed")
        route = {}
    acked_by = str(route.get("actor_id") or "").strip()
    if not acked_by or acked_by == MSG_ROLE_UNMAPPED:
        return {
            "ok": False,
            "message_id": message_id,
            "status": "unidentified",
            "error": (
                "the acknowledging actor could not be derived; an ACK from "
                "nobody is not an ACK"
            ),
        }

    with _connect(project_root) as conn:
        _xaacp_expire_due(
            conn,
            message_id=message_id,
            session_id=session_id,
        )
        row = conn.execute(
            "SELECT * FROM messages WHERE id=? AND session_id=? "
            "AND direction='xaacp'",
            (message_id, session_id),
        ).fetchone()
        if row is None:
            return {
                "ok": False,
                "message_id": message_id,
                "status": "not_found",
            }
        # ONE addressed-responder rule, shared with xaacp_reply.
        forbidden = _xaacp_addressed_responder_refusal(row, acked_by)
        if forbidden is not None:
            conn.commit()
            return forbidden
        current = str(row["decision_status"] or row["status"] or "pending")
        if current in _XAACP_TERMINAL:
            conn.commit()
            return {
                "ok": False,
                "message_id": message_id,
                "status": "already_terminal",
                "error": (
                    "this message already reached a terminal decision; "
                    "acknowledging receipt after the fact is meaningless"
                ),
                "decision_status": current,
                "acked_at": row["acked_at"],
                "acked_by": str(row["acked_by"] or ""),
                "ack_body": str(row["ack_body"] or ""),
            }
        acked_at = time.time()
        updated = conn.execute(
            "UPDATE messages SET acked_at=?, acked_by=?, ack_body=? "
            "WHERE id=? AND session_id=? AND direction='xaacp' "
            "AND acked_at IS NULL",
            (acked_at, acked_by, str(body), message_id, session_id),
        ).rowcount
        if updated:
            _xaacp_stream_record_action(
                conn, row, actor_id=acked_by, state=XAACP_ACK_STATUS, now=acked_at, body=str(body)
            )
        standing = conn.execute(
            "SELECT acked_at, acked_by, ack_body, status, decision_status "
            "FROM messages WHERE id=? AND session_id=? AND direction='xaacp'",
            (message_id, session_id),
        ).fetchone()
        conn.commit()

    if standing is None:
        # The row vanished between the read and the write. Fail closed rather
        # than report an ACK against a message that no longer exists.
        return {
            "ok": False,
            "message_id": message_id,
            "status": "not_found",
        }
    result = {
        "ok": True,
        "message_id": message_id,
        "status": XAACP_ACK_STATUS,
        "acked_at": standing["acked_at"],
        "acked_by": str(standing["acked_by"] or ""),
        "ack_body": str(standing["ack_body"] or ""),
        # THE WORK STATUS, REPORTED UNCHANGED. Carrying it back is what makes
        # the separation legible at the call site: an ACK that silently moved
        # this would be the very conflation DRT-12 is about.
        "decision_status": str(
            standing["decision_status"] or standing["status"] or "pending"
        ),
        "ack_announced": bool(updated),
    }
    if not updated:
        # A SECOND ACK IS NOT A SECOND EVENT: standing receipt, no announcement,
        # no audit row. `must_act` workflow traffic fires once or agents act on
        # the same obligation twice.
        result["existing"] = True
        return result
    xaacp_drain_projections(project_root)

    _audit_event(
        project_root,
        session_id,
        event_kind="stream_ack",
        action_kind="xaacp_ack",
        target_entity=str(row["sender_actor_id"]),
        payload={
            "message_id": message_id,
            "session_id": session_id,
            "lane_id": str(row["lane_id"]),
            "sender_actor_id": str(row["sender_actor_id"]),
            "target_actor_id": str(row["target_actor_id"]),
            "acked_by": acked_by,
            "correlation_id": str(row["correlation_id"]),
            "acked_at": acked_at,
            # Proof in the audit trail that the ACK did NOT decide anything.
            "decision_status": result["decision_status"],
        },
    )
    return result


def _xaacp_lifecycle_row(conn: sqlite3.Connection, *, message_id: str, session_id: str) -> sqlite3.Row | None:
    """The row a wait / cancel acts on, as seen from `session_id`.

    Either the mailbox row, reachable from its TARGET session or from its
    SOURCE session (a cross-session sender waits from its own session -- the
    phase-1 lookup by target session alone made its own message not_found),
    or, for a cross-project send, the sender's receipt in this store.
    """
    row = conn.execute(
        "SELECT * FROM messages WHERE id=? AND direction='xaacp' "
        "AND (session_id=? OR source_session_id=?)",
        (message_id, session_id, session_id),
    ).fetchone()
    if row is not None:
        return row
    return conn.execute(
        "SELECT * FROM messages WHERE id=? AND direction=? AND source_session_id=?",
        (message_id, _XAACP_OUT_DIRECTION, session_id),
    ).fetchone()


def _xaacp_cancel_through_receipt(
    project_root: Path, receipt: sqlite3.Row, *, sender_actor_id: str, reason: str
) -> dict:
    """The sender withdraws its own outstanding cross-project message (r0b2
    Q2): lifecycle through its receipt, never a way to address anything else.
    The target row is located by the receipt's canonical project id and
    canceled there if still pending; the receipt then records what happened."""
    from . import project_locator as _loc
    from . import xaacp_stream

    message_id = str(receipt["id"])
    if str(receipt["delivery"] or "") == "pending_delivery":
        # Settle an interrupted send by id first; then act on what is true.
        _xaacp_reconcile_receipt(project_root, receipt)
        with _connect(project_root) as conn:
            receipt = conn.execute(
                "SELECT * FROM messages WHERE id=? AND direction=?", (message_id, _XAACP_OUT_DIRECTION)
            ).fetchone()
    if str(receipt["delivery"] or "") == "failed":
        return {"ok": True, "message_id": message_id, "status": XAACP_UNDELIVERED}
    current = str(receipt["decision_status"] or receipt["status"] or "pending")
    if current in _XAACP_TERMINAL:
        return {"ok": True, "message_id": message_id, "status": current}
    located = _loc.locate_project(str(receipt["target_project_id"] or ""))
    if not located:
        return {
            "ok": False,
            "message_id": message_id,
            "status": "unavailable",
            "error": "the target project of this message cannot be reached right now; nothing changed",
        }
    target_root = Path(str(located.root))
    now = time.time()
    # ONE TARGET TRANSACTION: the cancel AND the obligation to tell the
    # sender's receipt (r0b2 blocker B). A crash after this commit leaves the
    # obligation durable in the target's outbox, and the sender's own next
    # call (xaacp_reconcile_outbound) drains it -- the receipt is never
    # repaired by a separate best-effort write any more.
    with _connect(target_root) as tconn:
        tconn.execute(
            "UPDATE messages SET response=?, status='canceled', decision_status='canceled', "
            "answered_at=? WHERE id=? AND direction='xaacp' AND sender_actor_id=? "
            "AND status='pending' AND COALESCE(decision_status, '') IN ('', 'pending')",
            (reason, now, message_id, sender_actor_id),
        )
        target_row = tconn.execute(
            "SELECT * FROM messages WHERE id=? AND direction='xaacp'", (message_id,)
        ).fetchone()
        if target_row is not None and str(target_row["decision_status"] or target_row["status"]) == "canceled":
            xaacp_stream.supersede_undelivered(tconn, message_id=message_id, now=now)
            _xaacp_enqueue_projection(
                tconn, target_row, kind="cancel", state="canceled", body=reason,
                actor_id=sender_actor_id, now=now,
            )
        tconn.commit()
    final = (
        str(target_row["decision_status"] or target_row["status"] or "pending")
        if target_row is not None
        else "canceled"
    )
    # Discharge it now (and any decision the target owes this receipt).
    xaacp_drain_projections(target_root)
    _audit_event(
        project_root,
        str(receipt["source_session_id"] or ""),
        event_kind="stream_decide",
        action_kind="xaacp_cancel",
        target_entity=str(receipt["target_actor_id"]),
        payload={
            "message_id": message_id,
            "cross_project": True,
            "target_project_id": str(receipt["target_project_id"]),
            "target_session_id": str(receipt["session_id"]),
            "sender_actor_id": sender_actor_id,
            "result": final,
            "reason": reason,
        },
    )
    return {"ok": True, "message_id": message_id, "status": final}


def xaacp_wait(
    project_root: Path,
    *,
    message_id: str,
    session_id: str,
    actor_id: str,
    timeout_seconds: float = 0,
    poll_interval_seconds: float = 0.05,
) -> dict:
    """Poll a decision without conflating timeout with transport failure."""
    invalid = _xaacp_required(
        message_id=message_id,
        session_id=session_id,
        actor_id=actor_id,
    )
    if invalid:
        return invalid
    message_id = str(message_id).strip()
    session_id = str(session_id).strip()
    actor_id = str(actor_id).strip()
    try:
        timeout = float(timeout_seconds)
        poll_interval = float(poll_interval_seconds)
    except (TypeError, ValueError):
        return {
            "ok": False,
            "message_id": message_id,
            "status": "invalid",
            "error": "timeout and poll interval must be finite numbers",
        }
    nonfinite = {float("inf"), float("-inf")}
    if (
        timeout != timeout
        or poll_interval != poll_interval
        or timeout in nonfinite
        or poll_interval in nonfinite
    ):
        return {
            "ok": False,
            "message_id": message_id,
            "status": "invalid",
            "error": "timeout and poll interval must be finite numbers",
        }
    deadline = time.monotonic() + max(0.0, min(timeout, 30.0))
    poll_interval = max(0.01, min(poll_interval, 0.25))
    last_pull = float("-inf")
    while True:
        with _connect(project_root) as conn:
            # By id only: the caller may be the SENDER waiting from its own
            # session, and the row lives in the TARGET session.
            _xaacp_expire_due(conn, message_id=message_id)
            row = _xaacp_lifecycle_row(conn, message_id=message_id, session_id=session_id)
            conn.commit()
        if row is not None and str(row["direction"]) == _XAACP_OUT_DIRECTION and (
            time.monotonic() - last_pull >= 1.0
        ):
            # A CROSS-PROJECT receipt: pull what the target owes it (r0b2
            # blocker B) -- settle an interrupted delivery by id, and drain
            # the target's owed projections -- then read again. At most once a
            # second while polling.
            last_pull = time.monotonic()
            xaacp_reconcile_outbound(project_root, message_id=message_id)
            with _connect(project_root) as conn:
                row = _xaacp_lifecycle_row(conn, message_id=message_id, session_id=session_id)
        if row is not None and str(row["direction"]) == _XAACP_OUT_DIRECTION and (
            str(row["delivery"] or "") == "failed"
        ):
            return {
                "ok": False,
                "message_id": message_id,
                "status": XAACP_UNDELIVERED,
                "error": "this message never reached its target project; nothing is pending",
            }
        if row is None:
            return {
                "ok": False,
                "message_id": message_id,
                "status": "not_found",
            }
        if actor_id not in {
            str(row["sender_actor_id"] or ""),
            str(row["target_actor_id"] or ""),
        }:
            return {
                "ok": False,
                "message_id": message_id,
                "status": "forbidden",
            }
        # DRT-12: the receipt travels with BOTH answers. An ACK is not a
        # decision, so it must not satisfy this wait -- but a sender that times
        # out needs to tell "received, owner working" from silence, which is the
        # whole reason the fact exists. So it rides alongside, never instead.
        ack_facts = {
            "acked_at": row["acked_at"],
            "acked_by": str(row["acked_by"] or ""),
            "ack_body": str(row["ack_body"] or ""),
        }
        status = str(row["decision_status"] or row["status"] or "pending")
        if status in _XAACP_TERMINAL:
            return {
                "ok": True,
                "message_id": message_id,
                "status": status,
                "response": str(row["response"] or ""),
                **ack_facts,
            }
        if time.monotonic() >= deadline:
            return {
                "ok": True,
                "message_id": message_id,
                "status": "timeout",
                "response": "",
                **ack_facts,
            }
        time.sleep(poll_interval)


def xaacp_cancel(
    project_root: Path,
    *,
    message_id: str,
    session_id: str,
    sender_actor_id: str,
    reason: str = "",
) -> dict:
    invalid = _xaacp_required(
        message_id=message_id,
        session_id=session_id,
        sender_actor_id=sender_actor_id,
    )
    if invalid:
        return invalid
    message_id = str(message_id).strip()
    session_id = str(session_id).strip()
    sender_actor_id = str(sender_actor_id).strip()
    refused = _xaacp_authority_refusal(project_root)
    if refused is not None:
        return {**refused, "message_id": message_id}
    with _connect(project_root) as conn:
        _xaacp_expire_due(conn, message_id=message_id)
        row = _xaacp_lifecycle_row(conn, message_id=message_id, session_id=session_id)
        if row is None:
            return {
                "ok": False,
                "message_id": message_id,
                "status": "not_found",
            }
        if str(row["sender_actor_id"] or "") != sender_actor_id:
            return {
                "ok": False,
                "message_id": message_id,
                "status": "forbidden",
            }
        if str(row["direction"]) == _XAACP_OUT_DIRECTION:
            conn.commit()
            return _xaacp_cancel_through_receipt(
                project_root, row, sender_actor_id=sender_actor_id, reason=str(reason)
            )
        current = str(row["decision_status"] or row["status"] or "pending")
        if current in _XAACP_TERMINAL:
            conn.commit()
            return {
                "ok": True,
                "message_id": message_id,
                "status": current,
            }
        answered_at = time.time()
        updated = conn.execute(
            "UPDATE messages SET response=?, status='canceled', "
            "decision_status='canceled', answered_at=? "
            "WHERE id=? AND direction='xaacp' "
            "AND status='pending' AND COALESCE(decision_status, '') IN ('', 'pending')",
            (str(reason), answered_at, message_id),
        ).rowcount
        if not updated:
            raced = conn.execute(
                "SELECT status, decision_status FROM messages "
                "WHERE id=? AND direction='xaacp'",
                (message_id,),
            ).fetchone()
            conn.commit()
            if raced is None:
                return {
                    "ok": False,
                    "message_id": message_id,
                    "status": "not_found",
                }
            return {
                "ok": True,
                "message_id": message_id,
                "status": str(
                    raced["decision_status"] or raced["status"] or "pending"
                ),
            }
        from . import xaacp_stream

        # A canceled message the target never received is void news: it must
        # not surface later as "new". A delivered one stays delivered history.
        xaacp_stream.supersede_undelivered(conn, message_id=message_id, now=answered_at)
        conn.commit()

    _audit_event(
        project_root,
        session_id,
        event_kind="stream_decide",
        action_kind="xaacp_cancel",
        target_entity=str(row["target_actor_id"]),
        payload={
            "message_id": message_id,
            "session_id": session_id,
            "lane_id": str(row["lane_id"]),
            "sender_actor_id": sender_actor_id,
            "target_actor_id": str(row["target_actor_id"]),
            "correlation_id": str(row["correlation_id"]),
            "reason": str(reason),
        },
    )
    return {
        "ok": True,
        "message_id": message_id,
        "status": "canceled",
    }
