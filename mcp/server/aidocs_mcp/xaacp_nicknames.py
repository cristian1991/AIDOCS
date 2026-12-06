"""XAACP nicknames: where uniqueness lives, reserved names, and reclaim.

Operator rulings (2026-11-14, on top of ad227cf27):

SCOPE -- a nickname has ONE holder per ORG, enforced where the XAACP authority
is. :func:`scope_for` decides, per call:

* ``org``        a GATE dispatch (``in_gate_dispatch()``) whose gate-resolved
  principal carries its tenant home (``project_binding_resolver.GATE_HOME_KEY``)
  and org (``tenant_id``), for a project whose canonical id resolves. The
  authority is the org registry ``<tenant home>/xaacp_nicknames.sqlite3``
  (table ``org_nicknames``, PRIMARY KEY ``nickname_key``): one holder per
  (org, key) by construction, since the file is the org's own.
* ``project``    no gate dispatch: a LOCAL-authority project. Its store cannot
  see the org, so the rule is one holder per project: the project's
  ``conductor_comms`` table ``xaacp_nicknames`` with a UNIQUE index on
  ``nickname_key`` alone (across its sessions).
* ``unresolved`` a gate dispatch without a tenant home, org or project id.
  Writes are refused and nothing resolves (fail closed, never a fallback to
  the per-project rule on the gate).

Every write is check-then-insert INSIDE ``BEGIN IMMEDIATE`` and backed by the
unique key, so a racing writer loses with ``nickname_taken``.

RESERVED -- refused in any case and any separator spelling (``-``/``_``
removed before comparing): ``conductor``, ``coconductor`` (co-conductor,
co_conductor), ``king``, ``r0a``, ``r0b``; anything rank-shaped (also after
removing separators); every actor, worker and agent-context id on the session.

RECLAIM -- a nickname is freed (made CLAIMABLE, never handed to anyone) once
its holder has been dead for :data:`NICKNAME_RECLAIM_DEAD_DAYS` days of
LIVE-PROJECT time. Dead time is ACCUMULATED: a UTC day counts only when the
holder's project shows activity from some actor that day, after the holder's
last sign of life. A dormant project's days never count, so its holders'
names are vestigial: protected until the project comes back (the count
resumes) or is deleted (the names are released). The counter lives on the
nickname row (``dead_days``, ``counted_last_day``, ``life_seen``) and is
advanced by :func:`tick` on XAACP calls and before any contested claim.

SIGN OF LIFE of an actor, and PROJECT ACTIVITY (the same stamps, any actor),
are read from the holder's project ``conductor_comms`` store: see
:data:`LIFE_SOURCES`.
"""

from __future__ import annotations

import logging
import re
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path

logger = logging.getLogger(__name__)

#: Days of live-project dead time after which a holder's nickname is freed.
NICKNAME_RECLAIM_DEAD_DAYS = 30
#: How often (per project, per process) an XAACP call advances the counters.
NICKNAME_TICK_MIN_INTERVAL_SECONDS = 3600.0
_DAY = 86400.0

#: Folded (lowercased, '-' and '_' removed) names no one may hold.
#: #1307: "parent" is the server-derived subagent->parent address; a holder of
#: that nickname could otherwise capture mail meant for a subagent's parent.
#: #1324: "session_operator" is a seat's address for its session's bound
#: operator; "operator" is reserved too, so no holder can pose as one.
RESERVED_NICKNAMES = frozenset(
    {"conductor", "coconductor", "king", "r0a", "r0b", "parent", "operator", "sessionoperator"}
)

REGISTRY_FILENAME = "xaacp_nicknames.sqlite3"

#: (table, timestamp column, actor column): every stamp the comms store
#: already records that only a live actor produces. An actor's SIGN OF LIFE
#: is the newest of these whose actor column is that actor; PROJECT ACTIVITY
#: on a UTC day is any of them, by any actor, falling on that day.
LIFE_SOURCES: tuple[tuple[str, str, str], ...] = (
    ("xaacp_actors", "updated_at", "actor_id"),  # attach / binding restamp
    ("xaacp_park_log", "updated_at", "actor_id"),  # wait_next park bookkeeping
    ("xaacp_park_log", "last_park_enter_at", "actor_id"),  # wait_next entered
    ("xaacp_receive_cursor", "updated_at", "actor_id"),  # receive cursor moved
    ("xaacp_stream", "received_at", "reader_actor_id"),  # receipt echoed
    ("xaacp_stream", "claimed_at", "reader_actor_id"),  # delivery handed out
    ("messages", "created_at", "sender_actor_id"),  # a send
    ("messages", "acked_at", "acked_by"),  # an ack
    ("messages", "answered_at", "target_actor_id"),  # a decision on its own mail
    ("xaacp_nicknames", "set_at", "actor_id"),  # set its own nickname
)


def fold(text: str) -> str:
    return re.sub(r"[-_]", "", str(text or "")).lower()


def reserved_reason(nick: str) -> str:
    """Why ``nick`` is a reserved name, or ''. Case and separators ignored."""
    from . import conductor_comms as cc
    from .xaacp_ranks import looks_like_rank

    folded = fold(nick)
    if looks_like_rank(nick) or looks_like_rank(folded):
        return f"{nick!r} looks like a rank; ranks are operator-assigned"
    if folded in {fold(r) for r in cc.MSG_ROLES}:
        return f"{nick!r} is a seat role alias"
    if folded in RESERVED_NICKNAMES:
        return f"{nick!r} is a reserved name"
    return ""


# -- scope ---------------------------------------------------------------------


@dataclass(frozen=True)
class Scope:
    kind: str  # "project" | "org" | "unresolved"
    project_root: Path
    home: Path | None = None
    org_id: str = ""
    project_id: str = ""
    reason: str = ""

    @property
    def label(self) -> str:
        return "in this org" if self.kind == "org" else "in this project"


def scope_for(project_root: Path) -> Scope:
    root = Path(project_root)
    try:
        from .mcp_server_runtime_helpers import current_gate_principal, in_gate_dispatch
    except ImportError:  # no gate machinery in this build: a local store
        return Scope("project", root)
    # FAIL CLOSED (Argus, 75a8fb90f): a lookup that FAILS is not "local". Only
    # a definite "not a gate dispatch" selects the per-project rule; an
    # unreadable dispatch flag or principal inside a dispatch is unresolved.
    try:
        gate = bool(in_gate_dispatch())
    except Exception as exc:  # noqa: BLE001
        return Scope("unresolved", root, reason=f"gate dispatch state unreadable ({type(exc).__name__})")
    if not gate:
        return Scope("project", root)
    try:
        principal = current_gate_principal() or {}
    except Exception as exc:  # noqa: BLE001
        return Scope("unresolved", root, reason=f"gate principal lookup failed ({type(exc).__name__})")
    from . import conductor_comms as cc
    from .project_binding_resolver import GATE_HOME_KEY

    home = str(principal.get(GATE_HOME_KEY) or "").strip()
    org = str(principal.get("tenant_id") or "").strip()
    pid = str(cc._xaacp_project_identity(root).get("target_project_id") or "").strip()
    if not (home and org and pid):
        return Scope("unresolved", root, reason="gate dispatch without tenant home, org or project id")
    return Scope("org", root, home=Path(home), org_id=org, project_id=pid)


# -- schema --------------------------------------------------------------------

_LEDGER_COLUMNS = (
    ("dead_days", "INTEGER NOT NULL DEFAULT 0"),
    ("counted_last_day", "INTEGER NOT NULL DEFAULT 0"),
    ("life_seen", "REAL NOT NULL DEFAULT 0"),
)
_NOTICES_DDL = """
    CREATE TABLE IF NOT EXISTS {name} (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        project_id TEXT NOT NULL DEFAULT '',
        session_id TEXT NOT NULL DEFAULT '',
        actor_id TEXT NOT NULL,
        nickname TEXT NOT NULL,
        reason TEXT NOT NULL,
        at REAL NOT NULL,
        delivered_at REAL,
        audited_at REAL
    )
"""
_PROJECT_UNIQUE_INDEX = "idx_xaacp_nicknames_one_holder"


def ensure_project_schema(conn: sqlite3.Connection) -> None:
    """The local (per-project) table, its ledger columns, its notices and the
    per-project unique index. Runs inside conductor_comms' ONE schema
    transaction, so the duplicate cleanup and the index build commit together
    or not at all: an existing duplicate can never fail the store open."""
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS xaacp_nicknames (
            session_id TEXT NOT NULL,
            actor_id TEXT NOT NULL,
            nickname TEXT NOT NULL,
            nickname_key TEXT NOT NULL,
            set_at REAL NOT NULL,
            dead_days INTEGER NOT NULL DEFAULT 0,
            counted_last_day INTEGER NOT NULL DEFAULT 0,
            life_seen REAL NOT NULL DEFAULT 0,
            PRIMARY KEY (session_id, actor_id),
            UNIQUE (session_id, nickname_key)
        )
        """
    )
    have = {r[1] for r in conn.execute("PRAGMA table_info(xaacp_nicknames)").fetchall()}
    for name, decl in _LEDGER_COLUMNS:
        if name not in have:
            conn.execute(f"ALTER TABLE xaacp_nicknames ADD COLUMN {name} {decl}")
    conn.execute(_NOTICES_DDL.format(name="xaacp_nickname_notices"))
    exists = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='index' AND name=?", (_PROJECT_UNIQUE_INDEX,)
    ).fetchone()
    if exists is not None:
        return
    # Keep, per key, the holder with the earliest set_at (actor id breaks a
    # tie); every other holder loses it and is told through a notice.
    rows = conn.execute(
        "SELECT rowid, session_id, actor_id, nickname, nickname_key FROM xaacp_nicknames "
        "ORDER BY nickname_key, set_at, actor_id"
    ).fetchall()
    seen: set[str] = set()
    now = time.time()
    for rid, sid, actor, nick, key in rows:
        if key not in seen:
            seen.add(key)
            continue
        conn.execute("DELETE FROM xaacp_nicknames WHERE rowid=?", (rid,))
        conn.execute(
            "INSERT INTO xaacp_nickname_notices (project_id, session_id, actor_id, nickname, reason, at) "
            "VALUES ('', ?, ?, ?, 'duplicate_migrated', ?)",
            (sid, actor, nick, now),
        )
    conn.execute(f"CREATE UNIQUE INDEX {_PROJECT_UNIQUE_INDEX} ON xaacp_nicknames (nickname_key)")


def _comms_db(root: str | Path) -> Path:
    return Path(root) / ".MEMORY" / ".index" / "conductor_comms.sqlite3"


_REGISTRY_READY: set[str] = set()
_REGISTRY_LOCK = threading.RLock()


def _org_projects(home: Path) -> list[tuple[str, str]] | None:
    """(project_id, root) of every project registered in the org home, or
    None when that registry cannot be read (unknown is never 'no projects').
    Asked of the registration store, never read here: project identity has ONE
    authority (#990), and a second reader of its table is a second answer."""
    from .local_project_registry import project_roots

    return project_roots(home)


def _project_store_rows(root: str) -> list[tuple]:
    from ._sqlite_connect import connect

    db = _comms_db(root)
    if not root or not db.is_file():
        return []
    # FAIL CLOSED (Argus, 75a8fb90f): only a genuinely absent nickname table is
    # "no names". A locked, corrupt or otherwise unreadable store RAISES, which
    # aborts the whole seed unmarked so the next call retries -- never seeding
    # this project's names as empty (they would become claimable for good).
    with connect(db, read_only=True) as conn:
        try:
            rows = conn.execute("SELECT session_id, actor_id, nickname, nickname_key, set_at FROM xaacp_nicknames")
            return [tuple(r) for r in rows]
        except sqlite3.OperationalError as exc:
            if "no such table" in str(exc).lower():
                return []
            raise


def _open_registry(home: Path) -> sqlite3.Connection:
    """The org registry, created and SEEDED once. The seed (every existing
    nickname of every project of the org; per key the earliest set_at wins and
    every other holder gets a notice) runs in ONE immediate transaction with
    the DDL: all or nothing, and an unreadable project registry aborts it
    without marking it done."""
    from ._sqlite_connect import connect

    path = Path(home) / REGISTRY_FILENAME
    conn = connect(path, timeout=5)
    key = str(path.resolve())
    if key in _REGISTRY_READY:
        return conn
    try:
        with _REGISTRY_LOCK:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS org_nicknames (
                        nickname_key TEXT PRIMARY KEY,
                        nickname TEXT NOT NULL,
                        project_id TEXT NOT NULL,
                        project_root TEXT NOT NULL DEFAULT '',
                        session_id TEXT NOT NULL,
                        actor_id TEXT NOT NULL,
                        set_at REAL NOT NULL,
                        dead_days INTEGER NOT NULL DEFAULT 0,
                        counted_last_day INTEGER NOT NULL DEFAULT 0,
                        life_seen REAL NOT NULL DEFAULT 0,
                        UNIQUE (project_id, actor_id)
                    )
                    """
                )
                conn.execute(_NOTICES_DDL.format(name="org_nickname_notices"))
                conn.execute("CREATE TABLE IF NOT EXISTS org_nickname_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
                if conn.execute("SELECT 1 FROM org_nickname_meta WHERE key='seeded'").fetchone() is None:
                    _seed(conn, Path(home))
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        _REGISTRY_READY.add(key)
        return conn
    except BaseException:
        conn.close()
        raise


def _seed(conn: sqlite3.Connection, home: Path) -> None:
    projects = _org_projects(home)
    if projects is None:
        raise sqlite3.OperationalError("org project registry unreadable; nickname registry not seeded")
    now = time.time()
    candidates = []
    for pid, root in projects:
        for sid, actor, nick, key, set_at in _project_store_rows(root):
            candidates.append((float(set_at or 0), str(actor), pid, root, str(sid), str(nick), str(key)))
    candidates.sort(key=lambda c: (c[0], c[1], c[2]))
    for set_at, actor, pid, root, sid, nick, key in candidates:
        taken = conn.execute(
            "SELECT 1 FROM org_nicknames WHERE nickname_key=? OR (project_id=? AND actor_id=?)", (key, pid, actor)
        ).fetchone()
        if taken is not None:
            conn.execute(
                "INSERT INTO org_nickname_notices (project_id, session_id, actor_id, nickname, reason, at) "
                "VALUES (?, ?, ?, ?, 'duplicate_migrated', ?)",
                (pid, sid, actor, nick, now),
            )
            continue
        conn.execute(
            "INSERT INTO org_nicknames (nickname_key, nickname, project_id, project_root, session_id, actor_id, "
            "set_at, counted_last_day, life_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (key, nick, pid, root, sid, actor, set_at, int(set_at // _DAY), set_at),
        )
    conn.execute("INSERT INTO org_nickname_meta (key, value) VALUES ('seeded', ?)", (str(now),))


# -- one store adapter for both scopes -----------------------------------------


class _Store:
    def __init__(self, scope: Scope, conn: sqlite3.Connection):
        self.scope, self.conn = scope, conn
        self.org = scope.kind == "org"
        self.table = "org_nicknames" if self.org else "xaacp_nicknames"
        self.notices = "org_nickname_notices" if self.org else "xaacp_nickname_notices"

    def _mine(self) -> tuple[str, tuple]:
        return ("project_id=?", (self.scope.project_id,)) if self.org else ("1=1", ())

    def holder(self, key: str):
        return self.conn.execute(f"SELECT * FROM {self.table} WHERE nickname_key=?", (key,)).fetchone()  # noqa: S608

    def rows(self, *, everyone: bool = False) -> list:
        where, args = ("1=1", ()) if everyone else self._mine()
        return list(self.conn.execute(f"SELECT * FROM {self.table} WHERE {where}", args))  # noqa: S608

    def nicknames_for(self, ids: list[str]) -> dict[str, str]:
        ids = [i for i in ids if i]
        if not ids:
            return {}
        where, args = self._mine()
        marks = ",".join("?" * len(ids))
        out: dict[str, str] = {}
        for row in self.conn.execute(
            f"SELECT actor_id, nickname FROM {self.table} WHERE {where} AND actor_id IN ({marks}) "  # noqa: S608
            "ORDER BY set_at",
            (*args, *ids),
        ):
            out[str(row["actor_id"])] = str(row["nickname"] or "")
        return out

    def resolve(self, key: str) -> str:
        where, args = self._mine()
        row = self.conn.execute(
            f"SELECT actor_id FROM {self.table} WHERE nickname_key=? AND {where}", (key, *args)  # noqa: S608
        ).fetchone()
        return str(row["actor_id"]) if row else ""

    def clear(self, actor: str) -> None:
        where, args = self._mine()
        self.conn.execute(f"DELETE FROM {self.table} WHERE {where} AND actor_id=?", (*args, actor))  # noqa: S608

    def put(self, *, actor: str, session_id: str, nick: str, now: float) -> None:
        self.clear(actor)
        ledger = (0, int(now // _DAY), now)
        if self.org:
            self.conn.execute(
                "INSERT INTO org_nicknames (nickname_key, nickname, project_id, project_root, session_id, actor_id, "
                "set_at, dead_days, counted_last_day, life_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (nick.lower(), nick, self.scope.project_id, str(self.scope.project_root), session_id, actor, now,
                 *ledger),
            )
        else:
            self.conn.execute(
                "INSERT INTO xaacp_nicknames (session_id, actor_id, nickname, nickname_key, set_at, dead_days, "
                "counted_last_day, life_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (session_id, actor, nick, nick.lower(), now, *ledger),
            )

    def drop(self, key: str) -> None:
        self.conn.execute(f"DELETE FROM {self.table} WHERE nickname_key=?", (key,))  # noqa: S608

    def save_ledger(self, key: str, ledger: tuple[int, int, float]) -> None:
        self.conn.execute(
            f"UPDATE {self.table} SET dead_days=?, counted_last_day=?, life_seen=? WHERE nickname_key=?",  # noqa: S608
            (*ledger, key),
        )

    def notice(self, row, reason: str, now: float) -> None:
        self.conn.execute(
            f"INSERT INTO {self.notices} (project_id, session_id, actor_id, nickname, reason, at) "  # noqa: S608
            "VALUES (?, ?, ?, ?, ?, ?)",
            (str(row["project_id"]) if self.org else "", str(row["session_id"]), str(row["actor_id"]),
             str(row["nickname"]), reason, now),
        )


def _open(scope: Scope) -> _Store:
    if scope.kind == "org":
        return _Store(scope, _open_registry(scope.home))
    from . import conductor_comms as cc

    return _Store(scope, cc._connect(scope.project_root))


# -- sign of life and dead-time accounting -------------------------------------


def _safe(conn: sqlite3.Connection, sql: str, args: tuple) -> list:
    try:
        return list(conn.execute(sql, args))
    except sqlite3.OperationalError:  # a table this store does not have
        return []


def last_sign_of_life(conn: sqlite3.Connection, actor_id: str, now: float) -> float:
    best = 0.0
    for table, col, who in LIFE_SOURCES:
        sql = f"SELECT MAX({col}) FROM {table} WHERE {who}=? AND {col} <= ?"  # noqa: S608
        for row in _safe(conn, sql, (actor_id, now)):
            if row[0] is not None:
                best = max(best, float(row[0]))
    return best


def project_activity_days(conn: sqlite3.Connection, after_day: int, now: float) -> set[int]:
    """UTC day numbers in (after_day, day(now)] with activity by ANY actor."""
    low = (after_day + 1) * _DAY
    days: set[int] = set()
    for table, col, who in LIFE_SOURCES:
        sql = (
            f"SELECT DISTINCT CAST({col} / 86400 AS INTEGER) FROM {table} "  # noqa: S608
            f"WHERE {col} >= ? AND {col} <= ? AND {who} != ''"
        )
        for row in _safe(conn, sql, (low, now)):
            if row[0] is not None:
                days.add(int(row[0]))
    return days


def advance_ledger(activity: sqlite3.Connection | None, row, now: float) -> tuple[int, int, float]:
    """The holder's accumulated dead days advanced to ``now``: reset to 0 when
    it has shown life since ``life_seen``, then +1 per later UTC day with
    project activity. ``activity`` None (the project store cannot be read)
    is a dormant project: nothing counts."""
    dead, counted, seen = int(row["dead_days"] or 0), int(row["counted_last_day"] or 0), float(row["life_seen"] or 0)
    if activity is None:
        return dead, counted, seen
    life = last_sign_of_life(activity, str(row["actor_id"]), now)
    if life > seen:
        dead, seen = 0, life
    floor = max(counted, int(seen // _DAY))
    days = project_activity_days(activity, floor, now)
    if days:
        dead, floor = dead + len(days), max(days)
    return dead, floor, seen


def _project_exists(scope: Scope, project_id: str) -> bool | None:
    projects = _org_projects(scope.home) if scope.home else None
    if projects is None:
        return None
    return any(pid == project_id for pid, _root in projects)


def _release_if_due(store: _Store, row, own: sqlite3.Connection, now: float) -> str:
    """Advance the row's ledger; drop the row (claimable, given to no one)
    when its project is deleted or the holder reached the dead-day threshold.
    Returns the release reason or ''."""
    scope = store.scope
    activity, opened = own, False
    if scope.kind == "org" and str(row["project_id"]) != scope.project_id:
        if _project_exists(scope, str(row["project_id"])) is False:
            store.drop(str(row["nickname_key"]))
            store.notice(row, "project_deleted", now)
            return "project_deleted"
        activity = None
        db = _comms_db(str(row["project_root"] or ""))
        if str(row["project_root"] or "") and db.is_file():
            from ._sqlite_connect import connect

            try:
                activity, opened = connect(db, read_only=True), True
            except sqlite3.Error:
                activity = None
    try:
        ledger = advance_ledger(activity, row, now)
    finally:
        if opened:
            activity.close()
    if ledger[0] >= NICKNAME_RECLAIM_DEAD_DAYS:
        store.drop(str(row["nickname_key"]))
        store.notice(row, "reclaimed_dead_days", now)
        return "reclaimed_dead_days"
    store.save_ledger(str(row["nickname_key"]), ledger)
    return ""


def _audit_release(project_root: Path, row, reason: str, scope: Scope) -> None:
    from . import conductor_comms as cc

    cc._audit_event(
        project_root,
        str(row["session_id"]),
        action_kind="xaacp_nickname_released",
        target_entity=str(row["actor_id"]),
        payload={
            "nickname": str(row["nickname"]),
            "actor_id": str(row["actor_id"]),
            "holder_project_id": str(row["project_id"]) if scope.kind == "org" else "",
            "reason": reason,
            "dead_days_threshold": NICKNAME_RECLAIM_DEAD_DAYS,
            "scope": scope.kind,
        },
        event_kind="xaacp_nickname",
    )


def _in_txn(store: _Store, own: sqlite3.Connection | None, body):
    """Run ``body(own)`` inside BEGIN IMMEDIATE on the store; ``own`` is the
    project's comms connection (the store's own in project scope)."""
    from . import conductor_comms as cc

    close_own = False
    if own is None:
        if store.org:
            own, close_own = cc._connect(store.scope.project_root), True
        else:
            own = store.conn
    try:
        store.conn.execute("BEGIN IMMEDIATE")
        try:
            out = body(own)
            if store.conn.in_transaction:
                store.conn.commit()
            return out
        except BaseException:
            if store.conn.in_transaction:
                store.conn.rollback()
            raise
    finally:
        if close_own:
            own.close()


_LAST_TICK: dict[str, float] = {}


def tick(project_root: Path, *, now: float | None = None, force: bool = False) -> list[dict]:
    """Advance every nickname counter of this project and, on the gate,
    release the names of deleted org projects. Throttled per project per
    process unless ``force``. Returns the releases, which are also audited."""
    now = time.time() if now is None else float(now)
    root_key = str(Path(project_root))
    if not force and now - _LAST_TICK.get(root_key, float("-inf")) < NICKNAME_TICK_MIN_INTERVAL_SECONDS:
        return []
    _LAST_TICK[root_key] = now
    scope = scope_for(project_root)
    if scope.kind == "unresolved":
        return []
    store = _open(scope)

    def body(own):
        released = []
        for row in store.rows(everyone=True):
            mine = not store.org or str(row["project_id"]) == scope.project_id
            if not mine and _project_exists(scope, str(row["project_id"])) is not False:
                continue  # another live project's counters advance on its own calls
            reason = _release_if_due(store, row, own, now)
            if reason:
                released.append((row, reason))
        return released

    try:
        released = _in_txn(store, None, body)
    finally:
        store.conn.close()
    for row, reason in released:
        _audit_release(Path(project_root), row, reason, scope)
    _audit_notices(Path(project_root), scope)
    return [{"nickname": str(r["nickname"]), "actor_id": str(r["actor_id"]), "reason": why} for r, why in released]


def release_deleted_project(home: Path, org_id: str, project_id: str, *, audit_root: Path) -> list[str]:
    """The explicit hook for a gate project deletion: free every nickname the
    deleted project's actors hold in the org registry, audited in
    ``audit_root``. :func:`tick` does the same lazily for any deletion path."""
    scope = Scope("org", Path(audit_root), home=Path(home), org_id=org_id, project_id=project_id)
    store = _open(scope)
    now = time.time()
    try:
        store.conn.execute("BEGIN IMMEDIATE")
        try:
            freed = store.rows()
            for row in freed:
                store.drop(str(row["nickname_key"]))
                store.notice(row, "project_deleted", now)
            store.conn.commit()
        except BaseException:
            store.conn.rollback()
            raise
    finally:
        store.conn.close()
    for row in freed:
        _audit_release(Path(audit_root), row, "project_deleted", scope)
    return [str(r["nickname"]) for r in freed]


# -- notices -------------------------------------------------------------------


def _audit_notices(project_root: Path, scope: Scope) -> None:
    """Audit every not-yet-audited notice of this scope exactly once (a
    migration writes its notices inside a schema transaction that cannot)."""
    from . import conductor_comms as cc

    store = _open(scope)
    try:
        rows = list(store.conn.execute(f"SELECT * FROM {store.notices} WHERE audited_at IS NULL"))  # noqa: S608
        for row in rows:
            cc._audit_event(
                project_root,
                str(row["session_id"]),
                action_kind="xaacp_nickname_lost",
                target_entity=str(row["actor_id"]),
                payload={
                    "nickname": str(row["nickname"]),
                    "actor_id": str(row["actor_id"]),
                    "reason": str(row["reason"]),
                    "project_id": str(row["project_id"]),
                    "scope": scope.kind,
                },
                event_kind="xaacp_nickname",
            )
            store.conn.execute(f"UPDATE {store.notices} SET audited_at=? WHERE id=?", (time.time(), row["id"]))  # noqa: S608
        store.conn.commit()
    finally:
        store.conn.close()


_NOTICE_TEXT = {
    "duplicate_migrated": (
        "another actor held {nick!r} first; nicknames are now unique {where}, so yours was removed "
        "-- pick a new one with ai_msg(mode='xaacp_nickname')"
    ),
    "reclaimed_dead_days": (
        "{nick!r} was freed after " + str(NICKNAME_RECLAIM_DEAD_DAYS)
        + " days of live-project time with no sign of life from you -- pick a nickname again"
    ),
    "project_deleted": "{nick!r} was freed because its project was deleted",
}


def take_notices(project_root: Path, actor_id: str) -> list[dict]:
    """Undelivered notices for ``actor_id`` (this project's store, plus the
    org registry on the gate), marked delivered and audited."""
    out: list[dict] = []
    scope = scope_for(project_root)
    scopes = [Scope("project", Path(project_root))] + ([scope] if scope.kind == "org" else [])
    for sc in scopes:
        try:
            _audit_notices(Path(project_root), sc)
            store = _open(sc)
        except Exception:  # noqa: BLE001 - a notice must never break the call
            logger.debug("xaacp nickname notices unavailable", exc_info=True)
            continue
        try:
            where, args = "actor_id=? AND delivered_at IS NULL", (actor_id,)
            if store.org:
                where, args = where + " AND project_id=?", (actor_id, sc.project_id)
            sql = f"SELECT * FROM {store.notices} WHERE {where} ORDER BY id"  # noqa: S608
            for row in list(store.conn.execute(sql, args)):
                text = _NOTICE_TEXT.get(str(row["reason"]), "{nick!r} was removed")
                out.append({
                    "nickname": str(row["nickname"]),
                    "reason": str(row["reason"]),
                    "message": text.format(nick=str(row["nickname"]), where=scope.label),
                })
                store.conn.execute(f"UPDATE {store.notices} SET delivered_at=? WHERE id=?", (time.time(), row["id"]))  # noqa: S608
            store.conn.commit()
        finally:
            store.conn.close()
    return out


# -- reads for the send resolver and the directory -----------------------------


def holder_actor(project_root: Path | None, conn: sqlite3.Connection, key: str) -> str:
    """The actor holding ``key`` in THIS project ('' when none)."""
    scope = scope_for(project_root) if project_root is not None else Scope("project", Path("."))
    if scope.kind == "unresolved":
        return ""
    if scope.kind == "project":
        return _Store(scope, conn).resolve(key)
    try:
        store = _open(scope)
    except (sqlite3.Error, OSError):  # registry unavailable: no nickname resolves
        logger.warning("xaacp org nickname registry unavailable", exc_info=True)
        return ""
    try:
        return store.resolve(key)
    finally:
        store.conn.close()


@dataclass(frozen=True)
class Holder:
    """Who holds a nickname, wherever it is in the caller's nickname scope."""

    actor_id: str
    #: The holder's canonical project on the org registry; '' in the local
    #: (per-project) scope, where the holder is by construction in THIS project.
    project_id: str


def holder_anywhere(project_root: Path, key: str) -> Holder | None:
    """The holder of ``key`` across the caller's WHOLE nickname scope: any
    project of the org on a gate dispatch (the registry's primary key makes
    that one holder), this project locally. None when nobody holds it, or the
    scope or the registry is unavailable -- fail closed, nothing resolves."""
    scope = scope_for(project_root)
    if scope.kind == "unresolved":
        return None
    try:
        store = _open(scope)
    except (sqlite3.Error, OSError):  # registry unavailable: no nickname resolves
        logger.warning("xaacp nickname registry unavailable", exc_info=True)
        return None
    try:
        row = store.holder(str(key or "").lower())
    finally:
        store.conn.close()
    if row is None:
        return None
    return Holder(actor_id=str(row["actor_id"]), project_id=str(row["project_id"]) if store.org else "")


def nicknames_for(project_root: Path | None, conn: sqlite3.Connection, ids) -> dict[str, str]:
    scope = scope_for(project_root) if project_root is not None else Scope("project", Path("."))
    if scope.kind == "unresolved":
        return {}
    if scope.kind == "project":
        return _Store(scope, conn).nicknames_for(list(ids))
    try:
        store = _open(scope)
    except (sqlite3.Error, OSError):  # registry unavailable: labels read empty
        logger.warning("xaacp org nickname registry unavailable", exc_info=True)
        return {}
    try:
        return store.nicknames_for(list(ids))
    finally:
        store.conn.close()


# -- the writer (self only) ----------------------------------------------------


def set_nickname(project_root: Path, *, session_id: str, actor_id: str, nick: str, now: float) -> dict:
    """Set (``nick``) or clear ('') the caller's nickname in its scope. Format
    and reserved-name checks are the caller's (xaacp_ranks.set_own_nickname)."""
    from .xaacp_ranks import _refusal, reserved_actor_keys

    scope = scope_for(project_root)
    if scope.kind == "unresolved":
        return _refusal("unavailable", f"nickname scope unresolved ({scope.reason}); nothing was written")
    try:
        store = _open(scope)
    except (sqlite3.Error, OSError) as exc:
        logger.warning("xaacp nickname store unavailable", exc_info=True)
        return _refusal(
            "unavailable", f"nickname registry unavailable ({type(exc).__name__}); nothing was written, retry later"
        )

    def body(own):
        if not nick:
            store.clear(actor_id)
            return {"ok": True, "scope": scope.kind}, []
        reserved = reserved_actor_keys(project_root, own, session_id) - {actor_id.lower()}
        if nick.lower() in reserved or fold(nick) in {fold(k) for k in reserved}:
            store.conn.rollback()
            return _refusal("nickname_reserved", f"{nick!r} is an actor id on this session"), []
        released = []
        row = store.holder(nick.lower())
        if row is not None and not (
            str(row["actor_id"]) == actor_id and (not store.org or str(row["project_id"]) == scope.project_id)
        ):
            reason = _release_if_due(store, row, own, now)
            if not reason:
                store.conn.commit()  # keep the advanced counter
                return _refusal("nickname_taken", f"{nick!r} is already taken {scope.label}"), []
            released.append((row, reason))
        store.put(actor=actor_id, session_id=session_id, nick=nick, now=now)
        return {"ok": True, "scope": scope.kind}, released

    try:
        out, released = _in_txn(store, None, body)
    except sqlite3.IntegrityError:
        return _refusal("nickname_taken", f"{nick!r} is already taken {scope.label}")
    finally:
        store.conn.close()
    for row, reason in released:
        _audit_release(Path(project_root), row, reason, scope)
    return out
