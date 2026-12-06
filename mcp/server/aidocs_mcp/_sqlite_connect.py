"""THE ONE CANONICAL SQLITE CONNECT (#755, empire-doctrine VI).

WHY THIS FILE EXISTS
--------------------
Census 2026-08-04, over ``server/aidocs_mcp/**.py``::

    files calling sqlite3.connect               : 100
    of those that set PRAGMA synchronous        :   3
    running at sqlite's DEFAULT synchronous=FULL:  97

Ninety-seven stores — including the entire governed hot path (execution_index,
tool_call_log, identity, config, host_concurrency, the outer_gate_* RBAC family)
— opened sqlite with NO pragmas at all. Three did it right.

That is not ninety-seven bugs. It is ONE bug: there was no chokepoint, so every
correct decision had to be re-made at every call site, and a decision that must
be re-made is a decision that rots. #746 proved it — its journal_mode fix was
applied store-by-store and five stores were still on rollback journal afterwards.
Fixing the pragmas without fixing the chokepoint guarantees a third pass over the
same ground.

The reasoning below is not new. It is the reasoning already written at
``_sqlite_index_store_base.py`` and never made reachable from anywhere else;
this module is that decision hoisted to where the other stores can reach it.

WHAT EACH PRAGMA IS FOR — and none is cosmetic
----------------------------------------------
``journal_mode = WAL``
    The default rollback journal makes a READER block on any active WRITER.
    Persisted on the DB FILE, so it is issued ONCE per file per process; the
    memo below exists because re-issuing it per connection was measured as pure
    waste (~137 redundant connects per prompt, #489).

``synchronous``
    THE PERFORMANCE FIX, and the reason this module was written today. Measured
    on this disk, 20 separate commits (the governed hook path's real shape)::

        synchronous=FULL   : 83.4 ms / 80.8 ms
        synchronous=NORMAL : 10.3 ms /  7.8 ms      -> 8-10x

    In WAL mode NORMAL CANNOT CORRUPT THE DATABASE — that is not a trade being
    made here, and anyone reading this later should not "harden" it back on the
    belief that it is. What NORMAL trades is narrow and specific:

        process death, taskkill, pm2 restart, SIGKILL  -> NOTHING IS LOST
        kernel panic / power cut                       -> commits since the last
                                                          checkpoint may be lost

    Committed data lives in the WAL and the OS page cache; the cache outlives the
    process. Only the MACHINE going down loses anything.

    Design decision (2026-08-04): losing recent commits is acceptable on power
    loss, but not on a forced stop by the user. That is precisely the guarantee above, which is why NORMAL is the default
    here — and precisely why the level is a PARAMETER and not a constant. An
    audit trail that is meant to be EVIDENCE may not have a hole in it after a
    power cut, so audit-bearing stores pass ``Durability.AUDIT`` and keep FULL.
    They are a small share of the ~20 commits per tool call, so the guarantee is
    cheap to keep exactly where it is worth keeping.

``busy_timeout``
    Bounds contention instead of Python's 5s default. A bounded wait that
    refuses is better than an unbounded one that hangs.

``foreign_keys = ON``
    NOT performance — CORRECTNESS, and the quiet find of this census. SQLite
    defaults foreign_keys OFF *per connection*, so all ninety-seven stores that
    never issued it have had every FK constraint they declared sitting INERT:
    cascade-deletes not cascading, reference checks not checking. This is law
    183074ae in its purest form — a constraint with no enforcement is not a
    constraint. It is applied unconditionally here and is never optional.

THE RULE
--------
New code MUST come through ``connect()``. ``tests/runtime/test_sqlite_connect_
chokepoint.py`` FAILS on any new ``sqlite3.connect(`` outside this module, with
an explicit allowlist for the stores not yet migrated. Without that test this
rots back exactly the way #746 did: absence is a bug, not a skip (doctrine XXVI).
"""

from __future__ import annotations

import contextlib
import contextvars
import secrets
import sqlite3
import threading
import time
import weakref
from enum import Enum
from pathlib import Path

__all__ = [
    "Durability",
    "apply_pragmas",
    "connect",
    "connect_cache_clear",
    "sqlite_wait_ledger",
]

# ── #489 PHASE 1: where does a hook evaluation's SQLite time go? ─────────────
#
# The broker ring said eval_dominant with a 14s p95 and daemon.out carried
# "database is locked" lines with no timestamps. Nothing tied the two together,
# so this ledger does, AT THE CHOKEPOINT: while a ledger is armed on the current
# context, every execute/executemany/executescript/commit on a connection opened
# through connect() is timed and attributed to its database FILE NAME.
#
# HONEST LIMITS, stated so the numbers are not over-read:
#   * Python's sqlite3 exposes no busy-handler hook, so a lock WAIT cannot be
#     separated from work inside one call. A single call taking >= STALL_MS is
#     recorded as a ``stall`` (lock-wait-SHAPED: these statements take
#     single-digit ms uncontended); ``locked`` counts calls that ran out the
#     busy timeout and raised. Both are facts; "it was the lock" is an inference.
#   * Coverage is connect() only. Stores still on raw sqlite3.connect (the
#     chokepoint allowlist) are invisible, so ``sqlite_ms`` is a FLOOR.
#   * Context-local: a worker thread spawned by the evaluation is not counted.
# Disarmed cost: one ContextVar.get per call.
STALL_MS = 50.0
_MAX_STALL_ROWS = 16
_ledger: contextvars.ContextVar[dict | None] = contextvars.ContextVar(
    "aidocs_sqlite_wait_ledger", default=None
)


@contextlib.contextmanager
def sqlite_wait_ledger():
    """Arm a per-evaluation SQLite timing ledger; yields the dict it fills."""
    ledger: dict = {"sqlite_ms": 0.0, "stall_ms": 0.0, "locked": 0, "by_db": {}, "stalls": []}
    token = _ledger.set(ledger)
    try:
        yield ledger
    finally:
        _ledger.reset(token)


_PLUMBING = frozenset({"_sqlite_connect.py", "_sqlite_index_store_base.py", "contextlib.py", "functools.py"})


def _stall_site() -> str:
    """Innermost non-plumbing caller chain (3 frames). Stall rows only, so rare."""
    import sys  # noqa: PLC0415

    frame = sys._getframe(2)  # noqa: SLF001
    sites: list[str] = []
    while frame is not None and len(sites) < 6:
        name = Path(frame.f_code.co_filename).name
        if name not in _PLUMBING:
            sites.append(f"{name}:{frame.f_lineno} {frame.f_code.co_name}")
        frame = frame.f_back
    return " < ".join(sites)


def _account(conn: object, what: str, sql: object, started: float, locked: bool) -> None:
    try:
        ledger = _ledger.get()
        if ledger is None:
            return
        ms = (time.perf_counter() - started) * 1000.0
        db = getattr(conn, "_aidocs_db", "?")
        slot = ledger["by_db"].setdefault(db, {"ms": 0.0, "calls": 0, "stall_ms": 0.0, "locked": 0})
        slot["ms"] += ms
        slot["calls"] += 1
        ledger["sqlite_ms"] += ms
        if locked:
            slot["locked"] += 1
            ledger["locked"] += 1
        if ms >= STALL_MS or locked:
            slot["stall_ms"] += ms
            ledger["stall_ms"] += ms
            if len(ledger["stalls"]) < _MAX_STALL_ROWS:
                head = " ".join(str(sql or what).split())[:80]
                ledger["stalls"].append(
                    {"db": db, "ms": round(ms, 1), "sql": head, "locked": locked, "site": _stall_site()}
                )
    except Exception:  # noqa: BLE001,S110 -- an instrument must never break the caller
        pass


class Durability(str, Enum):
    """How much fsync a store's contents are worth.

    Deliberately two values, not a free-form string: the question "can this
    store afford to lose the last commits to a POWER CUT" has exactly two
    answers, and offering more invites a caller to invent a third.
    """

    #: Advisory, telemetry, reconstructible or ephemeral runtime state —
    #: execution_index, tool_call_log, hook events, config reads, concurrency.
    #: Loses nothing on process death; may lose recent commits on power loss.
    RUNTIME = "NORMAL"

    #: Evidence. agent_audit, empire_audit, and anything whose ABSENCE after a
    #: crash would itself be a finding. Pays the fsync on every commit.
    AUDIT = "FULL"


# journal_mode is persisted on the FILE, so it is established once per file per
# process. Module-level on purpose: this is a fact about the FILE and the
# FILESYSTEM, not about any store instance, and dozens of instances open the
# same db per prompt (#489).
_wal_established: set[str] = set()

#: #850 clause 2 — bound the WAL's DISK FOOTPRINT. SQLite's default
#: journal_size_limit is -1: a WAL file NEVER shrinks, it is only rewound.
#: Measured 2026-08-21: one long-writer/long-reader episode grew
#: aidocs.sqlite3-wal to 78MB and it would have stayed that size forever —
#: and a giant WAL is the seed of the next multi-minute checkpoint fold,
#: which is exactly the write-lock hold that starves the audit writer's
#: 40s budget and bricks the gate (#850).
#:
#: 16MB = 4x the ~4MB default wal_autocheckpoint ceiling (1000 pages), so
#: ordinary operation NEVER pays a truncate — the limit only acts at the
#: first checkpoint after a spike, giving the space back instead of keeping
#: it. It bounds the FILE, not the fold: a long reader or writer can still
#: let frames pile up; what it removes is the permanent oversized WAL that
#: makes every later fold monstrous. Per-CONNECTION and enforced by
#: whichever connection runs the reclaiming checkpoint — the reason it
#: lives here at the chokepoint and not in any one store.
_JOURNAL_SIZE_LIMIT_BYTES = 16 * 1024 * 1024


def connect_cache_clear() -> None:
    """Forget the per-process WAL memo (tests, or a caller that moved files).

    Correctness never depends on this: a dropped memo costs one extra pragma.
    """
    _wal_established.clear()


def apply_pragmas(
    conn: sqlite3.Connection,
    *,
    durability: Durability = Durability.RUNTIME,
    busy_timeout_ms: int = 2000,
    db_key: str | None = None,
    read_only: bool = False,
) -> sqlite3.Connection:
    """Apply the runtime pragma set to an already-open connection.

    Split out from ``connect`` so stores that must build their own connection
    (a custom factory, an in-memory db, an existing handle) still have ONE way
    to get the pragmas right. A store that cannot use ``connect`` is expected to
    call this — not to hand-roll the pragmas again.

    ``read_only`` — APPLY WHAT IS APPLICABLE, FAIL ON WHAT IS NOT (#755,
    2026-08-18). ``journal_mode`` is the one pragma in this set that WRITES: it
    is persisted in the database FILE HEADER, so a connection opened
    ``mode=ro``/``immutable=1`` cannot set it and SQLite says so. That is not a
    reason for such a store to keep opening sqlite raw — the OTHER three pragmas
    (synchronous, busy_timeout, foreign_keys) are per-CONNECTION and apply
    perfectly well to a reader. So journal_mode is skipped when the caller
    declares the connection read-only, and — independently — it now sits in its
    OWN try/except: before this it shared one with synchronous and busy_timeout,
    so ANY journal_mode failure silently skipped the other two. A guard that
    drops the pragmas it CAN set because one it cannot set failed is the same
    "reports green while doing nothing" shape the ratchet's own comment warns
    about.
    """
    if not read_only:
        try:
            # WAL is persisted on the file; the others are per-CONNECTION and
            # always run. Skipping a per-connection pragma is not a saving, it
            # is a bypass.
            if db_key is not None:
                if db_key not in _wal_established:
                    conn.execute("PRAGMA journal_mode = WAL")
                    _wal_established.add(db_key)
            else:
                conn.execute("PRAGMA journal_mode = WAL")
        except sqlite3.DatabaseError:
            # A locked/again pragma must NEVER break the connection (fail-open
            # on PERFORMANCE only — see below for the one that may not fail
            # open). Drop the memo so the next connect retries establishing WAL
            # rather than assuming a failed attempt succeeded.
            if db_key is not None:
                _wal_established.discard(db_key)
    try:
        conn.execute(f"PRAGMA synchronous = {durability.value}")
        conn.execute(f"PRAGMA busy_timeout = {int(busy_timeout_ms)}")
        # Performance class like the two above (fail-open): a WAL that is
        # merely unbounded is degraded, not incorrect.
        conn.execute(f"PRAGMA journal_size_limit = {_JOURNAL_SIZE_LIMIT_BYTES}")
    except sqlite3.DatabaseError:
        pass
    # DELIBERATELY OUTSIDE THE except: foreign_keys is correctness, not
    # performance. If it cannot be set, the caller gets the DatabaseError rather
    # than a connection that silently enforces no constraints. Faster refusal is
    # good; faster bypass is treason.
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


# (db_path, marker) -> ((st_dev, st_ino), incarnation nonce) of the file the
# claim was made about. Keyed by path, VALIDATED by identity AND by the nonce
# stored inside the file: see schema_already_ensured.
_schema_ensured: dict[tuple[str, str], tuple[tuple[int, int], str]] = {}

#: One row per database file: a random id minted the first time a schema is
#: marked in THAT file (#1234). A file recreated at the same path has no row, or
#: a different one, whatever its inode says.
_PROOF_TABLE = "_aidocs_schema_proof"
#: Proof rows older than this are pruned when the same marker is marked again.
#: Deleting a live process's row only costs that process one memo miss.
_PROOF_MAX_AGE_S = 7 * 24 * 3600


def _read_proof(db_path: str | Path, marker: str, token: str) -> bool:
    """Does the EXISTING file at ``db_path`` hold ``marker``'s proof row ``token``?

    Read-only and never creating: a missing file, a missing table, an unreadable
    or locked file all answer False, which every caller treats as a memo miss.
    """
    path = Path(db_path)
    if not path.is_file():
        return False
    try:
        conn = connect(path, read_only=True, row_factory=False, timeout=0.1, busy_timeout_ms=100)
    except sqlite3.Error:
        return False
    try:
        row = conn.execute(f"SELECT 1 FROM {_PROOF_TABLE} WHERE token = ? AND marker = ?", (token, marker)).fetchone()
    except sqlite3.Error:
        return False
    finally:
        conn.close()
    return row is not None


def _mint_proof(conn: sqlite3.Connection, marker: str) -> str | None:
    """Write a fresh proof row for ``marker`` into the database ``conn`` is open
    on and return its token; None when it cannot be written.

    Through the CALLER's connection on purpose (r0b1 ece9f021-c26): the connection
    that just ran the schema step is open on the very file that holds that schema,
    even if the path has since been replaced (an open handle keeps its file). A
    separate connection opened by path could land on a REPLACEMENT file and stamp
    a proof there, vouching for tables that file does not have. Never inside the
    caller's open transaction: a commit here would commit theirs.

    A FRESH token per mark, never a reused one (r0b1 af427c3d-e67): a per-file
    nonce survives a restore of an older snapshot INTO the same file (sqlite3
    backup, same inode), and that snapshot can predate a later marker's schema.
    A row written after this marker's schema committed exists only in states of
    the file that already have that schema, so no earlier snapshot can carry it.
    """
    if conn.in_transaction:
        return None
    token = secrets.token_hex(16)
    now = time.time()
    try:
        conn.execute(
            f"CREATE TABLE IF NOT EXISTS {_PROOF_TABLE} "
            "(token TEXT PRIMARY KEY, marker TEXT NOT NULL, created_at REAL NOT NULL)"
        )
        conn.execute(f"DELETE FROM {_PROOF_TABLE} WHERE marker = ? AND created_at < ?", (marker, now - _PROOF_MAX_AGE_S))
        conn.execute(f"INSERT INTO {_PROOF_TABLE} (token, marker, created_at) VALUES (?, ?, ?)", (token, marker, now))
        conn.commit()
    except sqlite3.Error:
        with contextlib.suppress(sqlite3.Error):
            conn.rollback()
        return None
    return token


def _has_tables(conn: sqlite3.Connection, tables) -> bool:
    try:
        for table in tables:
            row = conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (table,)).fetchone()
            if row is None:
                return False
    except sqlite3.Error:
        return False
    return True


def _file_identity(db_path: str | Path) -> tuple[int, int] | None:
    """(device, inode) — the identity of the file AT this path, or None.

    Identity, not existence: (st_dev, st_ino) survives every ordinary write to
    the database (which is the point -- the memo must stay hot) but CHANGES the
    moment a different file takes the path's place. os.stat gives a usable
    st_ino on Windows too (the NTFS file index), so this is not a POSIX-only
    guard.
    """
    try:
        st = Path(db_path).stat()
    except OSError:  # missing, or unreadable: re-run rather than assume
        return None
    return (st.st_dev, st.st_ino)


def schema_already_ensured(db_path: str | Path, marker: str = "") -> bool:
    """Has THIS process already created ``marker``'s schema in THIS file?

    MEASURED 2026-08-06: one ClaudeHookHandler.handle() ran init_db for EVERY
    store -- session_freeze, rbac, task_lifecycle, escalation, project_commission,
    host_operator_binding, empire_soul_gate, ... each ~one open per event. A
    schema creation is idempotent and FILE-scoped, so re-issuing `CREATE TABLE
    IF NOT EXISTS` on every hook event is pure waste: it costs an open, a
    transaction and a write lock to discover there was nothing to do. This is
    the same shape as the 44x adopt_legacy_project_identity call already fixed
    -- a WRITE-shaped setup step re-run as if it were a read.

    IDENTITY, NOT EXISTENCE (2026-08-12, after Gate 2b). This first shipped
    checking only `Path(db_path).is_file()`, to catch a DB deleted under a live
    process. That guard cannot survive this codebase's own layout: EVERY store
    rides SQLiteIndexStoreBase and they all share ONE file --
    ``<project>/.MEMORY/.index/aidocs.sqlite3``. So when that file is deleted
    (ai_delete, operator rm, tmp cleanup, a restore), the next store to touch
    the project RECREATES it carrying only ITS OWN tables. A file exists at the
    path again, `is_file()` says yes, and init_db returns early FOREVER for
    every other store's marker. Gate 2b 2026-08-12 measured the result: 39
    `no such table` failures in one run (24 aidocs_managed_per_conductor, 15
    aidocs_managed, plus project_commission and session_freeze).

    INCARNATION, NOT INODE (#1234, 2026-10-25). Linux REUSES an inode when a
    file is deleted and another is created at the same path, so (st_dev, st_ino)
    can match a brand-new database and the memo claimed tables it did not have
    ("no such table: aidocs_managed_per_conductor", found writing the #923
    test). No stat field can tell the two apart (ctime/mtime/size change on
    every write). So each claim also carries a random token that the mark wrote
    INSIDE the file as a proof row for that marker, and a hit re-reads it
    read-only. A recreated file has no such row. Neither does an older snapshot
    restored into the same file (same inode), because the row is written only
    after that marker's schema committed. The cost of a hit is one read-only open
    and one SELECT, instead of the write lock and transaction this memo exists to
    avoid.

    Correctness never depends on the memo -- a dropped entry costs one
    redundant CREATE TABLE IF NOT EXISTS, nothing more. So every uncertain case
    (missing file, unreadable stat, replaced or restored file, absent/unreadable/
    locked proof) answers False.
    """
    key = (str(Path(db_path)), marker)
    known = _schema_ensured.get(key)
    if known is None:
        return False
    identity, token = known
    # A POSITIVE PROOF IS NEVER CACHED. It is valid only for the handle it was
    # read through: a file replaced later in the same request is a different
    # database, and an earlier answer cannot speak for it. So every check reads
    # the proof row again. Inside a request pool the read goes through the
    # pooled read-only handle, which costs one SELECT and no open; the pool
    # reuses that handle only while it still holds the file at the path open.
    if identity == _file_identity(db_path) and _read_proof(db_path, marker, token):
        return True
    # A DIFFERENT file now holds this path -- the recorded schema went with the
    # old one.
    _schema_ensured.pop(key, None)
    return False


def mark_schema_ensured(
    db_path: str | Path,
    marker: str = "",
    *,
    conn: sqlite3.Connection | None = None,
    requires: tuple[str, ...] = (),
) -> None:
    """Record that ``marker``'s schema exists in the database ``conn`` ran it on.

    PROVENANCE (r0b1 ece9f021-c26): the claim is only recorded through the
    connection that ran (or verified) the schema step, called after that step
    committed and before the connection closes. The proof row is written in THAT
    connection's file, so if the path was replaced in between, the path's new
    file has no such row and the next check misses.
    Without a connection, provenance is unknown and nothing is recorded; likewise
    while ``conn`` is inside a transaction. ``requires`` names tables that must
    exist in ``conn``'s file (for a caller marking from a fresh connection after
    other work).
    """
    if conn is None:
        return
    identity = _file_identity(db_path)
    if identity is None:
        # No file to bind the claim to (schema creation raced a delete): record
        # nothing rather than a claim that can never be checked.
        return
    if requires and not _has_tables(conn, requires):
        return
    token = _mint_proof(conn, marker)
    if not token:
        return
    _schema_ensured[(str(Path(db_path)), marker)] = (identity, token)


def schema_memo_clear() -> None:
    """Forget every schema memo (tests, or a caller that moved files)."""
    _schema_ensured.clear()


def forget_schema_marker(marker: str, db_path: str | Path | None = None) -> None:
    """Forget ``marker``'s claims: the one for ``db_path``, or all of them."""
    if db_path is not None:
        _schema_ensured.pop((str(Path(db_path)), marker), None)
        return
    for key in [k for k in _schema_ensured if k[1] == marker]:
        _schema_ensured.pop(key, None)


# ── Request-scoped connection pool at the chokepoint (perf/hook-eval-cost c) ──
#
# MEASURED 2026-11-15 (sandbox, warm broker): one PreToolUse made 86
# sqlite3.connect calls, and opening them (connect + the first statement, which
# is where SQLite actually opens, locks and maps the file) was ~263 ms of a
# ~370 ms evaluation. SQLiteIndexStoreBase.connection_scope() already pooled the
# INDEX db for one request (#489); every other store -- identity, config,
# conductor_comms, the audit ledger, the schema-proof reads -- reopened per call.
#
# SAME CONTRACT AS connection_scope, extended to this chokepoint:
#   * REQUEST-SCOPED AND THREAD-LOCAL. The pool exists only inside an explicit
#     request_connection_pool() block on THIS thread and every handle is CLOSED
#     when the outermost block exits. Nothing is reused across requests: an idle
#     handle would hold the file open (Windows refuses to delete it) and other
#     processes write this state.
#   * CHECKOUT, NOT SHARING. close() / the end of a `with` block hands the
#     handle back; an overlapping user gets its own connection.
#   * ONLY A CLEAN HANDLE GOES BACK. Not in a transaction, default transaction
#     control, nothing ATTACHed or temp, foreign_keys still ON, query_only OFF,
#     busy_timeout unchanged. Anything else -- or a block that raised -- is
#     closed for real. row_factory is reset on every checkout.
#   * Never pooled: uri=True (a URI this helper does not model) and
#     check_same_thread=False (long-lived handles their owner serialises).
_pool_state = threading.local()


def _pool_active() -> bool:
    return int(getattr(_pool_state, "depth", 0)) > 0


@contextlib.contextmanager
def request_connection_pool():
    """Reuse canonical connections for the duration of this block (one request)."""
    depth = int(getattr(_pool_state, "depth", 0))
    if depth == 0:
        _pool_state.idle = {}
        _pool_state.out = set()
        _pool_state.generation = int(getattr(_pool_state, "generation", 0)) + 1
    _pool_state.depth = depth + 1
    try:
        yield
    finally:
        _pool_state.depth = int(getattr(_pool_state, "depth", 1)) - 1
        if _pool_state.depth <= 0:
            _pool_state.depth = 0
            idle = getattr(_pool_state, "idle", {})
            out = getattr(_pool_state, "out", set())
            _pool_state.idle = {}
            _pool_state.out = set()
            # Idle handles AND handles still checked out by a lease nobody
            # closed: nothing a request opened survives it.
            for conn in [c for conns in idle.values() for c in conns] + list(out):
                with contextlib.suppress(Exception):
                    conn.close()


def _pool_size() -> int:
    """Idle pooled canonical connections on THIS thread (tests/diagnostics)."""
    return sum(len(v) for v in getattr(_pool_state, "idle", {}).values())


#: (attached+temp databases, foreign_keys, query_only, busy_timeout) in one read.
_POOL_HYGIENE_SQL = (
    "SELECT (SELECT count(*) FROM pragma_database_list), "
    "(SELECT foreign_keys FROM pragma_foreign_keys), "
    "(SELECT query_only FROM pragma_query_only), "
    "(SELECT * FROM pragma_busy_timeout)"
)


def _park(conn: "ClosingConnection") -> bool:
    """Return ``conn`` to this thread's pool; False means close it for real."""
    key = conn._aidocs_pool_key  # noqa: SLF001
    if key is None or not _pool_active():
        return False
    if conn._aidocs_pool_gen != getattr(_pool_state, "generation", None):  # noqa: SLF001
        return False
    if conn._aidocs_pool_thread != threading.get_ident():  # noqa: SLF001
        return False
    try:
        if conn.in_transaction or conn.isolation_level != "":
            return False
        if getattr(conn, "autocommit", sqlite3.LEGACY_TRANSACTION_CONTROL) != sqlite3.LEGACY_TRANSACTION_CONTROL:
            return False
        probe = sqlite3.Connection.execute(conn, _POOL_HYGIENE_SQL)
        try:
            row = probe.fetchone()
        finally:
            probe.close()
        if tuple(int(v) for v in row) != (1, 1, 0, int(key[4])):
            return False
    except Exception:  # noqa: BLE001 -- an unprovable handle is not reused
        return False
    _pool_state.idle.setdefault(key, []).append(conn)
    return True


def _release(conn: "ClosingConnection", *, poolable: bool) -> None:
    """A lease ended: park its handle, or close it for real."""
    getattr(_pool_state, "out", set()).discard(conn)
    if poolable and _park(conn):
        return
    conn._aidocs_pool_key = None  # noqa: SLF001
    with contextlib.suppress(Exception):
        conn.close()


def _drop_idle_for(path_key: str) -> None:
    """Close every idle handle on ``path_key`` (any mode): its file changed."""
    idle = getattr(_pool_state, "idle", {})
    for key in [k for k in idle if k[0] == path_key]:
        for conn in idle.pop(key):
            conn._aidocs_pool_key = None  # noqa: SLF001
            with contextlib.suppress(Exception):
                conn.close()


def _checkout(key: tuple) -> "ClosingConnection | None":
    """An idle handle for ``key`` -- only if the FILE at the path is still the
    one it was opened on (Argus B2). Identity is (st_dev, st_ino), never
    mtime/size/ctime. It is sound for a pooled handle: the handle holds the old
    file open, so its inode cannot be recycled for a replacement while it sits
    in the pool. Unknown identity (missing/unreadable file) never reuses: every
    idle handle on the path is closed and the caller opens fresh, exactly as
    an unpooled connect would."""
    pooled = getattr(_pool_state, "idle", {}).get(key) or []
    if not pooled:
        return None
    current = _file_identity(key[0])
    if current is None or any(c._aidocs_pool_ident != current for c in pooled):  # noqa: SLF001
        _drop_idle_for(key[0])
        return None
    conn = pooled.pop()
    conn._aidocs_borrowed = False  # noqa: SLF001
    conn.text_factory = str
    return conn


class _LeaseCursor:
    """A cursor that dies with the lease that produced it (Argus B1)."""

    __slots__ = ("_cur", "_lease")

    def __init__(self, lease: "PooledConnection", cur: sqlite3.Cursor) -> None:
        self._lease = lease
        self._cur = cur

    def _live(self) -> sqlite3.Cursor:
        self._lease._live()  # noqa: SLF001 -- raises once the lease is closed
        return self._cur

    @property
    def connection(self) -> "PooledConnection":
        return self._lease

    def execute(self, *args):  # noqa: ANN002,ANN201
        self._live().execute(*args)
        return self

    def executemany(self, *args):  # noqa: ANN002,ANN201
        self._live().executemany(*args)
        return self

    def executescript(self, *args):  # noqa: ANN002,ANN201
        self._live().executescript(*args)
        return self

    def fetchone(self):  # noqa: ANN201
        return self._live().fetchone()

    def fetchmany(self, *args):  # noqa: ANN002,ANN201
        return self._live().fetchmany(*args)

    def fetchall(self):  # noqa: ANN201
        return self._live().fetchall()

    def close(self) -> None:
        with contextlib.suppress(Exception):
            self._cur.close()

    def __iter__(self):  # noqa: ANN204
        return self

    def __next__(self):  # noqa: ANN204
        return next(self._live())

    def __getattr__(self, name: str):  # noqa: ANN204
        return getattr(self._live(), name)


class PooledConnection:
    """ONE checkout of a request-pooled handle (Argus B1).

    Every connect() inside a request pool returns a NEW lease; the pooled
    sqlite3 connection itself is never handed out. close() / the end of a
    ``with`` ends the lease for good: afterwards the lease -- and every cursor
    it produced -- refuses exactly like a closed sqlite3 connection, even after
    the same handle has been checked out again by someone else. So a stale
    alias can never act on the next holder's transaction.

    Attributes are delegated to the live handle, except the ``_aidocs_*`` marks
    (e.g. the stores' ``_aidocs_borrowed``), which belong to THIS lease.

    NO STATEMENT OUTLIVES THE LEASE (Argus on bfc868d1f). A SELECT cursor left
    mid-iteration keeps an active statement -- an implicit read snapshot -- on
    the handle while in_transaction stays False, so a parked handle would serve
    the next lease stale data and pin the WAL against checkpoints. The lease
    therefore keeps every raw cursor it created (including the implicit ones
    from execute) and closes them all when it ends. sqlite3 offers no "any
    statement active?" API, so a lease that reached the handle through
    attribute delegation for anything CALLABLE (iterdump, blobopen,
    create_function, ...) is unprovable and is closed, never parked.
    """

    __slots__ = ("_aidocs_borrowed", "_closed", "_conn", "_cursors", "_unprovable")

    def __init__(self, conn: "ClosingConnection", *, row_factory: bool) -> None:
        object.__setattr__(self, "_conn", conn)
        object.__setattr__(self, "_closed", False)
        object.__setattr__(self, "_aidocs_borrowed", False)
        object.__setattr__(self, "_cursors", [])
        object.__setattr__(self, "_unprovable", False)
        conn.row_factory = sqlite3.Row if row_factory else None

    def _track(self, cur: sqlite3.Cursor) -> "_LeaseCursor":
        # WEAK on purpose: a cursor the caller dropped must be freed (and its
        # statement reset) exactly as without pooling -- a strong list kept
        # discarded statements open and broke the caller's own commit ("SQL
        # statements in progress"). Only cursors still held are closed at end.
        self._cursors.append(weakref.ref(cur))
        return _LeaseCursor(self, cur)

    def _end(self, *, poolable: bool) -> None:
        """End this lease for good: close every cursor it made, then park the
        handle (only when provably clean) or close it. Never raises -- it runs
        on failure paths and must not replace the exception in flight."""
        if self._closed:
            return
        object.__setattr__(self, "_closed", True)
        for ref in self._cursors:
            cur = ref()
            if cur is not None:
                with contextlib.suppress(Exception):
                    cur.close()
        self._cursors.clear()
        with contextlib.suppress(Exception):
            _release(self._conn, poolable=poolable and not self._unprovable)

    def _live(self) -> "ClosingConnection":
        if self._closed:
            raise sqlite3.ProgrammingError("Cannot operate on a closed database.")
        return self._conn

    @property
    def _aidocs_db(self) -> str:
        return self._conn._aidocs_db  # noqa: SLF001

    def __getattr__(self, name: str):  # noqa: ANN204
        value = getattr(self._live(), name)
        if callable(value):
            object.__setattr__(self, "_unprovable", True)
        return value

    def __setattr__(self, name: str, value: object) -> None:
        if name == "_aidocs_borrowed":
            object.__setattr__(self, name, value)
            return
        setattr(self._live(), name, value)

    def execute(self, *args):  # noqa: ANN002,ANN201
        return self._track(self._live().execute(*args))

    def executemany(self, *args):  # noqa: ANN002,ANN201
        return self._track(self._live().executemany(*args))

    def executescript(self, *args):  # noqa: ANN002,ANN201
        return self._track(self._live().executescript(*args))

    def cursor(self, *args):  # noqa: ANN002,ANN201
        return self._track(self._live().cursor(*args))

    def commit(self) -> None:
        self._live().commit()

    def rollback(self) -> None:
        self._live().rollback()

    def backup(self, target, *args, **kwargs):  # noqa: ANN001,ANN002,ANN003,ANN201
        if isinstance(target, PooledConnection):
            target = target._live()  # noqa: SLF001
        return self._live().backup(target, *args, **kwargs)

    def close(self) -> None:
        self._end(poolable=True)

    def __enter__(self) -> "PooledConnection":
        self._live()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> bool:
        conn = self._live()
        if self._aidocs_borrowed:
            # TRANSACTION use (stores mark a handle they own and close by
            # hand): commit/rollback this unit only. Even if that raises, the
            # lease and the handle stay the OWNER's -- unchanged semantics.
            return bool(sqlite3.Connection.__exit__(conn, exc_type, exc, tb))
        committed = False
        try:
            # Commit/rollback exactly as sqlite3 would (on the raw class: the
            # handle's own __exit__ would close it, bypassing the pool).
            suppress = sqlite3.Connection.__exit__(conn, exc_type, exc, tb)
            committed = True
        finally:
            # Ends the lease even when commit/rollback raised (like
            # ClosingConnection's close-in-finally). A block that raised, or
            # whose commit/rollback raised, never goes back to the pool. _end
            # never raises, so the original exception propagates untouched.
            self._end(poolable=committed and exc_type is None)
        return bool(suppress)


class ClosingConnection(sqlite3.Connection):
    """A connection whose ``with`` block CLOSES it, not merely commits it.

    MEASURED 2026-08-06, one ClaudeHookHandler.handle() of a single prompt:
    ~78 connections opened, 21 explicitly closed. The other ~57 were left for
    the garbage collector -- and they sit in reference CYCLES, so only a gen-2
    collection frees them. A short probe looks fine because collections keep
    up; the hook broker under sustained load reached 4,897 OS handles and
    1.26 GB, because they do not.

    sqlite3's own ``with conn:`` commits or rolls back the TRANSACTION and
    never touches the HANDLE. That is the whole defect, and it is fixed HERE,
    at the one canonical connect (#755, empire-doctrine VI), because the
    callers reach this factory through receivers no callsite sweep can
    enumerate.

    BORROWED HANDLES ARE NOT OURS TO CLOSE. ``with conn:`` means two different
    things in this codebase and Python cannot tell them apart:
        OWNERSHIP    ``with connect(path) as conn:``      -- acquire and use
        TRANSACTION  ``with conn:`` on a CALLER's handle  -- commit a unit
    The second form is real: prompt_submit_store_snapshot.restore_scoped_rows
    takes a caller's connection and opens a transaction on it. Closing there
    yanked the handle out from under the caller mid-request, and the
    prompt-submit fail-open turned the resulting error into None -- a REFUSAL
    silently degraded to "carry on", caught by
    tests/security/test_prompt_mutation_plan.py before it shipped.

    So owners mark what they own: a helper that manages the handle itself sets
    ``_aidocs_borrowed`` and closes by hand. Anything straight from connect()
    is unowned and closes at the end of its ``with``.
    """

    _aidocs_borrowed = False
    _aidocs_db = "?"
    # Request-pool bookkeeping (perf/hook-eval-cost c); None = not poolable.
    _aidocs_pool_key = None
    _aidocs_pool_gen = None
    _aidocs_pool_thread = None
    _aidocs_pool_ident = None

    def _timed(self, what: str, sql: object, call, *args):  # noqa: ANN001,ANN202
        if _ledger.get() is None:
            return call(*args)
        started = time.perf_counter()
        try:
            result = call(*args)
        except sqlite3.OperationalError as exc:
            _account(self, what, sql, started, "locked" in str(exc).lower())
            raise
        _account(self, what, sql, started, False)
        return result

    def execute(self, *args):  # noqa: ANN002,ANN201
        return self._timed("execute", args[0] if args else "", super().execute, *args)

    def executemany(self, *args):  # noqa: ANN002,ANN201
        return self._timed("executemany", args[0] if args else "", super().executemany, *args)

    def executescript(self, *args):  # noqa: ANN002,ANN201
        return self._timed("executescript", "executescript", super().executescript, *args)

    def commit(self):  # noqa: ANN201
        return self._timed("commit", "COMMIT", super().commit)

    def backup(self, target, *args, **kwargs):  # noqa: ANN001,ANN002,ANN003,ANN201
        # sqlite3 insists the target IS a Connection; a request-pool lease
        # (PooledConnection) is a facade over one, so hand over the live handle.
        if isinstance(target, PooledConnection):
            target = target._live()  # noqa: SLF001
        return super().backup(target, *args, **kwargs)

    def close(self):  # noqa: ANN201
        # Report to the connect ledger BEFORE closing, so open/close pair up.
        # Without this the diagnostic undercounts closes and a genuine fix
        # reads as no change -- which is exactly what happened on the first
        # measurement after this class landed.
        from ._sqlite_connect_sampler import note_close  # noqa: PLC0415

        note_close(self)
        return super().close()

    def __exit__(self, exc_type: object, exc: object, tb: object) -> bool:
        if self._aidocs_borrowed:
            return bool(super().__exit__(exc_type, exc, tb))
        # Commit/rollback exactly as sqlite3 would, THEN close. Close lives in
        # `finally` so a commit that RAISES still releases the handle -- a
        # failing commit that also leaked would be the original bug with extra
        # steps.
        try:
            suppress = super().__exit__(exc_type, exc, tb)
        finally:
            self.close()
        return bool(suppress)


def connect(
    db_path: str | Path,
    *,
    durability: Durability = Durability.RUNTIME,
    timeout: float = 2.0,
    busy_timeout_ms: int = 2000,
    row_factory: bool = True,
    uri: bool = False,
    read_only: bool = False,
    check_same_thread: bool = True,
    must_exist: bool = False,
) -> sqlite3.Connection:
    """Open ``db_path`` with the runtime pragma set applied.

    ``must_exist=True`` opens read-WRITE but never CREATES the database
    (``file:...?mode=rw``): a missing file raises sqlite3.OperationalError
    instead of SQLite silently creating an empty replacement. For a writer
    that may only FILL IN an existing ledger (the deferred RESULT audit,
    r0b2 63bd5c65-25f). Ignored with ``read_only`` (``mode=ro`` never creates).

    ``check_same_thread=False`` is for a store that must keep ONE long-lived
    handle bound to the file it attested (managed pack store, r0b2 257cf1d2)
    and serialises every use of it under its own lock. Default unchanged.

    NOTE ON DIRECTORIES — this does NOT mkdir. ``_sqlite_index_store_base``
    deliberately refuses to materialise a tree because "opening a store is not
    an adoption" (operator bug report 2026-07-28: merely LOOKING at a directory
    was adopting it). That boundary belongs to the caller that knows whether it
    is entitled to create the path, so this helper never creates one.

    READ-ONLY OPENS (#755, 2026-08-18) — ``read_only=True`` is the reason three
    stores could not migrate. escalation_store, identity_store and
    session_freeze_store each kept ONE raw call,
    ``sqlite3.connect(f"file:{p}?mode=ro", uri=True)``, purely because this
    helper had no way to express a URI. Their handles already close correctly,
    so that was PRAGMA debt, not lifecycle debt — and pragma debt is exactly
    what this module exists to retire.

    Read-only is a FLAG, not a URI the caller hand-builds, for the same reason
    the pragmas are not: a string every call site re-assembles is a decision
    re-made at every call site. ``file:`` URI assembly has real edges (Windows
    separators, and ``?``/``#`` in a path, which SQLite parses as URI syntax);
    owning it here means owning them once.

    ``uri=True`` stays available as the primitive for a caller that genuinely
    needs a URI this helper does not model (``immutable=1``, ``cache=shared``,
    ``vfs=``). Then ``db_path`` is passed to SQLite verbatim, and a caller
    asking for a non-writable one must say ``read_only=True`` too — the helper
    does not parse a hand-written URI to guess what it means.
    """
    if uri:
        # A verbatim URI is not a filesystem path: Path() would mangle it, and
        # it is not this helper's to normalise.
        target = str(db_path)
        memo_key = target
    elif read_only or must_exist:
        path = Path(db_path)
        # as_posix() keeps Windows separators out of the URI, where a backslash
        # is not a separator at all. The query separator is appended by US, so a
        # '?' or '#' already IN the path would be read as URI syntax: percent-
        # encode those two rather than hand SQLite a different file ('%' must go
        # first or it would double-encode the escapes we just wrote).
        raw = path.as_posix()
        for ch, esc in (("%", "%25"), ("?", "%3f"), ("#", "%23")):
            raw = raw.replace(ch, esc)
        target = f"file:{raw}?mode={'ro' if read_only else 'rw'}"
        memo_key = str(path)
    else:
        path = Path(db_path)
        target = str(path)
        memo_key = target
    pool_key = None
    if not uri and check_same_thread and _pool_active():
        pool_key = (
            memo_key, bool(read_only), bool(must_exist), durability.value, int(busy_timeout_ms), float(timeout)
        )
        pooled = _checkout(pool_key)
        if pooled is not None:
            _pool_state.out.add(pooled)
            return PooledConnection(pooled, row_factory=row_factory)
    conn = sqlite3.connect(
        target,
        timeout=timeout,
        uri=uri or read_only or must_exist,
        factory=ClosingConnection,
        check_same_thread=check_same_thread,
    )
    with contextlib.suppress(Exception):
        conn._aidocs_db = Path(memo_key.split("?", 1)[0]).name  # noqa: SLF001
    if row_factory:
        conn.row_factory = sqlite3.Row
    apply_pragmas(
        conn,
        durability=durability,
        busy_timeout_ms=busy_timeout_ms,
        db_key=memo_key,
        read_only=read_only,
    )
    if pool_key is not None:
        ident = _file_identity(memo_key)
        if ident is not None:  # an unprovable file is never pooled
            conn._aidocs_pool_key = pool_key  # noqa: SLF001
            conn._aidocs_pool_gen = getattr(_pool_state, "generation", None)  # noqa: SLF001
            conn._aidocs_pool_thread = threading.get_ident()  # noqa: SLF001
            conn._aidocs_pool_ident = ident  # noqa: SLF001
            _pool_state.out.add(conn)
            return PooledConnection(conn, row_factory=row_factory)
    return conn
