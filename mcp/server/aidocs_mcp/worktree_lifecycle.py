"""Git worktrees as part of the agent lifecycle (feat/worktree-lifecycle).

WHY IT EXISTS. Measured 2026-11-16 on the operator's box: 57 registered
worktrees -- 34 under ``.claude/worktrees/`` (Claude Code isolation plus
hand-made ones), 14 under ``.tmp/wt-*``, 7 under ``D:/tmp``, one sibling
folder and one inside a session scratchpad -- two of them locked by Claude
Code ("claude agent agent-<id> (pid N)"). Nothing removed them; the operator
cleaned them with a hand one-liner (unlock + ``git worktree remove --force``
for every HEAD that is an ancestor of main). This module makes creation and
removal part of the lifecycle instead.

CREATE -- one door, one root. :func:`add_worktree` (``ai_git
op=worktree_add``) places every agent worktree at
``<main checkout>/.claude/worktrees/<slug>`` and records a LEASE (who holds
it, from which base). ``bash_policy`` refuses a hand ``git worktree add``
anywhere else (rule ``worktree.add_outside_root``): a checkout outside the
project root escapes the DO-NOT-TOUCH worktree mapping and ``ai_test``'s
registered-worktree proof, both of which only see worktrees nested under the
root (``test_runner._is_registered_worktree``).

DELETE -- only when provably finished. :func:`sweep` removes a worktree only
when ALL hold, and reports every one it keeps with the reason:

* its HEAD (branch or detached) is an ancestor of the trunk (merged);
* no live lease. A MERGE IS NOT A RELEASE: a lease protects until a durable
  release -- the owning agent's SubagentStop, the owning task closed, or the
  owner's ``ai_git op=worktree_release``;
* idle past a grace window (reflog/HEAD age) -- for EVERY candidate, leased
  or not: a fresh worktree at the trunk's tip looks merged but is in use, and
  an UNKNOWN age refuses removal (``activity_unknown``);
* it is not locked -- except Claude Code's own pid lock, lifted only when that
  pid is provably dead AND that agent's SubagentStop was recorded; any other
  lock is never touched;
* ``git status --porcelain`` is empty (untracked files count as dirt);
* it is not the main checkout, nor a tree a caller names as in use.

Removal is ``git worktree remove`` WITHOUT ``--force`` and then
``git worktree prune``. A removal that fails (Windows: a node/python process
holding a file) leaves the worktree "busy"; the next sweep retries it.

BRANCH DELETION IS THE OPERATOR'S RESERVED ACTION. Nothing here deletes a
branch or a ref. Merged branches are listed in every report as "merged,
deletable by operator".

TRIGGERS (:func:`trigger_from_hook`): SessionStart, SubagentStop (records the
stop, releases that agent's leases) and a PostToolUse whose shell command ran
``git merge``. Each schedules ONE background sweep per repository (single
flight) and only inside the long-lived hook broker -- a cold hook process exits
right after its verdict and would kill a removal half-way. The manual door is
``ai_git op=worktree_sweep`` (dry run, the default) / ``worktree_sweep_apply``.

AUDIT: ``worktree_created`` / ``worktree_removed`` / ``worktree_unlocked`` /
``worktree_remove_failed`` per action, one ``worktree_sweep`` report per sweep.
"""

from __future__ import annotations

import os
import re
import shlex
import threading
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from ._sqlite_connect import Durability as _Durability
from ._sqlite_connect import connect as _canonical_connect

WORKTREE_ROOT_PARTS = (".claude", "worktrees")
SLUG_MAX = 40
TRUNK = "main"
#: An unleased worktree idle for less than this is presumed in use.
UNLEASED_GRACE_SECONDS = 2 * 3600
#: Test / operator seam for the hook-driven sweeps (None = the constant).
UNLEASED_GRACE_SECONDS_OVERRIDE: int | None = None
GIT_TIMEOUT_S = 30
GIT_SLOW_TIMEOUT_S = 600

LEASE_TABLE = "worktree_leases"
STOP_TABLE = "worktree_agent_stops"

MERGED_BRANCH_NOTE = "merged, deletable by operator"

_CLAUDE_LOCK_RE = re.compile(r"^claude agent (agent-[A-Za-z0-9_-]+) \(pid (\d+)\)$")
_SLUG_BAD = re.compile(r"[^A-Za-z0-9._-]+")


# ── paths ────────────────────────────────────────────────────────────────


def _norm(path: str | os.PathLike[str]) -> str:
    try:
        resolved = str(Path(path).resolve())
    except (OSError, ValueError):
        resolved = os.path.abspath(str(path))
    return os.path.normcase(os.path.normpath(resolved))


def _inside(child: str, parent: str) -> bool:
    """Both already normalised. True for equal or strictly below."""
    return child == parent or child.startswith(parent.rstrip(os.sep) + os.sep)


def main_checkout(start: str | os.PathLike[str]) -> Path | None:
    """The main checkout of the repository containing ``start``, or None.

    Read from git's admin files (no spawn), so a policy check can afford it:
    a ``.git`` DIRECTORY marks the main checkout; a ``.git`` FILE marks a
    linked worktree whose admin dir names the common dir."""
    try:
        here = Path(start).resolve()
    except (OSError, ValueError):
        return None
    for cand in (here, *here.parents):
        dot = cand / ".git"
        try:
            if dot.is_dir():
                return cand
            if dot.is_file():
                from .test_runner import _git_common_dir

                common = _git_common_dir(cand)
                if common is None or common.name.lower() != ".git":
                    return None
                return common.parent
        except OSError:
            return None
    return None


def worktree_root(main: Path) -> Path:
    return main.joinpath(*WORKTREE_ROOT_PARTS)


def slug_for(branch: str) -> str:
    """A short, path-safe directory name for ``branch`` (Windows MAX_PATH)."""
    s = _SLUG_BAD.sub("-", str(branch or "").replace("/", "-"))
    s = re.sub(r"-{2,}", "-", s).strip("-.")
    s = s[:SLUG_MAX].rstrip("-.")
    return s or "wt"


# ── git ──────────────────────────────────────────────────────────────────


def _git(cwd: str | os.PathLike[str], *args: str, timeout: int = GIT_TIMEOUT_S) -> str:
    """One git call under the hardened internal profile (git_helpers)."""
    from .git_helpers import run_git_sync

    return run_git_sync(str(cwd), *args, timeout=timeout)


def _rev(main: Path, ref: str) -> str:
    try:
        return _git(main, "rev-parse", "--verify", "-q", f"{ref}^{{commit}}")
    except RuntimeError:
        return ""


def _is_ancestor(main: Path, commit: str, trunk: str) -> bool:
    try:
        _git(main, "merge-base", "--is-ancestor", commit, trunk)
        return True
    except RuntimeError as exc:
        if str(exc).strip() == "git exited with code 1":
            return False
        raise


def _merged_branches(main: Path, trunk: str) -> set[str]:
    out = _git(main, "for-each-ref", "--merged", trunk, "--format=%(refname:short)", "refs/heads")
    return {line.strip() for line in out.splitlines() if line.strip()}


def _remove_worktree(main: Path, path: str) -> None:
    """``git worktree remove`` -- NEVER ``--force`` (dirt is kept, not lost)."""
    _git(main, "worktree", "remove", path, timeout=GIT_SLOW_TIMEOUT_S)


def _porcelain(main: Path) -> list[dict[str, Any]]:
    out = _git(main, "worktree", "list", "--porcelain")
    entries: list[dict[str, Any]] = []
    cur: dict[str, Any] | None = None
    for line in out.splitlines() + [""]:
        if not line.strip():
            if cur:
                entries.append(cur)
            cur = None
            continue
        key, _, value = line.partition(" ")
        if key == "worktree":
            cur = {"path": value, "head": "", "branch": "", "detached": False, "locked": None, "prunable": False}
        elif cur is None:
            continue
        elif key == "HEAD":
            cur["head"] = value
        elif key == "branch":
            cur["branch"] = value[len("refs/heads/"):] if value.startswith("refs/heads/") else value
        elif key == "detached":
            cur["detached"] = True
        elif key == "locked":
            cur["locked"] = value
        elif key == "prunable":
            cur["prunable"] = True
    return entries


def _last_activity(path: str) -> float | None:
    """When this worktree's HEAD last moved (reflog / HEAD file mtime).

    Deliberately NOT the admin dir or the index: our own ``git status`` may
    refresh the index, and that must not reset the idle clock forever."""
    dot = Path(path) / ".git"
    try:
        text = dot.read_text(encoding="utf-8").strip()
    except OSError:
        return None
    if not text.startswith("gitdir:"):
        return None
    admin = Path(text[len("gitdir:"):].strip())
    if not admin.is_absolute():
        admin = dot.parent / admin
    stamps = []
    for f in (admin / "HEAD", admin / "logs" / "HEAD"):
        try:
            stamps.append(f.stat().st_mtime)
        except OSError:
            pass
    return max(stamps) if stamps else None


# ── liveness ─────────────────────────────────────────────────────────────


def _pid_alive(pid: int) -> bool | None:
    """True / False / None (unknown). Read-only: never ``os.kill`` on Windows,
    where a non-CTRL signal is passed to TerminateProcess."""
    if pid <= 0:
        return None
    if os.name != "nt":
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except Exception:  # noqa: BLE001
            return None
    try:
        import ctypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = kernel32.OpenProcess(0x1000, False, pid)  # QUERY_LIMITED_INFORMATION
        if not handle:
            err = ctypes.get_last_error()
            return False if err == 87 else None  # ERROR_INVALID_PARAMETER: no such pid
        try:
            code = ctypes.c_ulong()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return None
            return code.value == 259  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    except Exception:  # noqa: BLE001
        return None


# ── store ────────────────────────────────────────────────────────────────


def _db_path(main: Path) -> Path:
    """A SIBLING store of aidocs.sqlite3 (same .index dir, its own file).

    Leases are runtime state of the MAIN checkout's git registry -- always
    the main checkout's, whichever worktree the caller stands in. Kept out of
    aidocs.sqlite3 so the shared project DB's table inventory does not move;
    the audit trail itself goes to the execution ledger there."""
    return main / ".MEMORY" / ".index" / "worktree_lifecycle.sqlite3"


def _ensure_tables(conn: Any) -> None:
    conn.execute(
        f"""
        CREATE TABLE IF NOT EXISTS {LEASE_TABLE} (
            path            TEXT PRIMARY KEY,
            lease_id        TEXT NOT NULL DEFAULT '',
            display_path    TEXT NOT NULL,
            branch          TEXT NOT NULL DEFAULT '',
            base_sha        TEXT NOT NULL DEFAULT '',
            host_session_id TEXT NOT NULL DEFAULT '',
            agent_id        TEXT NOT NULL DEFAULT '',
            session_id      TEXT NOT NULL DEFAULT '',
            actor_id        TEXT NOT NULL DEFAULT '',
            task_id         TEXT NOT NULL DEFAULT '',
            origin          TEXT NOT NULL DEFAULT 'worktree_add',
            created_at      REAL NOT NULL,
            bound_at        REAL,
            released_at     REAL,
            release_reason  TEXT NOT NULL DEFAULT ''
        )
        """
    )
    conn.execute(
        f"""
        CREATE TABLE IF NOT EXISTS {STOP_TABLE} (
            agent_id        TEXT PRIMARY KEY,
            host_session_id TEXT NOT NULL DEFAULT '',
            stopped_at      REAL NOT NULL
        )
        """
    )
    # An EXISTING store of an older shape is migrated before anything reads or
    # writes it (Argus on fee7d34ac). A plain global call: resolved at call
    # time, so a test that replaces the module attribute can make it fail.
    _migrate_schema(conn)


#: Columns added to worktree_leases after its first shape (777772340), with
#: the DDL each one is added with. ALTER TABLE ADD COLUMN keeps every existing
#: row, its owner fields and its released state as they are.
_ADDED_LEASE_COLUMNS = (
    ("lease_id", "TEXT NOT NULL DEFAULT ''"),
    ("session_id", "TEXT NOT NULL DEFAULT ''"),
    ("actor_id", "TEXT NOT NULL DEFAULT ''"),
    ("task_id", "TEXT NOT NULL DEFAULT ''"),
    ("origin", "TEXT NOT NULL DEFAULT 'worktree_add'"),
    ("bound_at", "REAL"),
)


class LeaseStoreUnavailable(RuntimeError):
    """The lease store cannot be opened at the current schema: fail CLOSED."""


def _migrate_schema(conn: Any) -> None:
    """Bring worktree_leases to the current shape in ONE transaction.

    Idempotent: a current store with every lease_id set is left untouched (no
    write at all). Otherwise every missing column is added and every row
    without a generation gets its own unique ``lease_id`` (randomblob per row),
    all inside one BEGIN IMMEDIATE ... COMMIT -- an error rolls the whole
    migration back and propagates."""
    cols = {str(r[1]) for r in conn.execute(f"PRAGMA table_info({LEASE_TABLE})").fetchall()}
    missing = [(c, ddl) for c, ddl in _ADDED_LEASE_COLUMNS if c not in cols]
    if not missing:
        blank = conn.execute(f"SELECT 1 FROM {LEASE_TABLE} WHERE lease_id = '' LIMIT 1").fetchone()
        if blank is None:
            return
    if conn.in_transaction:
        conn.commit()
    conn.execute("BEGIN IMMEDIATE")
    try:
        for col, ddl in missing:
            conn.execute(f"ALTER TABLE {LEASE_TABLE} ADD COLUMN {col} {ddl}")
        conn.execute(f"UPDATE {LEASE_TABLE} SET lease_id = lower(hex(randomblob(16))) WHERE lease_id = ''")
        conn.execute("COMMIT")
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:  # noqa: BLE001 - the original error is the one reported
            pass
        raise


def _connect(main: Path) -> Any:
    db = _db_path(main)
    db.parent.mkdir(parents=True, exist_ok=True)
    conn = _canonical_connect(db, durability=_Durability.AUDIT, row_factory=True)
    try:
        _ensure_tables(conn)
    except Exception as exc:  # noqa: BLE001 - fail CLOSED, with the reason
        conn.close()
        raise LeaseStoreUnavailable(f"lease store {db} is not at the current schema (migration failed: {exc})") from exc
    return conn


def _leases(main: Path) -> dict[str, dict[str, Any]]:
    conn = _connect(main)
    try:
        rows = conn.execute(f"SELECT * FROM {LEASE_TABLE}").fetchall()
    finally:
        conn.close()
    return {str(r["path"]): dict(r) for r in rows}


def _stops(main: Path) -> set[str]:
    conn = _connect(main)
    try:
        rows = conn.execute(f"SELECT agent_id FROM {STOP_TABLE}").fetchall()
    finally:
        conn.close()
    return {str(r["agent_id"]) for r in rows}


def _stopped(stops: set[str], agent: str) -> bool:
    a = str(agent or "").strip()
    if not a:
        return False
    bare = a[len("agent-"):] if a.startswith("agent-") else a
    return bare in stops or f"agent-{bare}" in stops


def _release(main: Path, norm_path: str, reason: str) -> None:
    conn = _connect(main)
    try:
        conn.execute(
            f"UPDATE {LEASE_TABLE} SET released_at = ?, release_reason = ? WHERE path = ? AND released_at IS NULL",
            (time.time(), reason, norm_path),
        )
        conn.commit()
    finally:
        conn.close()


def record_agent_stop(project_root: str | os.PathLike[str], agent_id: str, host_session_id: str = "") -> bool:
    """Record a SubagentStop and release every lease that agent held."""
    agent = str(agent_id or "").strip()
    main = main_checkout(project_root)
    if not agent or main is None:
        return False
    bare = agent[len("agent-"):] if agent.startswith("agent-") else agent
    now = time.time()
    conn = _connect(main)
    try:
        conn.execute(
            f"INSERT OR REPLACE INTO {STOP_TABLE} (agent_id, host_session_id, stopped_at) VALUES (?, ?, ?)",
            (agent, str(host_session_id or ""), now),
        )
        conn.execute(
            f"UPDATE {LEASE_TABLE} SET released_at = ?, release_reason = 'subagent_stop' "
            "WHERE released_at IS NULL AND agent_id IN (?, ?)",
            (now, bare, f"agent-{bare}"),
        )
        conn.commit()
    finally:
        conn.close()
    return True


def _task_closed(main: Path, session_id: str, task_id: str) -> bool:
    """True only when the lease's task is PROVABLY closed (done/abandoned).

    No task id, no task store, an unreadable store or a task still active
    all answer False: an unprovable release is no release."""
    if not task_id or not session_id:
        return False
    try:
        from .task_lifecycle_store import _db_path as _task_db

        db = _task_db(main)
        if not Path(db).is_file():
            return False
        conn = _canonical_connect(db, row_factory=False)
        try:
            row = conn.execute(
                "SELECT status FROM tasks WHERE task_id = ? AND session_id = ?", (task_id, session_id)
            ).fetchone()
        finally:
            conn.close()
    except Exception:  # noqa: BLE001 - unreadable = not provably closed
        return False
    return row is not None and str(row[0]) in ("done", "abandoned")


def release_lease(
    project_root: str | os.PathLike[str],
    path: str,
    *,
    host_session_id: str = "",
    actor_id: str = "",
    host_fallback: bool = False,
) -> dict[str, Any]:
    """The OWNER's explicit release (``ai_git op=worktree_release``).

    TYPED owner identity (Argus on 6df76e6f8): each field is compared only
    with the same field, never pooled.

    * A lease with a recorded ACTOR is released only by that actor (and, when
      the lease recorded a host, on that host). A sibling or child agent on
      the same host is a different actor and is refused.
    * A legacy lease with NO recorded actor falls back to its host only with
      explicit bounded authority (``host_fallback=True``, an internal caller
      decision -- ai_git never passes it), and only for a caller that names
      no actor of its own.

    Check and release are ONE conditional UPDATE against the inspected lease
    generation (``lease_id``) and owner fields: a lease replaced between the
    read and the release (stop -> sweep -> recreate) is never settled."""
    main = main_checkout(project_root)
    if main is None:
        return _refused("not_a_repository", f"worktree_release refused: {project_root} is not inside a git checkout")
    norm = _norm(path)
    try:
        lease = _leases(main).get(norm)
    except LeaseStoreUnavailable as exc:
        return _refused("store_unavailable", f"worktree_release refused: {exc}")
    if lease is None:
        return _refused("no_lease", f"worktree_release refused: no lease on {path}")
    if lease.get("released_at") is not None:
        return {"ok": True, "path": path, "already_released": True, "release_reason": lease.get("release_reason")}
    owner_actor = str(lease.get("actor_id") or "")
    owner_host = str(lease.get("host_session_id") or "")
    caller_actor = str(actor_id or "")
    caller_host = str(host_session_id or "")
    if owner_actor:
        if caller_actor != owner_actor or (owner_host and caller_host != owner_host):
            return _refused("not_owner", f"worktree_release refused: {path} is leased to another actor")
        reason = "owner_release"
    elif owner_host:
        if not host_fallback or caller_actor or caller_host != owner_host:
            return _refused(
                "not_owner",
                f"worktree_release refused: {path} has no recorded owner actor; a host-only "
                "release needs explicit bounded authority",
            )
        reason = "owner_release_host_fallback"
    else:
        return _refused("not_owner", f"worktree_release refused: {path} records no owner")
    conn = _connect(main)
    try:
        cur = conn.execute(
            f"UPDATE {LEASE_TABLE} SET released_at = ?, release_reason = ? "
            "WHERE path = ? AND lease_id = ? AND released_at IS NULL AND actor_id = ? AND host_session_id = ?",
            (time.time(), reason, norm, str(lease.get("lease_id") or ""), owner_actor, owner_host),
        )
        conn.commit()
        settled = cur.rowcount == 1
    finally:
        conn.close()
    if not settled:
        return _refused(
            "lease_changed",
            f"worktree_release refused: the lease on {path} changed since it was read (released or re-leased); "
            "read it again",
        )
    audited = _audit(
        main,
        event_kind="worktree_lease_released",
        status="ok",
        target=str(lease.get("display_path") or path),
        payload={
            "path": str(lease.get("display_path") or path),
            "lease_id": lease.get("lease_id"),
            "branch": lease.get("branch"),
            "host_session_id": caller_host,
            "actor_id": caller_actor,
            "task_id": lease.get("task_id"),
            "basis": reason,
        },
    )
    out: dict[str, Any] = {"ok": True, "path": str(lease.get("display_path") or path), "released": True}
    if not audited:
        out["audit_degraded"] = True
    return out


def _audit(main: Path, *, event_kind: str, status: str, target: str, payload: dict[str, Any]) -> bool:
    """One audit row; True iff written. Never raises (the action stands)."""
    try:
        from .execution_index_store import ExecutionIndexStore

        ExecutionIndexStore().record_event(
            main,
            event_kind=event_kind,
            source_kind="mcp",
            action_kind="worktree_lifecycle",
            target_entity=target,
            status=status,
            payload=payload,
        )
    except Exception:  # noqa: BLE001 - reported as audit_degraded by callers
        return False
    return True


# ── CREATE ───────────────────────────────────────────────────────────────


def _refused(reason: str, error: str, **extra: Any) -> dict[str, Any]:
    return {"ok": False, "refused_reason": reason, "error": error, **extra}


_LEASE_COLUMNS = (
    "path",
    "lease_id",
    "display_path",
    "branch",
    "base_sha",
    "host_session_id",
    "agent_id",
    "session_id",
    "actor_id",
    "task_id",
    "origin",
    "created_at",
    "bound_at",
)


def _upsert_lease(main: Path, lease: dict[str, Any]) -> None:
    row = {k: lease.get(k) for k in _LEASE_COLUMNS}
    # Every (re)creation of a lease is a NEW generation: a release decided on an
    # older read can never settle it (ABA, Argus on 6df76e6f8).
    import uuid

    row["lease_id"] = uuid.uuid4().hex
    for k in _LEASE_COLUMNS:
        if row[k] is None and k not in ("bound_at",):
            row[k] = time.time() if k == "created_at" else ""
    cols = ", ".join(_LEASE_COLUMNS)
    vals = ", ".join(f":{k}" for k in _LEASE_COLUMNS)
    conn = _connect(main)
    try:
        conn.execute(
            f"INSERT OR REPLACE INTO {LEASE_TABLE} ({cols}, released_at, release_reason) VALUES ({vals}, NULL, '')",
            row,
        )
        conn.commit()
    finally:
        conn.close()


def add_worktree(
    project_root: str | os.PathLike[str],
    branch: str,
    *,
    create: bool,
    host_session_id: str = "",
    agent_id: str = "",
    session_id: str = "",
    actor_id: str = "",
    task_id: str = "",
    trunk: str = TRUNK,
) -> dict[str, Any]:
    """Create ``<main>/.claude/worktrees/<slug>`` for ``branch`` and lease it.

    ``create=True``: a NEW branch off ``origin/<trunk>`` (else ``<trunk>``).
    ``create=False``: check out an EXISTING local branch.

    THE CONDUCTOR ALLOCATES: the lease's owner is the CALLING actor (host
    session, managed session, actor id, open task id). A conductor-owned lease
    has no agent id; the subagent the conductor briefs with ``brief_line`` is
    bound to it at SubagentStart (:func:`on_subagent_start`)."""
    from .git_switch import branch_name_refusal

    why = branch_name_refusal(branch)
    if why:
        return _refused("branch_name", f"worktree_add refused: {why}")
    main = main_checkout(project_root)
    if main is None:
        return _refused("not_a_repository", f"worktree_add refused: {project_root} is not inside a git checkout")
    try:
        _leases(main)  # the store must be usable BEFORE a checkout exists to lease
    except LeaseStoreUnavailable as exc:
        return _refused("store_unavailable", f"worktree_add refused: {exc}")
    root = worktree_root(main)
    path = root / slug_for(branch)
    registered = {_norm(e["path"]) for e in _porcelain(main)}
    if path.exists() or _norm(path) in registered:
        return _refused("path_exists", f"worktree_add refused: {path} already exists", path=str(path))
    try:
        if create:
            base_ref = f"origin/{trunk}" if _rev(main, f"refs/remotes/origin/{trunk}") else trunk
            base_sha = _rev(main, base_ref)
            if not base_sha:
                return _refused("no_base", f"worktree_add refused: base {base_ref!r} does not resolve")
            root.mkdir(parents=True, exist_ok=True)
            _git(main, "worktree", "add", "-b", branch, str(path), base_sha, timeout=GIT_SLOW_TIMEOUT_S)
        else:
            base_ref = branch
            base_sha = _rev(main, f"refs/heads/{branch}")
            if not base_sha:
                return _refused("no_branch", f"worktree_add refused: no local branch {branch!r} (create=True makes one)")
            root.mkdir(parents=True, exist_ok=True)
            _git(main, "worktree", "add", str(path), branch, timeout=GIT_SLOW_TIMEOUT_S)
    except RuntimeError as exc:
        return _refused("git_failed", f"worktree_add: git refused: {exc}")
    lease = {
        "path": _norm(path),
        "display_path": str(path),
        "branch": branch,
        "base_sha": base_sha,
        "host_session_id": str(host_session_id or ""),
        "agent_id": str(agent_id or ""),
        "session_id": str(session_id or ""),
        "actor_id": str(actor_id or ""),
        "task_id": str(task_id or ""),
        "origin": "worktree_add",
        "created_at": time.time(),
        "bound_at": time.time() if agent_id else None,
    }
    _upsert_lease(main, lease)
    owner = ("host_session_id", "agent_id", "session_id", "actor_id", "task_id")
    audited = _audit(
        main,
        event_kind="worktree_created",
        status="ok",
        target=str(path),
        payload={
            "path": str(path),
            "branch": branch,
            "base": base_ref,
            "base_sha": base_sha,
            "created_branch": bool(create),
            **{k: lease[k] for k in owner},
        },
    )
    out: dict[str, Any] = {
        "ok": True,
        "path": str(path),
        "branch": branch,
        "base": base_ref,
        "base_sha": base_sha,
        "lease": {k: lease[k] for k in ("branch", "base_sha", *owner)},
        # The conductor pastes this into the agent's brief.
        "brief_line": subagent_context_text({"path": str(path), "branch": branch}),
    }
    if not audited:
        out["audit_degraded"] = True
    return out


# ── SubagentStart: bind (or auto-register) the starting agent's lease ────


def subagent_context_text(bound: dict[str, Any]) -> str:
    """The line a subagent needs: where its work lives (brief + SubagentStart)."""
    return (
        f"AIDOCS worktree: your work lives in {bound['path']} (branch {bound.get('branch') or '(detached)'}). "
        "Edit, test and commit ONLY there; do not create other worktrees. It is swept "
        "automatically once its branch is merged into main and you have stopped."
    )


def on_subagent_start(project_root: str | os.PathLike[str], payload: Any) -> dict[str, Any] | None:
    """Bind the starting subagent to its worktree lease; never raises.

    Two sources, in order:

    * Claude Code's own ``isolation: "worktree"`` checkout,
      ``<root>/agent-<agent_id>``: a lease is AUTO-REGISTERED for it, owned by
      that agent (origin ``claude_isolation``).
    * the payload ``cwd`` (a common hook field -- MEASURED in the SubagentStart
      fixture as the PARENT's cwd, so this binds only when the parent stands
      inside a leased worktree): an UNBOUND conductor lease containing it is
      bound to this agent.

    A subagent with no worktree gets nothing. Re-fires (SubagentStart repeats
    for the same agent) converge on the same lease. Returns ``{"path",
    "branch", "origin"}`` for the bound lease, else None.

    #1303 (Argus on d5f92f11a): the OWNERSHIP TUPLE (agent_id, host_session_id,
    path) is bound atomically and READ BACK (``_bind_lease``), because
    ``resolve_agent_work_tree`` -- the authority that lets a subagent's git op
    run in this tree -- requires all three exactly. A start with no host
    session, or against a lease already held by another host session or
    agent, binds NOTHING and returns None: start and resolve always agree."""
    try:
        data = payload if isinstance(payload, dict) else {}
        agent = str(data.get("agent_id") or "").strip()
        hsid = str(data.get("session_id") or "").strip()
        main = main_checkout(project_root) if agent and hsid else None
        if main is None:
            return None
        bare = agent[len("agent-"):] if agent.startswith("agent-") else agent
        registered = {_norm(e["path"]): e for e in _porcelain(main)}
        leases = _leases(main)
        now = time.time()
        iso = _norm(worktree_root(main) / f"agent-{bare}")
        if iso in registered:
            entry = registered[iso]
            # #1303 (Argus on 969b2d018): admission AND binding are ONE guarded
            # transaction on the row as it is NOW -- never the snapshot above,
            # and never an unconditional replace -- so two concurrent starts
            # cannot both win and the later can never overwrite a live lease.
            outcome = _admit_isolation_lease(main, iso, entry, agent=agent, host_session_id=hsid, now=now)
            if outcome == "bound":
                return {"path": entry["path"], "branch": entry["branch"], "origin": "claude_isolation"}
            if outcome == "refused":
                return None
            # "other_owner": a live lease at that path held by someone else
            # (e.g. an unbound conductor lease) -- the cwd rule below decides.
        cwd = str(data.get("cwd") or "").strip()
        if not cwd:
            return None
        here = _norm(cwd)
        root_norm = _norm(worktree_root(main))
        for norm, entry in registered.items():
            if not _inside(norm, root_norm) or norm == root_norm or not _inside(here, norm):
                continue
            held = leases.get(norm)
            if held is None or held.get("released_at") is not None:
                return None
            if held.get("agent_id") and held.get("agent_id") not in (agent, bare):
                return None  # another agent's: never re-bound
            if not _bind_lease(main, norm, agent=agent, host_session_id=hsid, now=now):
                return None
            return {"path": entry["path"], "branch": entry["branch"], "origin": str(held.get("origin") or "")}
        return None
    except Exception:  # noqa: BLE001 - observation must never break a spawn
        return None



def _admit_isolation_lease(
    main: Path,
    path_key: str,
    entry: dict[str, Any],
    *,
    agent: str,
    host_session_id: str,
    now: float,
) -> str:
    """Admit AND bind an isolation lease in ONE ``BEGIN IMMEDIATE`` (#1303).

    Decided on the row as it is inside the write lock, by compare-and-set on
    its state -- never by an earlier read, never by an unconditional replace:

    * no row        -> INSERT (a plain insert: a concurrent winner makes it fail);
    * released row  -> re-created only WHERE it is still released;
    * live row bound to THIS agent -> bound only if its host field is empty or
      this host (empty filled; another host's value never overwritten);
    * live row of anyone else -> ``"other_owner"`` (nothing written).

    Returns ``"bound"`` only when the row read back under the same lock is
    unreleased and carries exactly this agent and this host session; anything
    else is ``"refused"`` and the transaction changed nothing it may not."""
    import uuid

    agent = str(agent or "").strip()
    hsid = str(host_session_id or "").strip()
    if not agent or not hsid:
        return "refused"
    bare = _bare_agent(agent)
    conn = _connect(main)
    try:
        if conn.in_transaction:
            conn.commit()
        conn.execute("BEGIN IMMEDIATE")
        try:
            row = conn.execute(f"SELECT * FROM {LEASE_TABLE} WHERE path = ?", (path_key,)).fetchone()
            fresh = {
                "path": path_key,
                "lease_id": uuid.uuid4().hex,
                "display_path": entry["path"],
                "branch": entry.get("branch") or "",
                "base_sha": entry.get("head") or "",
                "host_session_id": hsid,
                "agent_id": agent,
                "origin": "claude_isolation",
                "now": now,
            }
            if row is None:
                conn.execute(
                    f"INSERT INTO {LEASE_TABLE} (path, lease_id, display_path, branch, base_sha, host_session_id, "
                    "agent_id, session_id, actor_id, task_id, origin, created_at, bound_at, released_at, release_reason) "
                    "VALUES (:path, :lease_id, :display_path, :branch, :base_sha, :host_session_id, :agent_id, "
                    "'', '', '', :origin, :now, :now, NULL, '')",
                    fresh,
                )
            elif row["released_at"] is not None:
                conn.execute(
                    f"UPDATE {LEASE_TABLE} SET lease_id = :lease_id, display_path = :display_path, branch = :branch, "
                    "base_sha = :base_sha, host_session_id = :host_session_id, agent_id = :agent_id, session_id = '', "
                    "actor_id = '', task_id = '', origin = :origin, created_at = :now, bound_at = :now, "
                    "released_at = NULL, release_reason = '' WHERE path = :path AND released_at = :was",
                    {**fresh, "was": row["released_at"]},
                )
            elif _bare_agent(str(row["agent_id"] or "")) == bare:
                conn.execute(
                    f"UPDATE {LEASE_TABLE} SET "
                    "host_session_id = CASE WHEN host_session_id = '' THEN ? ELSE host_session_id END, "
                    "bound_at = COALESCE(bound_at, ?) "
                    "WHERE path = ? AND released_at IS NULL AND host_session_id IN ('', ?)",
                    (hsid, now, path_key, hsid),
                )
            else:
                conn.execute("COMMIT")
                return "other_owner"
            back = conn.execute(
                f"SELECT agent_id, host_session_id, released_at FROM {LEASE_TABLE} WHERE path = ?", (path_key,)
            ).fetchone()
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()
    ok = (
        back is not None
        and back["released_at"] is None
        and _bare_agent(str(back["agent_id"] or "")) == bare
        and str(back["host_session_id"] or "") == hsid
    )
    return "bound" if ok else "refused"

def _bind_lease(main: Path, path_key: str, *, agent: str, host_session_id: str, now: float) -> bool:
    """Bind (agent_id, host_session_id) onto the unreleased lease at ``path_key``
    in ONE ``BEGIN IMMEDIATE`` transaction and READ IT BACK (#1303).

    An empty field is filled; a field already holding ANOTHER value is never
    overwritten (the UPDATE matches nothing). True only when the row read back
    under the same lock is unreleased and carries exactly this agent and this
    host session -- the tuple ``resolve_agent_work_tree`` will demand."""
    agent = str(agent or "").strip()
    hsid = str(host_session_id or "").strip()
    if not agent or not hsid:
        return False
    bare = _bare_agent(agent)
    conn = _connect(main)
    try:
        if conn.in_transaction:
            conn.commit()
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute(
                f"UPDATE {LEASE_TABLE} SET "
                "agent_id = CASE WHEN agent_id = '' THEN ? ELSE agent_id END, "
                "host_session_id = CASE WHEN host_session_id = '' THEN ? ELSE host_session_id END, "
                "bound_at = COALESCE(bound_at, ?) "
                "WHERE path = ? AND released_at IS NULL "
                "AND agent_id IN ('', ?, ?) AND host_session_id IN ('', ?)",
                (agent, hsid, now, path_key, agent, bare, hsid),
            )
            row = conn.execute(
                f"SELECT agent_id, host_session_id, released_at FROM {LEASE_TABLE} WHERE path = ?",
                (path_key,),
            ).fetchone()
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise
    finally:
        conn.close()
    return (
        row is not None
        and row["released_at"] is None
        and _bare_agent(str(row["agent_id"] or "")) == bare
        and str(row["host_session_id"] or "") == hsid
    )


def _registered_head(main: Path, tree: Path) -> str | None:
    """The HEAD text of ``tree`` when it is a LIVE linked worktree registered
    in ``main``'s repository, else None. Read from git's admin files, never by
    running git (a subagent's decision path spawns nothing): ``tree/.git``
    must resolve to an entry directly inside ``<common>/worktrees/`` whose
    ``gitdir`` points back at it (``test_runner._is_registered_worktree``,
    the registry ``git worktree list`` enumerates; a dangling back-pointer is
    what git calls prunable)."""
    from .test_runner import _admin_dir, _git_common_dir, _is_registered_worktree

    common = _git_common_dir(main)
    if common is None or not tree.is_dir() or not _is_registered_worktree(tree, common):
        return None
    admin = _admin_dir(tree / ".git")
    try:
        return (admin / "HEAD").read_text(encoding="utf-8", errors="replace").strip() if admin else None
    except OSError:
        return None


def _bare_agent(agent_id: str) -> str:
    a = str(agent_id or "").strip()
    return a[len("agent-"):] if a.startswith("agent-") else a


def resolve_agent_work_tree(
    project_root: str | os.PathLike[str],
    *,
    agent_id: str,
    host_session_id: str,
) -> dict[str, Any]:
    """The ONE worktree a subagent owns, proven -- or None and why (#1303).

    ``{"tree": Path | None, "reason": str, "lease_id": str}``. A tree is
    returned only when ALL hold (Argus on 78f9d59cb):

    * the caller is an attributed subagent (``agent_id``) on an authenticated
      host session (``host_session_id``) -- both server-side identity, never an
      argument;
    * EXACTLY ONE unreleased lease is bound to that agent, through the same
      store and owner rule ``on_subagent_start`` binds with (a lease whose
      ``agent_id`` is another agent's is never adopted) -- and it belongs to
      THIS host session;
    * its path is a LIVE linked worktree in THIS repository's registry
      (``_registered_head``: the entry ``git worktree list`` enumerates, read
      from the admin files with no git spawn; not prunable, directory
      present), not the main checkout.

    No convention-path shortcut: ``.claude/worktrees/agent-<id>`` counts only
    once SubagentStart has leased it. Zero / several / foreign-session leases,
    an unregistered or removed tree, or any store failure answer None, and the
    caller REFUSES (it never falls back to the main checkout)."""
    agent = str(agent_id or "").strip()
    hsid = str(host_session_id or "").strip()
    # ``lease_bound``: True when a lease names this agent -- live, or released
    # (a stopped agent counts as having held one); False only when this agent
    # never held one; None when that could not be determined (no repository,
    # an unreadable store). A tree is never returned without ``lease_bound``
    # True.
    none: dict[str, Any] = {"tree": None, "reason": "", "lease_id": "", "lease_bound": None}
    if not agent:
        return {**none, "reason": "no attributed subagent id", "lease_bound": False}
    try:
        main = main_checkout(project_root)
        if main is None:
            return {**none, "reason": "not inside a git repository, so no lease can be resolved"}
        bare = _bare_agent(agent)
        held = [lease for lease in _leases(main).values() if _bare_agent(str(lease.get("agent_id") or "")) == bare]
        mine = [lease for lease in held if lease.get("released_at") is None]
        if not mine:
            if held or _stopped(_stops(main), agent):
                return {
                    **none,
                    "reason": f"the worktree lease agent {agent} held was released; it has no live one",
                    "lease_bound": True,
                }
            return {
                **none,
                "reason": f"no worktree lease is bound to agent {agent} (SubagentStart never bound one)",
                "lease_bound": False,
            }
        none = {**none, "lease_bound": True}
        if not hsid:
            return {**none, "reason": "no authenticated host session"}
        if len(mine) > 1:
            return {**none, "reason": f"{len(mine)} worktree leases are bound to agent {agent}; ownership is ambiguous"}
        lease = mine[0]
        if str(lease.get("host_session_id") or "").strip() != hsid:
            return {**none, "reason": "the worktree lease bound to this agent belongs to another host session"}
        key = str(lease.get("path") or "")
        shown = str(lease.get("display_path") or "")
        tree = Path(shown) if shown and _norm(shown) == key else Path(key)
        head = _registered_head(main, tree) if key and key != _norm(main) else None
        if head is None:
            return {**none, "reason": f"the leased worktree {shown or key} is not a live registered worktree"}
        return {
            "tree": tree,
            "reason": "",
            "lease_id": str(lease.get("lease_id") or ""),
            "lease_bound": True,
            # The branch the lease was commissioned on, and the one checked out
            # there now (both bare names; "" when detached / unrecorded).
            "lease_branch": str(lease.get("branch") or ""),
            "branch": head.split(":", 1)[1].strip().removeprefix("refs/heads/") if head.startswith("ref:") else "",
        }
    except Exception as exc:  # noqa: BLE001 - unprovable ownership: the caller refuses
        return {**none, "reason": f"worktree ownership could not be proven ({type(exc).__name__}: {exc})"}


# ── DELETE ───────────────────────────────────────────────────────────────


def _grace(grace_seconds: int | None) -> int:
    if grace_seconds is not None:
        return grace_seconds
    if UNLEASED_GRACE_SECONDS_OVERRIDE is not None:
        return UNLEASED_GRACE_SECONDS_OVERRIDE
    return UNLEASED_GRACE_SECONDS


def sweep(
    project_root: str | os.PathLike[str],
    *,
    apply: bool,
    trunk: str = TRUNK,
    grace_seconds: int | None = None,
    protect: Iterable[str] = (),
    reason: str = "manual",
    now: float | None = None,
) -> dict[str, Any]:
    """Classify every registered worktree; with ``apply`` remove the finished ones."""
    main = main_checkout(project_root)
    if main is None:
        return {"ok": False, "error": f"{project_root} is not inside a git checkout", "applied": False, "worktrees": []}
    trunk_sha = _rev(main, f"refs/heads/{trunk}")
    if not trunk_sha:
        return {"ok": False, "error": f"no local trunk branch {trunk!r}", "applied": False, "worktrees": []}
    grace = _grace(grace_seconds)
    clock = time.time() if now is None else now
    main_norm = _norm(main)
    root_norm = _norm(worktree_root(main))
    guarded = [_norm(p) for p in protect if p] + [_norm(os.getcwd())]
    try:
        leases = _leases(main)
        stops = _stops(main)
    except LeaseStoreUnavailable as exc:
        # Without the leases nothing can be proven unheld: no sweep at all.
        return {"ok": False, "error": str(exc), "refused_reason": "store_unavailable", "applied": False, "worktrees": []}
    merged = _merged_branches(main, trunk)
    deletable: set[str] = set()
    report_rows: list[dict[str, Any]] = []

    for raw in _porcelain(main):
        path = raw["path"]
        norm = _norm(path)
        branch = raw["branch"]
        e: dict[str, Any] = {
            "path": path,
            "branch": branch,
            "head": raw["head"],
            "location": "main" if norm == main_norm else ("root" if _inside(norm, root_norm) else "outside_root"),
            "lock": raw["locked"],
            "lease": None,
            "state": "kept",
            "reasons": [],
        }
        report_rows.append(e)
        reasons: list[str] = e["reasons"]
        if norm == main_norm:
            reasons.append("main_checkout")
            continue
        if raw["prunable"] or not Path(path).is_dir():
            e["state"] = "prunable"
            reasons.append("missing_dir")
            continue
        if any(_inside(g, norm) for g in guarded):
            reasons.append("protected_in_use")
        if branch:
            is_merged = branch in merged
        else:
            try:
                is_merged = bool(raw["head"]) and _is_ancestor(main, raw["head"], trunk_sha)
            except RuntimeError:
                is_merged = False
        if is_merged and branch:
            deletable.add(branch)
        if not is_merged:
            reasons.append("not_merged")
        lease = leases.get(norm)
        live_lease = lease is not None and lease.get("released_at") is None
        if lease is not None:
            e["lease"] = {
                k: lease.get(k) for k in ("agent_id", "host_session_id", "actor_id", "task_id", "base_sha", "released_at")
            }
        if live_lease and lease is not None:
            # A MERGE IS NOT A LEASE RELEASE (Argus on 777772340). A lease
            # protects until a DURABLE release: the owning agent's SubagentStop,
            # the owning task closed, or the owner's ai_git worktree_release.
            # Only then may the merge make the tree eligible.
            agent = str(lease.get("agent_id") or "")
            if agent:
                if not _stopped(stops, agent):
                    reasons.append("leased_agent_running")
            elif not _task_closed(main, str(lease.get("session_id") or ""), str(lease.get("task_id") or "")):
                reasons.append("leased_not_released")
        # The idle grace applies to EVERY candidate, leased-and-released or
        # unleased; UNKNOWN activity refuses removal (never read as "idle").
        seen = _last_activity(path)
        if seen is None:
            reasons.append("activity_unknown")
        elif clock - seen < grace:
            reasons.append("within_grace")
        unlock_reason = ""
        lock = raw["locked"]
        if lock is not None:
            m = _CLAUDE_LOCK_RE.match(str(lock).strip())
            if not m:
                reasons.append("locked_foreign")
            else:
                alive = _pid_alive(int(m.group(2)))
                if alive is True:
                    reasons.append("locked_live")
                elif alive is None:
                    reasons.append("locked_pid_unknown")
                elif not _stopped(stops, m.group(1)):
                    reasons.append("locked_no_subagent_stop")
                else:
                    unlock_reason = str(lock)
        if not reasons:
            try:
                dirt = _git(path, "status", "--porcelain", "--untracked-files=normal", "--ignore-submodules=none")
            except RuntimeError:
                reasons.append("status_unreadable")
            else:
                if dirt.strip():
                    reasons.append("dirty")
        if reasons:
            continue
        if not apply:
            e["state"] = "would_remove"
            continue
        payload = {"path": path, "branch": branch, "head": raw["head"], "location": e["location"], "trigger": reason}
        try:
            if unlock_reason:
                _git(main, "worktree", "unlock", path)
                _audit(
                    main,
                    event_kind="worktree_unlocked",
                    status="ok",
                    target=path,
                    payload={**payload, "lock_reason": unlock_reason},
                )
            _remove_worktree(main, path)
        except RuntimeError as exc:
            e["state"] = "busy"
            e["error"] = str(exc)[-400:]
            _audit(main, event_kind="worktree_remove_failed", status="busy", target=path, payload={**payload, "error": e["error"]})
            continue
        e["state"] = "removed"
        if lease is not None:
            _release(main, norm, "removed")
        if not _audit(main, event_kind="worktree_removed", status="ok", target=path, payload=payload):
            e["audit_degraded"] = True

    pruned = False
    if apply:
        try:
            _git(main, "worktree", "prune")
            pruned = True
        except RuntimeError:
            pruned = False

    def _paths(state: str) -> list[str]:
        return [r["path"] for r in report_rows if r["state"] == state]

    report: dict[str, Any] = {
        "ok": True,
        "applied": bool(apply),
        "trigger": reason,
        "trunk": trunk,
        "trunk_sha": trunk_sha,
        "main_checkout": str(main),
        "root": str(worktree_root(main)),
        "grace_seconds": grace,
        "worktrees": report_rows,
        "removed": _paths("removed"),
        "would_remove": _paths("would_remove"),
        "busy": _paths("busy"),
        "prunable": _paths("prunable"),
        "kept": [{"path": r["path"], "branch": r["branch"], "reasons": r["reasons"]} for r in report_rows if r["state"] == "kept"],
        "merged_branches_deletable_by_operator": sorted(deletable),
        "merged_branch_note": MERGED_BRANCH_NOTE,
        "pruned": pruned,
    }
    _audit(
        main,
        event_kind="worktree_sweep",
        status="applied" if apply else "dry_run",
        target=str(main),
        payload={k: report[k] for k in report if k != "worktrees"},
    )
    return report


# ── TRIGGERS ─────────────────────────────────────────────────────────────

_inflight: set[str] = set()
_inflight_lock = threading.Lock()


def _start_background(fn: Callable[[], None]) -> None:
    threading.Thread(target=fn, name="aidocs-worktree-sweep", daemon=True).start()


def _can_background() -> bool:
    """Only the long-lived hook broker may host a background removal."""
    try:
        from .hook_write_behind import in_broker_evaluation

        return in_broker_evaluation()
    except Exception:  # noqa: BLE001
        return False


def schedule_sweep(project_root: str | os.PathLike[str], *, reason: str, protect: Iterable[str] = ()) -> bool:
    """Start ONE background apply-sweep for this repository (single flight)."""
    main = main_checkout(project_root)
    if main is None:
        return False
    key = _norm(main)
    with _inflight_lock:
        if key in _inflight:
            return False
        _inflight.add(key)
    guarded = [str(p) for p in protect if p]

    def _run() -> None:
        try:
            sweep(main, apply=True, protect=guarded, reason=reason)
        except Exception:  # noqa: BLE001 - a background sweep never escapes
            pass
        finally:
            with _inflight_lock:
                _inflight.discard(key)

    try:
        _start_background(_run)
    except Exception:  # noqa: BLE001
        with _inflight_lock:
            _inflight.discard(key)
        return False
    return True


_SHELL_TOOLS = frozenset({"bash", "powershell", "pwsh", "monitor"})
_GIT_VALUE_OPTS = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env"})
_SEGMENT_SPLIT = re.compile(r"&&|\|\||[;|\n]")


def git_subcommand(tokens: list[str]) -> tuple[str, list[str], list[str]] | None:
    """``(subcommand, globals, rest)`` when ``tokens`` run git, else None."""
    if not tokens:
        return None
    if os.path.basename(tokens[0]).lower() not in ("git", "git.exe"):
        return None
    i = 1
    while i < len(tokens):
        t = tokens[i]
        if t in _GIT_VALUE_OPTS:
            i += 2
            continue
        if t.startswith("-"):
            i += 1
            continue
        return t.lower(), tokens[1:i], tokens[i + 1:]
    return None


def shell_segments(command: str) -> list[list[str]]:
    """Each chained segment of ``command`` as tokens (unparseable -> skipped)."""
    out: list[list[str]] = []
    for seg in _SEGMENT_SPLIT.split(command or ""):
        try:
            toks = shlex.split(seg, posix=True)
        except ValueError:
            continue
        if toks:
            out.append(toks)
    return out


def _is_git_merge(command: str) -> bool:
    for toks in shell_segments(command):
        sub = git_subcommand(toks)
        if sub is not None and sub[0] == "merge":
            return True
    return False


def trigger_from_hook(project_root: str | os.PathLike[str], event_name: str, payload: Any) -> list[str]:
    """The lifecycle rails' one entry. Never raises; returns what it did."""
    did: list[str] = []
    try:
        data = payload if isinstance(payload, dict) else {}
        event = str(event_name or "").strip()
        cwd = str(data.get("cwd") or "")
        fire = ""
        if event == "SubagentStop":
            agent = str(data.get("agent_id") or "").strip()
            if agent and record_agent_stop(project_root, agent, str(data.get("session_id") or "")):
                did.append("agent_stop_recorded")
            fire = "subagent_stop"
        elif event == "SessionStart":
            fire = "session_start"
        elif event == "PostToolUse":
            tool = str(data.get("tool_name") or "").strip().lower()
            tin = data.get("tool_input")
            command = str(tin.get("command") or "") if isinstance(tin, dict) else ""
            if tool in _SHELL_TOOLS and _is_git_merge(command):
                fire = "post_merge"
        if fire:
            if not _can_background():
                did.append("sweep_deferred_cold_hook")
            elif schedule_sweep(project_root, reason=fire, protect=[cwd] if cwd else []):
                did.append("sweep_scheduled")
    except Exception:  # noqa: BLE001 - a lifecycle rail must never fail on this
        return did
    return did


# ── POLICY (bash_policy rule worktree.add_outside_root) ─────────────────

_ADD_VALUE_OPTS = frozenset({"-b", "-B", "--reason"})
_UNPROVABLE = re.compile(r"[$`%~*?]")


def _add_target(rest: list[str]) -> str | None:
    """The <path> operand of ``git worktree add ...`` (``rest`` after 'worktree')."""
    if not rest or rest[0] != "add":
        return None
    args = rest[1:]
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            return args[i + 1] if i + 1 < len(args) else None
        if a in _ADD_VALUE_OPTS:
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return a
    return None


def worktree_add_refusal(command: str, *, workspace_root: str | None, path_base: str | None = None) -> str:
    """'' unless ``command`` runs ``git worktree add`` OUTSIDE the root."""
    base = path_base or workspace_root
    for toks in _with_cd(command):
        cwd, words = toks
        sub = git_subcommand(words)
        if sub is None or sub[0] != "worktree":
            continue
        target = _add_target(sub[2])
        if target is None:
            continue
        here = base
        if cwd is not None:
            here = cwd if os.path.isabs(cwd) else os.path.join(base or "", cwd)
        globals_ = sub[1]
        for j, g in enumerate(globals_):
            if g == "-C" and j + 1 < len(globals_):
                here = os.path.join(here or "", globals_[j + 1])
        main = main_checkout(workspace_root) if workspace_root else None
        if main is None or not here or not os.path.isabs(here) or _UNPROVABLE.search(target):
            return _outside_reason(target, None)
        full = target if os.path.isabs(target) else os.path.join(here, target)
        resolved = os.path.normcase(os.path.realpath(full))
        root = os.path.normcase(os.path.realpath(str(worktree_root(main))))
        if resolved == root or not resolved.startswith(root + os.sep):
            return _outside_reason(target, str(worktree_root(main)))
    return ""


def _with_cd(command: str) -> list[tuple[str | None, list[str]]]:
    """Segments with the directory a preceding ``cd`` moved to (best effort)."""
    out: list[tuple[str | None, list[str]]] = []
    cwd: str | None = None
    for toks in shell_segments(command):
        if toks[0] == "cd" and len(toks) == 2:
            cwd = toks[1] if cwd is None or os.path.isabs(toks[1]) else os.path.join(cwd, toks[1])
            continue
        out.append((cwd, toks))
    return out


def _outside_reason(target: str, root: str | None) -> str:
    where = f"under {root}" if root else "under the project's .claude/worktrees/"
    return (
        f"`git worktree add {target}` is refused: agent worktrees live ONLY {where} "
        "(one root, leased, swept once merged). Use ai_git(op='worktree_add', "
        "branch='<name>', create=True) -- it creates "
        ".claude/worktrees/<slug> from origin/main and records the lease."
    )
