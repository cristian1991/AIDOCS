"""Escalation store — Layer 9 C-2 approval workflow for denied
user-intent gates.

When a user tries to unlock a gate they don't have permission for
(e.g. dev says "allow psql" but lacks `security.allow_raw_shell`), the
system creates an EscalationRequest row with status='pending' and
tells the user "awaiting approval in dashboard".

A higher-role admin with `rbac.approve_escalations` sees the
pending request in the dashboard, reviews context (task, session,
plan, requested gate), clicks approve/deny. The store records the
decision; claude_hook picks it up on the next poll and either
issues the gate grant (sticky or per-turn) or relays the denial.

Fallback: operators can also approve via password-in-chat
(claude_hook scrubs the plaintext). Same status transitions, same
audit trail.
"""

from __future__ import annotations

import json
import secrets
import sqlite3

from ._sqlite_connect import Durability as _Durability
from ._sqlite_connect import connect as _canonical_connect
from ._sqlite_connect import mark_schema_ensured as _mark_schema_ensured
from ._sqlite_connect import schema_already_ensured as _schema_already_ensured
from contextlib import closing
import time
from dataclasses import dataclass, field
from datetime import UTC
from pathlib import Path
from typing import Any

STATUS_PENDING = "pending"
STATUS_APPROVED = "approved"
STATUS_DENIED = "denied"
STATUS_EXPIRED = "expired"
STATUS_CONSUMED = "consumed"
# System rollback (not an operator decision): a request created during a
# freeze mint that could not be completed (e.g. set_freeze failed). A
# cancelled request is neutralized — never pending (won't list/approve),
# never approved (can't be consumed). Distinct from 'denied' so audit can
# tell an operator denial from a system compensation.
STATUS_CANCELLED = "cancelled"

VALID_STATUSES: frozenset[str] = frozenset(
    {
        STATUS_PENDING,
        STATUS_APPROVED,
        STATUS_DENIED,
        STATUS_EXPIRED,
        STATUS_CONSUMED,
        STATUS_CANCELLED,
    },
)


DEFAULT_TTL_SECONDS = 15 * 60  # 15 minutes — long enough for async approval

# E79: an APPROVED request is a one-shot the hook
# consumes on the requester's next event. It must not outlive the window the
# request itself was given to be decided in, so an approval that is not
# consumed within DEFAULT_TTL_SECONDS of its decided_at expires: poll and
# consume ignore it and list_pending sweeps it to 'expired'. (The minted grant
# in rbac_escalation_grants keeps its own, shorter, ttl_seconds=300 default.)
APPROVED_TTL_SECONDS = DEFAULT_TTL_SECONDS


@dataclass(frozen=True)
class EscalationRequest:
    request_id: str
    requester_user_id: str | None
    requester_label: str
    session_id: str | None
    task_id: str | None
    plan_path: str | None
    gate_permission: str
    gate_phrase: str
    sticky: bool
    status: str
    approver_user_id: str | None
    approver_label: str | None
    reason: str
    created_at: str
    decided_at: str | None
    expires_at: str
    extra: dict[str, Any] = field(default_factory=dict)
    machine_id: str = ""
    command_snippet: str | None = None


@dataclass(frozen=True)
class EscalationGrant:
    grant_id: str
    request_id: str
    user_id: str
    machine_id: str
    session_id: str
    permission_name: str
    command_hash: str | None
    approved_by_user_id: str
    approved_at: str
    expires_at: str
    max_uses: int
    uses_consumed: int
    # SEC-003 binding fields (2026-04-23). Empty-string defaults for
    # TEXT columns keep legacy rows matchable via the non-binding
    # paths (permission + command_hash).
    tool_name: str = ""
    path: str = ""
    task_id: str = ""
    scope: str = "once"
    expires_turn: int | None = None

    @property
    def remaining_uses(self) -> int:
        return max(0, self.max_uses - self.uses_consumed)

    def is_live(self, now_iso: str) -> bool:
        """Grant is live iff TTL not expired AND uses remain."""
        return self.expires_at > now_iso and self.remaining_uses > 0


class EscalationStore:
    """Per-project pending-approval sqlite store."""

    def db_path(self, project_root: Path) -> Path:
        return project_root / ".MEMORY" / ".index" / "aidocs_identity.sqlite3"

    def _read_conn(self, project_root: Path):
        """Open the store READ-ONLY, or None when it does not exist (#553).

        Read methods used to call init_db(), which mkdirs and CREATES the
        database — so merely LOOKING something up materialised a store. The admin
        path scans EVERY registered project to find an id's owner
        (cli._resolve_admin_root), so one lookup littered every project plus
        whatever cwd the fallback resolved to, and the doctor then reports that
        debris as `half_init`. A read answers "what is there", and "nothing is
        there" is a valid answer — only an explicit write may create.

        Returns None for an absent file AND for a present-but-tableless file (an
        interrupted creation, or another store's file at that path): empty, and
        deliberately NOT repaired on a read path.
        """
        path = self.db_path(project_root)
        if not path.is_file():
            return None
        try:
            # read_only=True is the canonical connect's `file:...?mode=ro`
            # (#755, 2026-08-18). It also sets row_factory=sqlite3.Row and
            # applies the pragmas a reader CAN take -- synchronous,
            # busy_timeout, foreign_keys -- which this call site had none of.
            conn = _canonical_connect(path, read_only=True)
            if conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' LIMIT 1"
            ).fetchone() is None:
                conn.close()
                return None
        except sqlite3.Error:
            return None
        return conn

    def init_db(self, project_root: Path) -> None:
        path = self.db_path(project_root)
        # ONE schema creation per process per file (#756) -- this ran on every
        # hook event. The memo re-verifies the file exists, so a deleted DB is
        # rebuilt rather than assumed.
        if _schema_already_ensured(path, "escalation"):
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        # #746: aidocs_identity.sqlite3 is SHARED by five stores, so whichever
        # one gets there first CREATES the file -- and the journal mode it
        # creates it with is the one every later connection inherits, because
        # journal_mode is persisted in the FILE HEADER. Establishing WAL only in
        # whichever store "happened to be first" is establishing it by luck, so
        # EVERY creator routes through the one canonical connect (#755). On the
        # default rollback journal a writer locks the WHOLE file and any reader
        # gets SQLITE_BUSY -- the "database is locked" of #746.
        with _canonical_connect(path, durability=_Durability.RUNTIME) as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS rbac_escalations (
                    request_id TEXT PRIMARY KEY,
                    requester_user_id TEXT,
                    requester_label TEXT NOT NULL,
                    session_id TEXT,
                    task_id TEXT,
                    plan_path TEXT,
                    gate_permission TEXT NOT NULL,
                    gate_phrase TEXT NOT NULL,
                    sticky INTEGER NOT NULL DEFAULT 0,
                    status TEXT NOT NULL,
                    approver_user_id TEXT,
                    approver_label TEXT,
                    reason TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    decided_at TEXT,
                    expires_at TEXT NOT NULL,
                    extra_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE INDEX IF NOT EXISTS idx_rbac_escalations_status
                    ON rbac_escalations(status);
                CREATE INDEX IF NOT EXISTS idx_rbac_escalations_session
                    ON rbac_escalations(session_id);

                -- Corpo escalation grants (2026-04-22). When an admin
                -- approves an escalation, we create a distinct grant
                -- row scoped to (user, machine, session, permission)
                -- with its own TTL + max_uses. The gate checks this
                -- table BEFORE bubbling another request — see
                -- escalation_hook.find_live_grant. Separates "approval
                -- decided" (rbac_escalations row flips to approved)
                -- from "grant is live and consumable" (this table).
                CREATE TABLE IF NOT EXISTS rbac_escalation_grants (
                    grant_id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    machine_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    permission_name TEXT NOT NULL,
                    command_hash TEXT,
                    approved_by_user_id TEXT NOT NULL,
                    approved_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    max_uses INTEGER NOT NULL DEFAULT 1,
                    uses_consumed INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_rbac_grants_lookup
                    ON rbac_escalation_grants(
                        user_id, machine_id, session_id, permission_name
                    );
                CREATE INDEX IF NOT EXISTS idx_rbac_grants_request
                    ON rbac_escalation_grants(request_id);

                -- One informational notice (a freeze, a branch to push) per
                -- subagent, parent, digest and time window, across every
                -- process.
                CREATE TABLE IF NOT EXISTS subagent_notices (
                    child TEXT NOT NULL,
                    parent TEXT NOT NULL,
                    digest TEXT NOT NULL,
                    time_window INTEGER NOT NULL,
                    claimed_at TEXT NOT NULL,
                    UNIQUE (child, parent, digest, time_window)
                );
            """)
            # Additive columns on rbac_escalations for machine_id +
            # command_snippet. ADD COLUMN IF NOT EXISTS isn't on
            # sqlite < 3.35; standard try/pass pattern.
            for ddl in (
                "ALTER TABLE rbac_escalations ADD COLUMN machine_id TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE rbac_escalations ADD COLUMN command_snippet TEXT",
                # SEC-003 (2026-04-23): per-grant binding fields so
                # approvals bind to (capability, tool, path, task_id,
                # fingerprint) and consumption only happens when the
                # attempted action matches. scope values: once | task |
                # session. default 'once'. expires_turn is nullable —
                # when set, the matcher also checks the session turn
                # counter for additional bounding.
                "ALTER TABLE rbac_escalation_grants ADD COLUMN tool_name TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE rbac_escalation_grants ADD COLUMN path TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE rbac_escalation_grants ADD COLUMN task_id TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE rbac_escalation_grants ADD COLUMN scope TEXT NOT NULL DEFAULT 'once'",
                "ALTER TABLE rbac_escalation_grants ADD COLUMN expires_turn INTEGER",
            ):
                try:
                    conn.execute(ddl)
                except sqlite3.OperationalError:
                    pass
            conn.commit()
            _mark_schema_ensured(path, "escalation", conn=conn)

    def create_request(
        self,
        project_root: Path,
        *,
        requester_label: str,
        gate_permission: str,
        gate_phrase: str,
        requester_user_id: str | None = None,
        session_id: str | None = None,
        task_id: str | None = None,
        plan_path: str | None = None,
        sticky: bool = False,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        extra: dict[str, Any] | None = None,
        machine_id: str = "",
        command_snippet: str | None = None,
    ) -> EscalationRequest:
        self.init_db(project_root)
        request_id = "esc_" + secrets.token_hex(8)
        now = time.time()
        created = _iso(now)
        expires = _iso(now + max(60, int(ttl_seconds)))
        extra_json = json.dumps(extra or {}, sort_keys=True)
        # Truncate command_snippet for readable dashboard rows; full
        # command lives in the audit event payload if needed.
        snippet = str(command_snippet) if command_snippet else None
        if snippet is not None and len(snippet) > 200:
            snippet = snippet[:197] + "..."
        with _canonical_connect(self.db_path(project_root), row_factory=False) as conn:
            conn.execute(
                "INSERT INTO rbac_escalations "
                "(request_id, requester_user_id, requester_label, "
                "session_id, task_id, plan_path, gate_permission, "
                "gate_phrase, sticky, status, reason, created_at, "
                "expires_at, extra_json, machine_id, command_snippet) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?)",
                (
                    request_id,
                    requester_user_id,
                    requester_label,
                    session_id,
                    task_id,
                    plan_path,
                    gate_permission,
                    gate_phrase,
                    1 if sticky else 0,
                    STATUS_PENDING,
                    created,
                    expires,
                    extra_json,
                    str(machine_id or ""),
                    snippet,
                ),
            )
            conn.commit()
        return EscalationRequest(
            request_id=request_id,
            requester_user_id=requester_user_id,
            requester_label=requester_label,
            session_id=session_id,
            task_id=task_id,
            plan_path=plan_path,
            gate_permission=gate_permission,
            gate_phrase=gate_phrase,
            sticky=sticky,
            status=STATUS_PENDING,
            approver_user_id=None,
            approver_label=None,
            reason="",
            created_at=created,
            decided_at=None,
            expires_at=expires,
            extra=extra or {},
            machine_id=str(machine_id or ""),
            command_snippet=snippet,
        )

    def get(
        self,
        project_root: Path,
        request_id: str,
    ) -> EscalationRequest | None:
        conn = self._read_conn(project_root)  # READ-ONLY: never creates (#553)
        if conn is None:
            return None
        with closing(conn):
            row = conn.execute(
                "SELECT * FROM rbac_escalations WHERE request_id = ?",
                (request_id,),
            ).fetchone()
        if row is None:
            return None
        return _row_to_request(row)

    def list_pending(
        self,
        project_root: Path,
        session_id: str | None = None,
    ) -> list[EscalationRequest]:
        """Operators see these in the dashboard. Expired rows are
        swept to status='expired' on every list call so stale
        requests don't linger.
        """
        self.init_db(project_root)
        now_iso = _iso_now()
        with _canonical_connect(self.db_path(project_root), row_factory=False) as conn:
            conn.execute(
                "UPDATE rbac_escalations SET status = ? WHERE status = ? AND expires_at <= ?",
                (STATUS_EXPIRED, STATUS_PENDING, now_iso),
            )
            # E79: an approval nobody consumed inside its window expires too.
            conn.execute(
                "UPDATE rbac_escalations SET status = ? "
                "WHERE status = ? AND COALESCE(decided_at, '') <= ?",
                (STATUS_EXPIRED, STATUS_APPROVED, _approved_cutoff_iso()),
            )
            conn.commit()
            conn.row_factory = sqlite3.Row
            if session_id is None:
                rows = conn.execute(
                    "SELECT * FROM rbac_escalations WHERE status = ? ORDER BY created_at ASC",
                    (STATUS_PENDING,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM rbac_escalations "
                    "WHERE status = ? AND session_id = ? "
                    "ORDER BY created_at ASC",
                    (STATUS_PENDING, session_id),
                ).fetchall()
        return [_row_to_request(r) for r in rows]

    def decide(
        self,
        project_root: Path,
        request_id: str,
        *,
        approve: bool,
        approver_user_id: str | None,
        approver_label: str,
        reason: str = "",
    ) -> EscalationRequest | None:
        """Set approve/deny. Refuses if the row isn't pending (double-
        decide safety). Returns the updated row, or None if unknown.

        E79: an APPROVE must also be inside the request's TTL. An approve of a
        pending row past ``expires_at`` returns None AND flips the row to
        'expired', so callers can tell it apart from "already decided" via
        get(). A DENY of an expired row is still accepted: it only ever
        closes a request, never opens one.
        """
        self.init_db(project_root)
        now_iso = _iso_now()
        new_status = STATUS_APPROVED if approve else STATUS_DENIED
        params: tuple[Any, ...] = (
            new_status,
            approver_user_id,
            approver_label,
            reason,
            now_iso,
            request_id,
            STATUS_PENDING,
        )
        expiry_clause = ""
        if approve:
            expiry_clause = " AND expires_at > ?"
            params = (*params, now_iso)
        with _canonical_connect(self.db_path(project_root), row_factory=False) as conn:
            cur = conn.execute(
                "UPDATE rbac_escalations SET status = ?, "
                "approver_user_id = ?, approver_label = ?, "
                "reason = ?, decided_at = ? "
                "WHERE request_id = ? AND status = ?" + expiry_clause,
                params,
            )
            if approve and cur.rowcount == 0:
                conn.execute(
                    "UPDATE rbac_escalations SET status = ? "
                    "WHERE request_id = ? AND status = ? AND expires_at <= ?",
                    (STATUS_EXPIRED, request_id, STATUS_PENDING, now_iso),
                )
            conn.commit()
            if cur.rowcount == 0:
                return None
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT * FROM rbac_escalations WHERE request_id = ?",
                (request_id,),
            ).fetchone()
        return _row_to_request(row) if row else None

    def cancel_request(
        self,
        project_root: Path,
        request_id: str,
        *,
        reason: str = "",
    ) -> bool:
        """System rollback of a PENDING request (compensation, not an
        operator decision). PENDING → cancelled; no-op on any other status.
        Returns True if a row was cancelled.

        Used when a freeze mint creates the escalation request but cannot
        complete (set_freeze fails), so no orphan pending request survives
        to be approved into a grant for an action that never had a freeze.
        """
        self.init_db(project_root)
        now_iso = _iso_now()
        with _canonical_connect(self.db_path(project_root), row_factory=False) as conn:
            cur = conn.execute(
                "UPDATE rbac_escalations SET status = ?, "
                "approver_label = ?, reason = ?, "
                "decided_at = ? WHERE request_id = ? AND status = ?",
                (
                    STATUS_CANCELLED,
                    "system:freeze_mint_rollback",
                    reason or "system rollback",
                    now_iso,
                    request_id,
                    STATUS_PENDING,
                ),
            )
            conn.commit()
            return cur.rowcount > 0

    def consume(
        self,
        project_root: Path,
        request_id: str,
    ) -> EscalationRequest | None:
        """Flip approved → consumed after claude_hook issues the grant.
        Prevents replay: a single approval unlocks exactly one gate
        event, unless sticky=true.
        """
        self.init_db(project_root)
        now_iso = _iso_now()
        with _canonical_connect(self.db_path(project_root), row_factory=False) as conn:
            cur = conn.execute(
                # E79: an approval past its window is not consumable.
                "UPDATE rbac_escalations SET status = ?, decided_at = ? "
                "WHERE request_id = ? AND status = ? "
                "AND COALESCE(decided_at, '') > ?",
                (
                    STATUS_CONSUMED,
                    now_iso,
                    request_id,
                    STATUS_APPROVED,
                    _approved_cutoff_iso(),
                ),
            )
            conn.commit()
            if cur.rowcount == 0:
                return None
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT * FROM rbac_escalations WHERE request_id = ?",
                (request_id,),
            ).fetchone()
        return _row_to_request(row) if row else None

    def poll_approved_for_session(
        self,
        project_root: Path,
        session_id: str,
    ) -> list[EscalationRequest]:
        """Hook-side: which approvals are ready to consume for this
        session right now?
        """
        conn = self._read_conn(project_root)  # READ-ONLY: never creates (#553)
        if conn is None:
            return []
        with closing(conn):
            rows = conn.execute(
                "SELECT * FROM rbac_escalations "
                "WHERE status = ? AND session_id = ? "
                # E79: only approvals still inside their window.
                "AND COALESCE(decided_at, '') > ? "
                "ORDER BY decided_at ASC",
                (STATUS_APPROVED, session_id, _approved_cutoff_iso()),
            ).fetchall()
        return [_row_to_request(r) for r in rows]

    # ── Scoped single-use grants (2026-04-22) ──────────────────────────

    def create_grant(
        self,
        project_root: Path,
        *,
        request_id: str,
        user_id: str,
        machine_id: str,
        session_id: str,
        permission_name: str,
        approved_by_user_id: str,
        ttl_seconds: int = 300,
        max_uses: int = 1,
        command_hash: str | None = None,
        # SEC-003 binding fields (2026-04-23). Back-compat: all default
        # to their schema defaults, so existing callers don't need
        # to change. operation_fingerprint is an alias for
        # command_hash — spec calls it operation_fingerprint, code
        # calls it command_hash; accept either name.
        tool_name: str = "",
        path: str = "",
        task_id: str = "",
        scope: str = "once",
        expires_turn: int | None = None,
        operation_fingerprint: str | None = None,
    ) -> str:
        """Create a scoped grant row when an admin approves an
        escalation. Grant is bound to the exact (user, machine,
        session, permission) tuple that requested it; nothing else
        can satisfy the gate with this grant.

        SEC-003 (2026-04-23): session-scope grants must be bounded —
        either expires_at (via ttl_seconds) OR expires_turn MUST be
        set. The matcher refuses to honor an unbounded session
        approval, so accepting one at creation would be a no-op
        footgun. Rejected with ValueError.

        Returns the full EscalationGrant object (back-compat shape).
        Tests that just want the id can read `.grant_id`.
        """
        # operation_fingerprint is the spec name; command_hash is the
        # legacy column name. Prefer the explicit parameter.
        if operation_fingerprint is not None:
            command_hash = operation_fingerprint
        scope = (scope or "once").strip().lower()
        if scope not in ("once", "task", "session"):
            scope = "once"
        if scope == "session":
            # Must be bounded. ttl_seconds is >0 by default so
            # expires_at is always set; expires_turn is optional but
            # counts as bounding too. We reject only the explicit
            # "unbounded session" case where caller passed ttl_seconds=0.
            if int(ttl_seconds) <= 0 and expires_turn is None:
                raise ValueError(
                    "session-scope escalation grant must have "
                    "expires_at (via ttl_seconds>0) or expires_turn",
                )
        self.init_db(project_root)
        grant_id = "grant_" + secrets.token_hex(8)
        now = time.time()
        approved = _iso(now)
        expires = _iso(now + max(60, int(ttl_seconds)))
        with _canonical_connect(self.db_path(project_root), row_factory=False) as conn:
            conn.execute(
                "INSERT INTO rbac_escalation_grants "
                "(grant_id, request_id, user_id, machine_id, "
                "session_id, permission_name, command_hash, "
                "approved_by_user_id, approved_at, expires_at, "
                "max_uses, uses_consumed, tool_name, path, task_id, "
                "scope, expires_turn) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, "
                "?, ?, ?, ?, ?)",
                (
                    grant_id,
                    request_id,
                    user_id,
                    machine_id,
                    session_id,
                    permission_name,
                    command_hash,
                    approved_by_user_id,
                    approved,
                    expires,
                    max(1, int(max_uses)),
                    tool_name,
                    path,
                    task_id,
                    scope,
                    expires_turn,
                ),
            )
            conn.commit()
        return EscalationGrant(
            grant_id=grant_id,
            request_id=request_id,
            user_id=user_id,
            machine_id=machine_id,
            session_id=session_id,
            permission_name=permission_name,
            command_hash=command_hash,
            approved_by_user_id=approved_by_user_id,
            approved_at=approved,
            expires_at=expires,
            max_uses=max(1, int(max_uses)),
            uses_consumed=0,
            tool_name=tool_name,
            path=path,
            task_id=task_id,
            scope=scope,
            expires_turn=expires_turn,
        )

    def find_grant_by_id(
        self,
        project_root: Path,
        grant_id: str,
    ) -> EscalationGrant | None:
        """SEC-003 helper — return a grant by its id, regardless of
        live/consumed status. Useful for audit + test verification.
        """
        conn = self._read_conn(project_root)  # READ-ONLY: never creates (#553)
        if conn is None:
            return None
        with closing(conn):
            row = conn.execute(
                "SELECT * FROM rbac_escalation_grants WHERE grant_id = ?",
                (grant_id,),
            ).fetchone()
        return _row_to_grant(row) if row else None

    def find_live_grant(
        self,
        project_root: Path,
        *,
        user_id: str,
        machine_id: str,
        session_id: str,
        permission_name: str,
        command_hash: str | None = None,
        tool_name: str | None = None,
    ) -> EscalationGrant | None:
        """Return the newest live grant matching the scope tuple, or
        None. A 'live' grant has uses_consumed < max_uses AND
        expires_at > now. When command_hash is provided on the grant,
        the caller's command_hash must match exactly; permission-only
        grants (command_hash IS NULL) accept any command for that
        permission.

        When ``tool_name`` is provided, the grant's stored tool_name must
        also match exactly (caller is responsible for normalizing both
        sides). This enforces strict surface binding — e.g. an ai_run
        approval cannot be consumed by raw Bash. When None, tool identity
        is not checked (back-compat for permission-scoped callers).
        """
        self.init_db(project_root)
        now_iso = _iso_now()
        with _canonical_connect(self.db_path(project_root), row_factory=False) as conn:
            # _row_to_grant reads columns BY NAME, so this MUST stay a Row
            # factory. The #553 read-only sweep stripped row_factory from every
            # method it converted to _read_conn (which sets it internally) —
            # but this method was never converted, so it lost the line with
            # nothing replacing it and started handing plain tuples to
            # _row_to_grant ("TypeError: tuple indices must be integers").
            # Every live-grant lookup died, which silently disabled
            # operator-approval LIFT: an approved retry could not find its
            # grant and fell through to heuristic_judge to be re-blocked.
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM rbac_escalation_grants "
                "WHERE user_id = ? AND machine_id = ? "
                "AND session_id = ? AND permission_name = ? "
                "AND expires_at > ? AND uses_consumed < max_uses "
                "ORDER BY approved_at DESC",
                (
                    user_id,
                    machine_id,
                    session_id,
                    permission_name,
                    now_iso,
                ),
            ).fetchall()
        for r in rows:
            g = _row_to_grant(r)
            # Strict command match only when grant specifies one.
            if g.command_hash and command_hash != g.command_hash:
                continue
            # Strict surface match only when the caller requests it.
            if tool_name is not None and (g.tool_name or "") != tool_name:
                continue
            return g
        return None

    def consume_grant(
        self,
        project_root: Path,
        grant_id: str,
    ) -> EscalationGrant | None:
        """Increment uses_consumed. Returns the updated grant or None
        if not found. Callers check is_live BEFORE consume; this
        method does not re-check to avoid a TOCTOU race, but the
        UPDATE's WHERE uses_consumed < max_uses guard ensures we
        never over-consume.
        """
        self.init_db(project_root)
        with _canonical_connect(self.db_path(project_root), row_factory=False) as conn:
            cur = conn.execute(
                "UPDATE rbac_escalation_grants "
                "SET uses_consumed = uses_consumed + 1 "
                "WHERE grant_id = ? AND uses_consumed < max_uses",
                (grant_id,),
            )
            conn.commit()
            if cur.rowcount == 0:
                return None
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT * FROM rbac_escalation_grants WHERE grant_id = ?",
                (grant_id,),
            ).fetchone()
        return _row_to_grant(row) if row else None

    def list_grants_for_request(
        self,
        project_root: Path,
        request_id: str,
    ) -> list[EscalationGrant]:
        """Audit helper — all grants (live + expired + consumed) that
        were minted from a given request.
        """
        conn = self._read_conn(project_root)  # READ-ONLY: never creates (#553)
        if conn is None:
            return []
        with closing(conn):
            rows = conn.execute(
                "SELECT * FROM rbac_escalation_grants "
                "WHERE request_id = ? ORDER BY approved_at ASC",
                (request_id,),
            ).fetchall()
        return [_row_to_grant(r) for r in rows]

    # ── #1313 B helpers (subagent_capability) ──────────────────────────

    def merge_extra(
        self,
        project_root: Path,
        request_id: str,
        updates: dict[str, Any],
    ) -> bool:
        """Merge keys into a PENDING request's extra (e.g. the id of the
        message that announced it). A decided row is never rewritten."""
        self.init_db(project_root)
        with _canonical_connect(self.db_path(project_root), row_factory=False) as conn:
            row = conn.execute(
                "SELECT extra_json FROM rbac_escalations WHERE request_id = ? AND status = ?",
                (request_id, STATUS_PENDING),
            ).fetchone()
            if row is None:
                return False
            merged = {**json.loads(row[0] or "{}"), **dict(updates)}
            cur = conn.execute(
                "UPDATE rbac_escalations SET extra_json = ? WHERE request_id = ? AND status = ?",
                (json.dumps(merged, sort_keys=True), request_id, STATUS_PENDING),
            )
            conn.commit()
            return cur.rowcount > 0

    def count_requests_since(
        self,
        project_root: Path,
        *,
        requester_label: str,
        gate_permission: str,
        since_epoch: float,
    ) -> int:
        """How many requests this requester filed for this permission since
        ``since_epoch`` (any status) -- the per-requester rate limit."""
        conn = self._read_conn(project_root)  # READ-ONLY: never creates (#553)
        if conn is None:
            return 0
        with closing(conn):
            row = conn.execute(
                "SELECT COUNT(*) FROM rbac_escalations WHERE requester_label = ? "
                "AND gate_permission = ? AND created_at >= ?",
                (requester_label, gate_permission, _iso(since_epoch)),
            ).fetchone()
        return int(row[0] or 0) if row else 0

    def consume_grant_live(self, project_root: Path, grant_id: str) -> EscalationGrant | None:
        """Spend ONE use of a grant in ONE conditional statement: a use is left
        AND the grant is unexpired AT THIS INSTANT AND it is unrevoked
        (revocation exhausts the uses, so the same condition covers it). The
        write lock is taken FIRST (``BEGIN IMMEDIATE``) and the clock is read
        only once it is held, so a spend that waited on another writer is
        judged at the moment it writes, never at the moment it started
        waiting. An expiry or revocation landing between lookup and spend
        makes this a no-op that returns None."""
        self.init_db(project_root)
        with _canonical_connect(self.db_path(project_root), row_factory=False) as conn:
            if conn.in_transaction:
                conn.commit()
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute(
                    "UPDATE rbac_escalation_grants SET uses_consumed = uses_consumed + 1 "
                    "WHERE grant_id = ? AND uses_consumed < max_uses AND expires_at > ?",
                    (grant_id, _iso_now()),
                )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
            if cur.rowcount == 0:
                return None
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT * FROM rbac_escalation_grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
        return _row_to_grant(row) if row else None

    def revoke_grants_for_request(self, project_root: Path, request_id: str) -> int:
        """Exhaust every still-spendable grant minted from ``request_id``."""
        self.init_db(project_root)
        with _canonical_connect(self.db_path(project_root), row_factory=False) as conn:
            cur = conn.execute(
                "UPDATE rbac_escalation_grants SET uses_consumed = max_uses "
                "WHERE request_id = ? AND uses_consumed < max_uses",
                (request_id,),
            )
            conn.commit()
            return int(cur.rowcount or 0)

    def claim_notice(self, project_root: Path, *, child: str, parent: str, digest: str,
                     window: int) -> bool:
        """Claim the one informational notice for (child, parent, digest,
        window). True for exactly one caller across every process and
        connection: the key is UNIQUE in the store and the claim is one
        INSERT OR IGNORE. At-most-once: a process that dies between claim and
        send loses that notice; nothing is ever sent twice."""
        self.init_db(project_root)
        with _canonical_connect(self.db_path(project_root), row_factory=False) as conn:
            cur = conn.execute(
                "INSERT OR IGNORE INTO subagent_notices (child, parent, digest, time_window, claimed_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (str(child), str(parent), str(digest), int(window), _iso_now()),
            )
            conn.commit()
            return cur.rowcount == 1

    def release_notice(self, project_root: Path, *, child: str, parent: str, digest: str,
                       window: int) -> None:
        """Give a claim back (the notice was not delivered)."""
        self.init_db(project_root)
        with _canonical_connect(self.db_path(project_root), row_factory=False) as conn:
            conn.execute(
                "DELETE FROM subagent_notices "
                "WHERE child = ? AND parent = ? AND digest = ? AND time_window = ?",
                (str(child), str(parent), str(digest), int(window)),
            )
            conn.commit()

    def snapshot_prompt_submit_state(
        self,
        project_root: Path,
        *,
        session_id: str,
        request_ids: tuple[str, ...] = (),
    ) -> dict[str, object]:
        """Capture request/grant rows this prompt can mutate; errors propagate."""
        from .prompt_submit_store_snapshot import capture_scoped_rows

        self.init_db(project_root)
        ids = tuple(dict.fromkeys(item for item in request_ids if item))
        suffix = (
            " OR request_id IN (" + ", ".join("?" for _ in ids) + ")"
            if ids
            else ""
        )
        params = (session_id, *ids)
        scopes = {
            "rbac_escalations": (
                "session_id = ?" + suffix,
                params,
            ),
            "rbac_escalation_grants": (
                "session_id = ?" + suffix,
                params,
            ),
        }
        with _canonical_connect(self.db_path(project_root), row_factory=False) as conn:
            return capture_scoped_rows(conn, scopes)

    def restore_prompt_submit_state(
        self,
        project_root: Path,
        snapshot: dict[str, object],
        *,
        session_id: str,
        request_ids: tuple[str, ...] = (),
    ) -> None:
        from .prompt_submit_store_snapshot import restore_scoped_rows

        self.init_db(project_root)
        ids = tuple(dict.fromkeys(item for item in request_ids if item))
        suffix = (
            " OR request_id IN (" + ", ".join("?" for _ in ids) + ")"
            if ids
            else ""
        )
        params = (session_id, *ids)
        scopes = {
            "rbac_escalations": ("session_id = ?" + suffix, params),
            "rbac_escalation_grants": ("session_id = ?" + suffix, params),
        }
        # BORROWED HANDLE (#756). restore_scoped_rows opens `with conn:` on the
        # handle it is GIVEN -- a TRANSACTION on someone else's connection, not
        # ownership. A ClosingConnection would close there, yanking the handle
        # out from under this method mid-restore; the prompt-submit fail-open
        # then turns the error into None, degrading a REFUSAL into "carry on"
        # (caught once by tests/security/test_prompt_mutation_plan.py). So this
        # method OWNS the handle explicitly: mark it borrowed so every nested
        # `with conn:` commits without closing, and close it in `finally`.
        conn = _canonical_connect(self.db_path(project_root), row_factory=False)
        conn._aidocs_borrowed = True  # noqa: SLF001 -- our own subclass
        try:
            with conn:
                restore_scoped_rows(conn, scopes, snapshot)
        finally:
            conn.close()


def _row_to_request(row: sqlite3.Row) -> EscalationRequest:
    keys = row.keys()
    return EscalationRequest(
        request_id=row["request_id"],
        requester_user_id=row["requester_user_id"],
        requester_label=row["requester_label"],
        session_id=row["session_id"],
        task_id=row["task_id"],
        plan_path=row["plan_path"],
        gate_permission=row["gate_permission"],
        gate_phrase=row["gate_phrase"],
        sticky=bool(row["sticky"]),
        status=row["status"],
        approver_user_id=row["approver_user_id"],
        approver_label=row["approver_label"],
        reason=row["reason"] or "",
        created_at=row["created_at"],
        decided_at=row["decided_at"],
        expires_at=row["expires_at"],
        extra=json.loads(row["extra_json"] or "{}"),
        machine_id=(row["machine_id"] if "machine_id" in keys else "") or "",
        command_snippet=(row["command_snippet"] if "command_snippet" in keys else None),
    )


def _row_to_grant(row: sqlite3.Row) -> EscalationGrant:
    # SEC-003 additive fields use getattr-style access so pre-migration
    # rows (without the new columns) don't crash the matcher; sqlite
    # .Row supports key-or-default via `keys()` check.
    def _col(name: str, default):
        try:
            return row[name]
        except (IndexError, KeyError):
            return default

    _expires_turn = _col("expires_turn", None)
    return EscalationGrant(
        grant_id=row["grant_id"],
        request_id=row["request_id"],
        user_id=row["user_id"],
        machine_id=row["machine_id"],
        session_id=row["session_id"],
        permission_name=row["permission_name"],
        command_hash=row["command_hash"],
        approved_by_user_id=row["approved_by_user_id"],
        approved_at=row["approved_at"],
        expires_at=row["expires_at"],
        max_uses=int(row["max_uses"]),
        uses_consumed=int(row["uses_consumed"]),
        tool_name=_col("tool_name", "") or "",
        path=_col("path", "") or "",
        task_id=_col("task_id", "") or "",
        scope=_col("scope", "once") or "once",
        expires_turn=(int(_expires_turn) if _expires_turn is not None else None),
    )


def _iso_now() -> str:
    return _iso(time.time())


def _approved_cutoff_iso() -> str:
    """E79: an APPROVED row decided at or before this instant has expired."""
    return _iso(time.time() - APPROVED_TTL_SECONDS)


def _iso(epoch: float) -> str:
    from datetime import datetime

    return datetime.fromtimestamp(
        epoch,
        tz=UTC,
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
