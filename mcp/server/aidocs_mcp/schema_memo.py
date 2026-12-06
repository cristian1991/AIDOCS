"""Per-process schema-ensure memo, validated by an incarnation proof (#1314).

Several stores skip their idempotent DDL when this process already ensured
the schema of the db file at a path. The claim must never outlive the file:
a db deleted and recreated at the same path is a new database with no tables.

(st_dev, st_ino) cannot tell the two apart, because Linux reuses the inode of
a deleted file for the next file created, and every other stat field changes
on ordinary writes. So a SchemaMemo is a named view over the incarnation memo
in ``_sqlite_connect``: ``mark`` writes a fresh proof row INSIDE the file the
caller's connection ensured, and ``is_current`` is a hit only when the file at
the path still holds that row. A recreated file has no such row and misses.

A positive proof is never cached: every hit re-reads the row. Outside a
request pool that is one read-only open and one SELECT; inside one it is a
SELECT on the pooled read-only handle. A miss costs one redundant
``CREATE ... IF NOT EXISTS``.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

from ._sqlite_connect import forget_schema_marker, mark_schema_ensured, schema_already_ensured


class SchemaMemo:
    """'This process ensured ``name``'s schema in the db file at this path.'

    Each instance owns one marker in the shared incarnation memo, so two
    stores sharing a db file keep independent claims.
    """

    def __init__(self, name: str) -> None:
        self._marker = f"schema_memo:{name}"

    def is_current(self, db_path: Path) -> bool:
        """True only when the file at ``db_path`` holds this memo's proof row."""
        return schema_already_ensured(db_path, self._marker)

    def mark(self, db_path: Path, *, conn: sqlite3.Connection) -> None:
        """Record the claim through ``conn``, the connection that ran the schema.

        Call after the schema committed and before ``conn`` closes. Nothing is
        recorded while ``conn`` is inside a transaction or when the file is gone.
        """
        mark_schema_ensured(db_path, self._marker, conn=conn)

    def clear(self) -> None:
        """Drop every claim of this memo (tests that swap db paths)."""
        forget_schema_marker(self._marker)

    # Set-compatible surface: tests drive the memo through `key in`, `discard`.
    def __contains__(self, key: object) -> bool:
        return self.is_current(Path(str(key)))

    def discard(self, key: object) -> None:
        forget_schema_marker(self._marker, Path(str(key)))
