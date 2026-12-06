"""What a fixed reader the web gate may start must be, exactly.

A name and an argument shape are not an identity. For each fixed reader (ruff,
``node --check``, the Roslyn outliner) this module says WHICH binary or artifact
it must be, and the whole argument vector, character for character. The call
sites build their argv from the same functions, and the spawn seam
(``tenant_command_authority``) refuses anything that differs.

Every function returns '' when the contract holds, else a short reason. Nothing
here starts a process or reads file contents; hashing is the outliner's own.

Public module: it imports no gate file.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

#: PATH as this process started: a request cannot have changed it, and a later
#: mutation by anything in-process does not move what "node" means.
_STARTUP_PATH = os.environ.get("PATH", "")
_NODE_NAMES = frozenset({"node", "node.exe"})
_JS_SUFFIXES = frozenset({".js", ".cjs", ".mjs"})


def _real(path: Any) -> str:
    return os.path.normcase(os.path.realpath(str(path)))


def _only_trusted_may_write(path: Path) -> bool:
    """POSIX: neither the file nor any parent is writable by group or others."""
    if os.name != "posix":
        return True
    try:
        return all(not (p.stat().st_mode & 0o022) for p in (path, *path.parents))
    except OSError:
        return False


def trusted_node(*, web: bool) -> str | None:
    """The node binary a reader may start: absolute, resolved from the PATH this
    process started with, a regular file named node, and (on the web, POSIX) not
    writable by anyone but its owner. A local caller keeps plain resolution."""
    found = shutil.which("node", path=_STARTUP_PATH or None)
    if not found:
        return None
    real = Path(os.path.realpath(found))
    if real.name.lower() not in _NODE_NAMES or not real.is_file():
        return None
    if web and not _only_trusted_may_write(real):
        return None
    return str(real)


def node_contract(argv: list[str]) -> str:
    """Exactly ``[<trusted node>, "--check", <a file this process just made>]``."""
    if len(argv) != 3 or argv[1] != "--check":
        return "node must be started as `node --check <file>` and nothing else"
    trusted = trusted_node(web=True)
    if trusted is None or _real(argv[0]) != _real(trusted):
        return "node is not the gate's own resolved binary"
    target = Path(argv[2])
    scratch = Path(os.path.realpath(tempfile.gettempdir()))
    try:
        inside = target.resolve().parent == scratch
        plain = target.is_file() and not target.is_symlink()
    except OSError:
        return "the file to check cannot be inspected"
    if not (inside and plain and target.suffix.lower() in _JS_SUFFIXES):
        return "the file to check is not a scratch file of this process"
    return ""


def _relative_posix(rel: str) -> bool:
    if not rel or rel.startswith("-") or "\x00" in rel or "\\" in rel:
        return False
    if PurePosixPath(rel).is_absolute() or PureWindowsPath(rel).is_absolute():
        return False
    return ".." not in PurePosixPath(rel).parts


_RUFF_TAIL = ["--force-exclude", "--no-fix", "--no-cache", "--output-format", "json", "-"]


def ruff_contract(argv: list[str], cwd: Any) -> str:
    """Exactly the vector ``ruff_edit_gate._run`` builds, with the gate's own
    ruff, run in an existing directory."""
    from .ruff_edit_gate import ruff_executable

    expected = ruff_executable()
    if expected is None or not argv or _real(argv[0]) != _real(expected):
        return "ruff is not the active interpreter's own console script"
    if len(argv) != 4 + len(_RUFF_TAIL) or argv[1:3] != ["check", "--stdin-filename"]:
        return "ruff must be started as `ruff check --stdin-filename <path> …` exactly"
    if argv[4:] != _RUFF_TAIL:
        return "ruff's options differ from the fixed vector"
    if not _relative_posix(argv[3]):
        return "the file ruff is told about is not a project-relative path"
    if not cwd or not os.path.isdir(str(cwd)):
        return "ruff has no project directory to run in"
    return ""


_DOTNET_TAILS = ([["serve"], ["outline", "-"], ["validate", "-"]])


def dotnet_contract(argv: list[str]) -> str:
    """Exactly ``[<manifest dotnet>, "exec", <verified outliner dll>, mode…]``,
    verified against the sealed manifest NOW (every file of the build hashed)."""
    from .csharp_outliner_artifact import OutlinerUnavailable, resolve_trusted_outliner

    try:
        verified = resolve_trusted_outliner()
    except OutlinerUnavailable:
        return "the Roslyn outliner does not verify against its sealed manifest"
    if len(argv) < 4 or argv[1] != "exec":
        return "the outliner must be started as `dotnet exec <dll> <mode>`"
    if _real(argv[0]) != _real(verified.dotnet) or _real(argv[2]) != _real(verified.dll):
        return "the program or dll is not the verified outliner build"
    if argv[3:] not in _DOTNET_TAILS:
        return "the outliner's mode is not one of serve, outline -, validate -"
    return ""
