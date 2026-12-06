"""The ONE git executable a web-gate git child may be.

A git child the gate starts for a tenant's request is judged against the
checkout it runs in (``tenant_git_confinement``), and that judgement reads
configuration the way a certain range of git releases reads it. So the judge and
the program that then runs must be the same, known git. Naming the program by
basename leaves the choice to whatever the operating system finds first.

Three separate things are decided here, in this order:

1. CUSTODY. The candidate and every directory above it (and above every
   symlink hop on the way) must be controlled by the service or the package
   administrator: only they can write or replace it. Custody is proven BEFORE
   the candidate is executed, because running it is the act that hands it the
   gate's own authority. POSIX: owned by root or the service uid, never group or
   world writable. Windows: the DACL grants write rights only to SYSTEM,
   Administrators, TrustedInstaller or the service account (a drive root's
   "create folders" for every user cannot replace an existing entry and is not
   counted). Anything that cannot be established refuses.
2. DISCOVERY is limited to places a deployment provisions: the server's own
   ``AIDOCS_GIT_EXECUTABLE`` and a short fixed list of install paths. ``PATH``
   is deliberately NOT searched: it names whatever directories the process
   happens to carry, and a custody check on one of them would only prove that
   this particular directory is safe, not that the choice was intended.
3. VERSION is compatibility only, asked of a candidate that already has
   custody, against a range kept as its own setting
   (``AIDOCS_GIT_SUPPORTED_RANGE``, default ``2.43-2.53``). The default is what
   can be shown: Git for Windows 2.53.0 keeps the gap between the words of an
   unquoted value as written, Ubuntu's 2.43 turns each gap character into one
   space (see ``git_config_syntax``); the parser covers both readings.

Once resolved, the file's identity (size, mtime, inode) is held. A change is
NOT repaired by resolving again: the refusal is sticky until ``revalidate()``,
a named trusted call that re-runs custody and the probe. No request path calls
it.

Public module: it imports no gate file.
"""

from __future__ import annotations

import contextvars
import os
import re
import stat
import struct
import tempfile
import threading
from collections.abc import Callable
from typing import NamedTuple

SUPPORTED_FIRST: tuple[int, int] = (2, 43)
SUPPORTED_LAST: tuple[int, int] = (2, 53)

#: The operator's own provisioning, read from the SERVER's environment only.
ENV_OVERRIDE = "AIDOCS_GIT_EXECUTABLE"
#: The compatibility range, ``A.B-C.D``; not custody, not discovery.
ENV_RANGE = "AIDOCS_GIT_SUPPORTED_RANGE"

_STANDARD_LOCATIONS: tuple[str, ...] = (
    "/usr/bin/git",
    "/usr/local/bin/git",
    "/opt/homebrew/bin/git",
    r"C:\Program Files\Git\cmd\git.exe",
    r"C:\Program Files\Git\bin\git.exe",
    r"C:\Program Files (x86)\Git\cmd\git.exe",
)

_VERSION = re.compile(r"git version (\d+)\.(\d+)\.(\d+)")
_RANGE = re.compile(r"(\d+)\.(\d+)-(\d+)\.(\d+)")
_BARE = frozenset({"git", "git.exe"})


class GitIdentityRefused(RuntimeError):
    """No supported, verified git could be named for a gate git child."""


class TrustedGit(NamedTuple):
    path: str
    version_text: str
    version: tuple[int, int, int]
    stamp: tuple[int, ...]


_lock = threading.RLock()
_trusted: TrustedGit | None = None
#: Non-empty after a verified git changed: no request path may clear it.
_refused: str = ""
#: The candidate currently being asked for its version, on this context only.
_probing: contextvars.ContextVar[str | None] = contextvars.ContextVar("_git_probe", default=None)


#: The one place a candidate is canonicalized (a seam, so tests can supply the
#: moment a link's target changes).
_realpath = os.path.realpath


def _norm(path: str) -> str:
    return os.path.normcase(os.path.realpath(path))


# ── the version range (a setting, not custody) ───────────────────────────────


def supported_range() -> tuple[tuple[int, int], tuple[int, int]]:
    """The allowed (first, last) release, from the server environment; an
    unreadable or inverted value falls back to the default, never to wider."""
    match = _RANGE.fullmatch(os.environ.get(ENV_RANGE, "").strip())
    if match:
        first, last = (int(match[1]), int(match[2])), (int(match[3]), int(match[4]))
        if first <= last:
            return first, last
    return SUPPORTED_FIRST, SUPPORTED_LAST


def version_supported(version: tuple[int, int, int]) -> bool:
    first, last = supported_range()
    return first <= (version[0], version[1]) <= last


def _range_text() -> str:
    first, last = supported_range()
    return f"{first[0]}.{first[1]}-{last[0]}.{last[1]}"


# ── custody: POSIX ───────────────────────────────────────────────────────────


def _ancestors(path: str) -> list[str]:
    out: list[str] = []
    here = path
    while True:
        parent = os.path.dirname(here)
        if not parent or parent == here:
            break
        out.append(parent)
        here = parent
    return out


def _posix_entry_refusal(path: str, st: object, service_uid: int, *, want_file: bool) -> str:
    mode = getattr(st, "st_mode", 0)
    if want_file and not stat.S_ISREG(mode):
        return f"{path} is not a regular file"
    if not want_file and not stat.S_ISDIR(mode):
        return f"{path} is not a directory"
    if getattr(st, "st_uid", -1) not in (0, service_uid):
        return f"{path} is owned by neither root nor the service account"
    if mode & (stat.S_IWGRP | stat.S_IWOTH):
        return f"{path} is writable by its group or by others"
    return ""


def _posix_refusal(
    path: str,
    *,
    stat_of: Callable[[str], object],
    real_of: Callable[[str], str],
    service_uid: int,
) -> str:
    """'' when ``path`` and every directory that decides what it names is
    controlled by root or the service uid and not group/world writable.

    Both the path as written and its real location are walked: a symlink may be
    retargeted by whoever can write the directory it sits in, so that directory
    counts as much as the target's.
    """
    try:
        real = real_of(path)
        for ancestor in dict.fromkeys([*_ancestors(path), *_ancestors(real)]):
            why = _posix_entry_refusal(ancestor, stat_of(ancestor), service_uid, want_file=False)
            if why:
                return why
        return _posix_entry_refusal(real, stat_of(real), service_uid, want_file=True)
    except OSError as exc:
        return f"custody of {path} cannot be established ({exc})"


# ── custody: Windows ─────────────────────────────────────────────────────────

_SYSTEM = "S-1-5-18"
_ADMINISTRATORS = "S-1-5-32-544"
_TRUSTED_INSTALLER = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
_WRITE_FILE = 0x2 | 0x4 | 0x10 | 0x100  # write data, append, write EA, write attributes
_REPLACE = 0x40 | 0x10000 | 0x40000 | 0x80000  # delete child, delete, write DAC, write owner
_GENERIC = 0x10000000 | 0x40000000  # generic all, generic write
_INHERIT_ONLY = 0x08


def _acl_refusal(
    owner: str, aces: list[tuple[str, int, int]] | None, service_sid: str, *, is_dir: bool
) -> str:
    """'' when only SYSTEM, Administrators, TrustedInstaller or the service
    account own this object or hold a right to change or replace it.

    ``aces`` are (sid, access mask, ace flags) of the ALLOW entries; None means
    no DACL, which is full access for everyone. For a directory only the rights
    that replace an existing entry count: adding a new entry (a drive root lets
    every user create folders) cannot swap what is already there.
    """
    trusted = {_SYSTEM, _ADMINISTRATORS, _TRUSTED_INSTALLER, service_sid}
    if aces is None:
        return "has no access control list, which grants everyone full access"
    if owner not in trusted:
        return f"is owned by {owner}, not by the service or an administrator"
    danger = _REPLACE | _GENERIC | (0 if is_dir else _WRITE_FILE)
    for sid, mask, flags in aces:
        if flags & _INHERIT_ONLY or sid in trusted:
            continue
        if mask & danger:
            return f"grants {sid} a right to change or replace it (mask {mask:#x})"
    return ""


def _sid_text(sid: bytes) -> str:
    """A binary SID spelled ``S-1-5-32-544`` (revision, 48-bit big-endian
    authority, little-endian sub-authorities)."""
    if len(sid) < 8:
        raise OSError("a SID is truncated")
    count = sid[1]
    if len(sid) < 8 + 4 * count:
        raise OSError("a SID is truncated")
    authority = int.from_bytes(sid[2:8], "big")
    subs = struct.unpack_from(f"<{count}I", sid, 8)
    return "S-" + "-".join(str(part) for part in (sid[0], authority, *subs))


#: ACE types that grant access with nothing but a mask and a SID, and the
#: conditional ("callback") one, whose condition can only NARROW the grant, so
#: counting it as unconditional over-counts: a false refusal, never a false trust.
_GRANT_PLAIN = frozenset({0, 9})
#: Object ACEs (mask, flags, optional GUIDs, SID); also grants.
_GRANT_OBJECT = frozenset({5, 11})
#: Deny ACEs. Skipping one makes the reader believe MORE access exists, never
#: less, so it can cause a refusal and never a trust the DACL did not give.
_DENY = frozenset({1, 6, 10, 12})
#: Types that appear in a SACL or carry a label or policy: they grant no access.
_NO_GRANT = frozenset({2, 3, 7, 8, 13, 14, 15, 16, 17, 18, 19, 20, 21})


def _ace_entry(kind: int, flags: int, body: bytes) -> tuple[str, int, int] | None:
    """(sid, mask, flags) of an ACE that can grant access, None for one that
    cannot. Any type that is not understood, including the reserved compound
    ACE, RAISES: a grant this reader cannot weigh must not be silently ignored."""
    if kind in _DENY or kind in _NO_GRANT:
        return None
    try:
        if kind in _GRANT_PLAIN:
            mask = struct.unpack_from("<I", body, 0)[0]
            offset = 4
        elif kind in _GRANT_OBJECT:
            mask, object_flags = struct.unpack_from("<II", body, 0)
            offset = 8 + (16 if object_flags & 0x1 else 0) + (16 if object_flags & 0x2 else 0)
        else:
            raise OSError(f"unhandled grant-capable ACE type {kind}")
        return _sid_text(body[offset:]), mask, flags
    except struct.error as exc:
        raise OSError(f"a type {kind} ACE is truncated") from exc


def _windows_read(path: str) -> tuple[str, list[tuple[str, int, int]] | None, str]:
    """(owner SID, ALLOW entries or None, current account SID) of ``path``."""
    import ctypes
    from ctypes import c_void_p, c_wchar_p

    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.LocalFree.argtypes = [c_void_p]
    k32.CloseHandle.argtypes = [c_void_p]
    k32.GetCurrentProcess.restype = c_void_p
    adv.GetNamedSecurityInfoW.argtypes = [c_wchar_p, ctypes.c_int, ctypes.c_uint32] + [
        ctypes.POINTER(c_void_p)
    ] * 5
    adv.GetNamedSecurityInfoW.restype = ctypes.c_uint32
    adv.GetAce.argtypes = [c_void_p, ctypes.c_uint32, ctypes.POINTER(c_void_p)]
    adv.OpenProcessToken.argtypes = [c_void_p, ctypes.c_uint32, ctypes.POINTER(c_void_p)]
    adv.GetTokenInformation.argtypes = [
        c_void_p,
        ctypes.c_int,
        c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
    ]

    def sid_at(address: int | None) -> str:
        if not address:
            raise OSError("a security descriptor carried no SID")
        count = ctypes.string_at(address, 2)[1]
        return _sid_text(ctypes.string_at(address, 8 + 4 * count))

    owner, dacl, descriptor = c_void_p(), c_void_p(), c_void_p()
    group, sacl = c_void_p(), c_void_p()
    code = adv.GetNamedSecurityInfoW(
        path,
        1,
        0x1 | 0x4,
        ctypes.byref(owner),
        ctypes.byref(group),
        ctypes.byref(dacl),
        ctypes.byref(sacl),
        ctypes.byref(descriptor),
    )
    if code:
        raise OSError(code, f"GetNamedSecurityInfo failed for {path}")
    try:
        aces: list[tuple[str, int, int]] | None = None
        if dacl.value:
            aces = []
            count = struct.unpack("<BBHHH", ctypes.string_at(dacl.value, 8))[3]
            for index in range(count):
                ace = c_void_p()
                if not adv.GetAce(dacl, index, ctypes.byref(ace)):
                    raise OSError(ctypes.get_last_error(), "GetAce")
                kind, flags, size = struct.unpack("<BBH", ctypes.string_at(ace.value, 4))
                entry = _ace_entry(kind, flags, ctypes.string_at(ace.value + 4, max(size - 4, 0)))
                if entry is not None:
                    aces.append(entry)
        owner_text = sid_at(owner.value)
    finally:
        k32.LocalFree(descriptor)

    token = c_void_p()
    if not adv.OpenProcessToken(k32.GetCurrentProcess(), 0x8, ctypes.byref(token)):
        raise OSError(ctypes.get_last_error(), "OpenProcessToken")
    try:
        needed = ctypes.c_uint32()
        adv.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))
        buffer = ctypes.create_string_buffer(needed.value)
        if not adv.GetTokenInformation(token, 1, buffer, needed.value, ctypes.byref(needed)):
            raise OSError(ctypes.get_last_error(), "GetTokenInformation")
        service = sid_at(ctypes.cast(buffer, ctypes.POINTER(c_void_p))[0])
    finally:
        k32.CloseHandle(token)
    return owner_text, aces, service


def _windows_refusal(path: str) -> str:
    try:
        real = os.path.realpath(path)
        for ancestor in dict.fromkeys([*_ancestors(path), *_ancestors(real)]):
            owner, aces, service = _windows_read(ancestor)
            why = _acl_refusal(owner, aces, service, is_dir=True)
            if why:
                return f"{ancestor} {why}"
        if not os.path.isfile(real):
            return f"{real} is not a regular file"
        owner, aces, service = _windows_read(real)
        why = _acl_refusal(owner, aces, service, is_dir=False)
        return f"{real} {why}" if why else ""
    except (OSError, ValueError, AttributeError) as exc:
        return f"custody of {path} cannot be established ({exc})"


def _custody_refusal(path: str) -> str:
    if os.name == "nt":
        return _windows_refusal(path)
    uid = os.geteuid() if hasattr(os, "geteuid") else -1
    return _posix_refusal(path, stat_of=os.stat, real_of=os.path.realpath, service_uid=uid)


# ── resolution ───────────────────────────────────────────────────────────────


def _stamp(path: str) -> tuple[int, ...]:
    st = os.stat(path)
    return (st.st_size, st.st_mtime_ns, st.st_ino, st.st_dev)


def _candidates() -> list[str]:
    found: list[str] = []
    override = os.environ.get(ENV_OVERRIDE, "").strip()
    if override:
        found.append(override)
    found.extend(_STANDARD_LOCATIONS)
    return found


def _usable(path: str) -> bool:
    return os.path.isabs(path) and os.path.isfile(path) and os.access(path, os.X_OK)


def _ask_version(path: str) -> str:
    """What ``path --version`` reports, run from a neutral directory. Only ever
    called for a candidate whose custody is already proven.

    This is the service's OWN probe. On the first gate git use it may run before
    a requested launch is rejected (for example for a refused option), because
    the trusted path has to be resolved to judge the request at all. The
    requested command itself never starts in that case."""
    from .git_helpers import run_git_sync

    token = _probing.set(_norm(path))
    try:
        return run_git_sync(tempfile.gettempdir(), "--version", executable=path)
    finally:
        _probing.reset(token)


def _parse(text: str) -> tuple[int, int, int] | None:
    match = _VERSION.search(text)
    return (int(match[1]), int(match[2]), int(match[3])) if match else None


def _resolve() -> TrustedGit:
    tried: list[str] = []
    seen: set[str] = set()
    for candidate in _candidates():
        if not _usable(candidate) or _norm(candidate) in seen:
            continue
        seen.add(_norm(candidate))
        # ONE canonical path decides everything: custody is proven on this exact
        # string, the probe runs this exact string, and it is what is stored.
        # Direct installations only (the first-slice constraint): a candidate
        # that reaches its file through a link or alias is refused, not followed.
        real = _realpath(candidate)
        if os.path.normcase(real) != os.path.normcase(os.path.abspath(candidate)):
            tried.append(
                f"{candidate}: is not a direct install path (it resolves to {real}); "
                "links and aliases are not followed"
            )
            continue
        why = _custody_refusal(real)  # BEFORE the candidate is ever run
        if why:
            tried.append(f"{real}: {why}")
            continue
        if _realpath(real) != real:  # the target moved after the verdict, before the probe
            tried.append(f"{real}: changed while it was being verified")
            continue
        try:
            before = _stamp(real)
            text = _ask_version(real)
            after = _stamp(real)
        except (OSError, RuntimeError) as exc:
            tried.append(f"{real}: {exc}")
            continue
        if before != after or _realpath(real) != real:
            tried.append(f"{real}: changed while it was being verified")
            continue
        version = _parse(text)
        if version is None:
            tried.append(f"{real}: reported no git version")
            continue
        if not version_supported(version):
            tried.append(
                f"{real}: git {'.'.join(map(str, version))} is outside the supported range "
                f"{_range_text()}"
            )
            continue
        return TrustedGit(real, text.strip(), version, after)
    raise GitIdentityRefused(
        "no supported git executable with trusted custody could be resolved "
        f"(supported {_range_text()}); " + ("; ".join(tried) or "none found")
    )


def reset() -> None:
    """Forget everything, INCLUDING a sticky refusal. For tests only: no
    production path calls it."""
    global _trusted, _refused
    with _lock:
        _trusted = None
        _refused = ""


def revalidate() -> TrustedGit:
    """The one named way back from a refusal: re-run custody and the probe from
    scratch. On any failure the previous state, refusal included, stays."""
    global _trusted, _refused
    with _lock:
        fresh = _resolve()
        _trusted, _refused = fresh, ""
        return fresh


def current() -> TrustedGit:
    """The trusted git, resolved on first use, re-checked on every use. A change
    after verification refuses and stays refused until ``revalidate()``."""
    global _trusted, _refused
    with _lock:
        if _refused:
            raise GitIdentityRefused(_refused)
        if _trusted is None:
            _trusted = _resolve()
        held = _trusted
        try:
            unchanged = _stamp(held.path) == held.stamp
        except OSError:
            unchanged = False
        if not unchanged:
            _refused = (
                "the verified git executable changed after it was verified; "
                "a trusted revalidation is required"
            )
            raise GitIdentityRefused(_refused)
        return held


# ── what the launch seam asks ────────────────────────────────────────────────


def is_probe_of(head: object) -> bool:
    probe = _probing.get()
    return bool(probe) and isinstance(head, str) and os.path.isabs(head) and _norm(head) == probe


def is_launch_path(head: object) -> bool:
    """Is ``head`` EXACTLY the trusted path (or the one being probed)?"""
    if is_probe_of(head):
        return True
    with _lock:
        held = _trusted
    return (
        held is not None
        and isinstance(head, str)
        and os.path.normcase(head) == os.path.normcase(held.path)
    )


def head_acceptable(head: object) -> bool:
    """May ``head`` be the program of a fixed git spawn? A bare ``git`` or one of
    the service's own listed install paths (either is replaced at launch), the
    git being probed, or the resolved git by its own path. Any other spelling,
    absolute or relative, names a program the service did not choose."""
    if not isinstance(head, str) or not head:
        return False
    if head.replace("\\", "/").lower() in _BARE or head in _STANDARD_LOCATIONS:
        return True
    return is_launch_path(head)


def launch_argv(argv: list[str] | tuple[str, ...]) -> list[str]:
    """``argv`` with its program replaced by the one trusted absolute path."""
    args = [str(a) for a in argv]
    if is_probe_of(args[0]):
        return args
    return [current().path, *args[1:]]


def audit_note(argv: object) -> str:
    """The trusted path and exact version line, for the audit row of a spawn
    launched as the trusted git; '' for any other spawn."""
    with _lock:
        held = _trusted
    if (
        held is not None
        and isinstance(argv, (list, tuple))
        and argv
        and isinstance(argv[0], str)
        and os.path.normcase(argv[0]) == os.path.normcase(held.path)
    ):
        return f"; git={held.path}; {held.version_text}"
    return ""


def identity() -> dict[str, object]:
    """What a gate git child runs as."""
    held = current()
    return {"path": held.path, "version": held.version_text, "supported": _range_text()}
