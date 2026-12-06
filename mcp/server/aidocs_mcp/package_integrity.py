"""AIDOCS package integrity — the trusted-code boundary.

The runtime decision (which interpreter) is only half the trust story; the OTHER
half is which CODE that interpreter runs. This module fingerprints the installed
``aidocs_mcp`` law package, records it in the runtime manifest, and lets MCP/hook
startup REFUSE when the installed code has drifted from the verified fingerprint.

Provenance is reported truthfully:
  * ``dev_editable`` — installed ``-e`` / from a source tree. MUTABLE by design,
    so integrity is NOT pinned and the package is NEVER remote-trustworthy.
  * ``official_wheel`` — installed from a wheel (dist-info RECORD, not editable).
    Fingerprint is pinned; drift → refuse; remote-trustworthy when matched.
  * ``custom`` — installed but neither editable nor a clean wheel.

Fail-closed model: an editable/unverified install is allowed to RUN locally
(else dev/first-run bricks) but is never remote-trustworthy; a NON-editable
install whose fingerprint OR version drifts from the manifest is REFUSED at
startup (re-record after a legit upgrade). The version string is folded into the
fingerprint, so version-string spoofing changes the fingerprint → drift.

All inputs are injectable so the law is unit/fuzz-testable offline.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

# PROV_OFFICIAL = a non-editable wheel install is *present*. It does NOT mean
# the wheel is an official/trusted CodeNexus release — that requires a trusted
# basis (signature / release manifest), see has_trusted_basis(). Provenance is
# a detection fact; TRUST is a separate, narrower judgment.
PROV_OFFICIAL = "official_wheel"
PROV_CUSTOM = "custom"
PROV_EDITABLE = "dev_editable"

# Files whose CONTENT is part of the trusted-code fingerprint: code + the
# control/seed/data files that change behavior. Explicit EXCLUSIONS (NOT
# fingerprinted, by design): compiled artifacts (*.pyc/*.pyo), __pycache__/,
# and anything not shipped inside the package dir (tests/docs live outside it).
# Broadening past *.py closes the "tamper a bundled .json/.sql seed" gap.
_FP_INCLUDE_SUFFIXES = frozenset(
    {
        ".py",
        ".pyi",  # code
        ".json",
        ".toml",
        ".yaml",
        ".yml",
        ".ini",
        ".cfg",  # control/config
        ".sql",
        ".txt",
        ".csv",
        ".tsv",
        ".sqlite",
        ".db",  # seed/data
    },
)
# Runtime-owned payload trees are fingerprinted by TREE, not by suffix. A
# suffix allowlist is safe for ordinary package modules/config, but it is the
# wrong authority boundary for bytes that the runtime serves or interprets:
# adding a new asset/seed/skill type must not silently create an unsigned
# tunnel. The templates tree includes the OAuth login HTML/background and the
# complete dashboard bundle; the remaining roots mirror shipped runtime data.
_FP_INCLUDE_TREES = frozenset({"templates", "data", "seed", "law_rules"})
# trust holds the signed-release artifacts (manifest/sig/pubkey). They are
# EXCLUDED so the manifest can certify the code's fingerprint without the
# fingerprint depending on the manifest that contains it (self-reference).
_FP_EXCLUDE_DIRS = frozenset({"__pycache__", "trust"})
_FP_EXCLUDE_SUFFIXES = frozenset({".pyc", ".pyo"})

# THE ONE EXCLUDE THE SIGNATURE AXIS USES — shared so the two sides cannot
# NOTHING IS EXCLUDED FROM THE SIGNATURE AXIS (#925d).
#
# There WAS an `FP_SIGNATURE_EXCLUDE = ("_vendor/",)` here for exactly one
# commit, and it was wrong in the most dangerous way available: it made the
# digest ignore EXECUTABLE CODE that ships inside the package.
# `aidocs_mcp/_vendor` carries the palace engine, and the reason #925 put it
# inside the package rather than beside it is stated in
# `aidocs_mcp/__init__._package_vendor_root`:
#
#     "Files under aidocs_mcp/ are covered by compute_package_fingerprint,
#      which IS the release signature. A tree staged beside the package would
#      be transported unsigned — the supply-chain hole #925 refuses."
#
# Excluding it re-opened that hole from the other side: the bytes still shipped
# and verification stopped looking at them, so a client would accept whatever
# `_vendor` an artefact happened to carry.
#
# The mismatch the exclude was reaching for was real, but its cause was the
# ORDER of the deploy, not the digest: `_vendor` was staged at SIGN time, after
# the custody tar was taken, so the promoted tree lacked a file the manifest
# digests. That is the same failure `_build_stamp.py` hit twice, and it has a
# settled remedy — materialize into the FROZEN SHIP-STAGE before the custody
# tar (Gate 2a), so custody, the seal and the signature describe ONE tree.
# Fixed there. Nothing is excluded here.
# (no constant here — the name is gone on purpose, so nothing can import it
#  back into the digest path by habit.)


def package_dir() -> Path:
    import aidocs_mcp

    return Path(aidocs_mcp.__file__).resolve().parent


def package_version() -> str | None:
    try:
        import aidocs_mcp

        return getattr(aidocs_mcp, "__version__", None)
    except Exception:
        return None


def fingerprint_covers(rel: str) -> bool:
    """Would the digest include this POSIX path, relative to the fingerprinted root?

    #1253: pull_release needs the answer for each archive member, because a file the
    digest skips can ride inside the signed directory unsigned. This is the rule
    `compute_package_fingerprint` applies, kept in one place so the two cannot differ.
    """
    parts = rel.split("/")
    if any(part in _FP_EXCLUDE_DIRS for part in parts):
        return False
    return _fp_admits(rel, Path(parts[-1]).suffix.lower())


def _fp_admits(rel: str, suffix: str) -> bool:
    """The digest's rule for one file: tree membership first, then the suffix law."""
    if suffix in _FP_EXCLUDE_SUFFIXES:
        return False
    in_runtime_tree = any(
        rel == tree or rel.startswith(f"{tree}/") for tree in _FP_INCLUDE_TREES
    )
    return in_runtime_tree or suffix in _FP_INCLUDE_SUFFIXES


_FP_HASH_WORKERS_MAX = 8
_FP_PARALLEL_MIN_FILES = 32


def _fp_legacy_listing(base: Path) -> list[tuple[str, str]]:
    """The original walk: rglob, sorted by POSIX relative path, files only,
    nothing under an excluded directory name (checked over the FULL path, as
    it always was). Kept as the fallback for every tree the fast walk will not
    vouch for."""
    out: list[tuple[str, str]] = []
    for f in sorted(base.rglob("*"), key=lambda p: p.relative_to(base).as_posix()):
        if not f.is_file():
            continue
        if any(part in _FP_EXCLUDE_DIRS for part in f.parts):
            continue
        out.append((f.relative_to(base).as_posix(), str(f)))
    return out


def _fp_fast_listing(base: Path) -> list[tuple[str, str]] | None:
    """scandir walk yielding exactly what ``_fp_legacy_listing`` would.

    Returns None -- use the legacy walk -- whenever equivalence is not obvious:
    an excluded name in the base path itself (the legacy check sees absolute
    parts), any symlink or junction (rglob/is_file may follow what this does
    not), or any OSError.
    """
    if any(part in _FP_EXCLUDE_DIRS for part in base.parts):
        return None
    out: list[tuple[str, str]] = []
    stack: list[tuple[str, str]] = [(str(base), "")]
    try:
        while stack:
            directory, prefix = stack.pop()
            with os.scandir(directory) as it:
                for entry in it:
                    if entry.is_symlink() or getattr(entry, "is_junction", lambda: False)():
                        return None
                    if entry.name in _FP_EXCLUDE_DIRS:
                        continue
                    rel = f"{prefix}{entry.name}"
                    if entry.is_dir(follow_symlinks=False):
                        stack.append((entry.path, f"{rel}/"))
                    elif entry.is_file(follow_symlinks=False):
                        out.append((rel, entry.path))
    except OSError:
        return None
    out.sort(key=lambda row: row[0])
    return out


def _fp_one_digest(path: str) -> bytes:
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        data = b""
    return hashlib.sha256(data).digest()


def _fp_file_digests(paths: list[str]) -> list[bytes]:
    """sha256 of every file's FULL contents, in input order."""
    if len(paths) < _FP_PARALLEL_MIN_FILES:
        return [_fp_one_digest(p) for p in paths]
    from concurrent.futures import ThreadPoolExecutor

    workers = max(1, min(_FP_HASH_WORKERS_MAX, os.cpu_count() or 1))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(_fp_one_digest, paths))


def compute_package_fingerprint(
    pkg_dir: Path | str | None = None,
    *,
    version: str | None = None,
    exclude: tuple[str, ...] = (),
) -> dict:
    """Deterministic sha256 over executable code and runtime-owned payloads.

    Files outside the canonical runtime payload trees use the documented
    suffix allowlist. Every file under _FP_INCLUDE_TREES is included
    regardless of suffix, so a newly introduced served asset or interpreted
    data format cannot escape the signed release merely by using a new
    extension. The version string is folded into the digest as well.

    ``exclude`` (#627 phase 3) omits the named POSIX-relative paths from the
    digest. It DEFAULTS TO EMPTY, so every existing caller — including every
    manifest already signed — digests exactly the same bytes as before; this is
    not a widening of what may escape the fingerprint. Its one use is the
    in-artefact build stamp, which records the fingerprint of the tree it is
    about to be written into: a digest that included the stamp could never
    equal itself, so the self-check would be permanently MISMATCH and therefore
    useless. The stamp is still covered by the RELEASE signature, because the
    packaging step writes it BEFORE the manifest is fingerprinted and signed.
    """
    base = Path(pkg_dir) if pkg_dir else package_dir()
    ver = version if version is not None else package_version()
    h = hashlib.sha256()
    h.update(b"aidocs-pkg-fp-v3\0")  # domain-separate the tree-inclusive law
    h.update((ver or "").encode("utf-8"))
    h.update(b"\0")
    code_n = 0
    data_n = 0
    # Sort by the POSIX relative-path STRING, never the Path object: Path
    # ordering is OS-dependent (Windows case-insensitive / PureWindowsPath vs
    # Linux case-sensitive / PurePosixPath), and the digest is order-sensitive.
    # Signing on Windows and verifying on Linux over byte-identical trees would
    # otherwise diverge (a Windows-signed dashboard bundle with CamelCase .js
    # chunk names hashed in a different order → verify_release false "tamper").
    # The posix string is identical on every OS → cross-platform-deterministic.
    # S1: listing and reading are split so the per-file sha256 can run on a
    # small thread pool (hashlib releases the GIL; on Windows the per-file
    # open/AV cost dominates). EVERY admitted byte is still read on every call
    # and folded in the same order, so the digest is byte-identical to the
    # serial loop -- pinned against a verbatim legacy oracle by test.
    entries = _fp_fast_listing(base)
    if entries is None:
        entries = _fp_legacy_listing(base)
    selected: list[tuple[str, str, str]] = []
    for rel, path in entries:
        # A trailing slash means a TREE, not a file (#925). The build stamp is
        # one path and needed nothing more; the packaged vendored engine is a
        # directory, and the freshness axis must omit all of it on BOTH sides or
        # a release that carries it reads as permanently STALE against a source
        # checkout that does not. Exact paths keep matching exactly, so every
        # already-signed manifest digests the same bytes as before.
        if rel in exclude or any(
            e.endswith("/") and rel.startswith(e) for e in exclude
        ):
            continue
        suf = Path(rel).suffix.lower()
        if not _fp_admits(rel, suf):
            continue
        selected.append((rel, path, suf))
    digests = _fp_file_digests([path for _rel, path, _suf in selected])
    for (rel, _path, suf), digest in zip(selected, digests, strict=True):
        h.update(rel.encode("utf-8"))
        h.update(b"\0")
        h.update(digest)
        if suf in (".py", ".pyi"):
            code_n += 1
        else:
            data_n += 1
    return {
        "fingerprint": "sha256:" + h.hexdigest(),
        "file_count": code_n + data_n,
        "code_files": code_n,
        "data_files": data_n,
        "version": ver,
        "method": "runtime_payload_digest_v3",
    }


# -- S1: the stat-keyed verification cache ------------------------------------
#
# WHY. ``verify_package_integrity`` runs on EVERY hook event (twice per tool
# call) and, on a non-editable runtime with a recorded trust row, it used to
# re-read and sha256 the whole package (~839 files, ~490 ms) each time. What
# #589 needs to know per event is narrower: have the fingerprinted bytes changed
# since they were last fully verified? A stat-only walk of exactly the files the
# digest admits (relative path, size, mtime_ns, ctime_ns/birthtime, inode where
# the platform gives one) answers that in a few milliseconds.
#
# THE RULE. The full digest is computed and recorded together with the stat
# identity of the tree it described. Later calls accept the recorded digest
# ONLY when (a) the stat identity is byte-identical, (b) the record is for the
# same package dir and the same trust fingerprint, (c) the record's HMAC
# verifies, and (d) the last full hash is younger than FULL_REHASH_INTERVAL_S.
# Anything else -- a file added, removed, resized or re-timed, an unreadable or
# forged record, a symlink in the tree, an expired record -- is a full re-hash,
# and the comparison against the trust row is then exactly the old one.
#
# WHERE IT LIVES. Beside the canonical trust record (runtime_trust.db) in the
# runtime root, so it has the SAME custody: ~/.aidocs/ is a protected path the
# agent gate refuses to write. The HMAC key sits there too; it does not add a
# secret the trust DB lacks (same user, same directory), it makes a naive edit
# of the record detectable and binds the record to the trust row it vouched for.
#
# PLATFORMS (Argus, review of 8ca577f93). POSIX: on. The walk includes
# st_ctime, which the kernel moves on every content or metadata change and
# user space cannot set back, so a same-size rewrite that also restores mtime
# and keeps the inode is still caught at once (ctime changed). WINDOWS: OFF by
# default -- size, mtime, birthtime and the file id are all settable from
# user space, so such a rewrite would be trusted until the next periodic
# re-hash, which is not #589's immediate refusal. The operator alone can
# accept that bounded window (WINDOWS_STAT_CACHE_SETTING, default off).
# Either way a periodic full re-hash bounds anything the stat walk misses.
#
# RACY TREES (deploy dev-78758, the Linux run of the ctime contract). The
# kernel stamps ctime from a COARSE clock (one scheduler tick, up to ~10 ms,
# coarser on some filesystems). A rewrite inside the same tick as the last
# change before the record carries the SAME ctime, so the identity cannot
# see it -- git's 'racily clean' entry. A POSIX tree whose newest ctime is
# within _STAT_RACY_WINDOW_NS of the moment its walk began is therefore
# never recorded: every write after that walk lands in a later tick and
# moves ctime past anything recorded.

FULL_REHASH_INTERVAL_S = 600.0
_VERIFY_CACHE_FILENAME = "package_verify_cache.json"
_VERIFY_KEY_FILENAME = "package_verify_cache.key"
_VERIFY_CACHE_SCHEMA = "aidocs-pkg-verify-cache-v1"
_VERIFY_CLOCK_SKEW_S = 60.0
_VERIFY_MAC_FIELDS = (
    "schema",
    "pkg_dir",
    "stat_identity",
    "fingerprint",
    "version",
    "file_count",
    "code_files",
    "data_files",
    "trust_fingerprint",
    "full_hashed_at",
)

#: The operator-only T0 switch that lets a WINDOWS runtime use the stat cache.
#: Default off; global scope only; dashboard-only; never agent-settable.
WINDOWS_STAT_CACHE_SETTING = "security.package_verify_stat_cache_windows"

#: A POSIX tree whose newest ctime is this close to the start of its stat walk
#: (or later) is RACY and is not recorded (see RACY TREES above). Far above
#: any kernel timestamp tick; costs only the first seconds after an install.
_STAT_RACY_WINDOW_NS = 2_000_000_000


def _operator_allows_windows_stat_cache() -> bool:
    """True ONLY when the operator's global setting reads back exactly True.

    Any failure to read it is UNKNOWN, and unknown is OFF: a gate that cannot
    read its own relaxation switch must not relax.
    """
    try:
        from .config import get_setting

        value = get_setting(WINDOWS_STAT_CACHE_SETTING, project_root=None, default=False)
    except Exception:
        return False
    return value is True


def _stat_cache_enabled(*, platform: str | None = None, operator_opt_in=None) -> bool:
    """Is the stat-keyed cache allowed to stand in for the full hash here?

    POSIX: yes -- the walk includes st_ctime, which the kernel moves on every
    content/metadata change and user space cannot set back.
    Windows: no by default -- size, mtime, birthtime and the file id are all
    settable from user space, so a metadata-preserving rewrite would be trusted
    until the next periodic re-hash. Only the operator can accept that window.
    """
    plat = os.name if platform is None else platform
    if plat != "nt":
        return True
    allow = operator_opt_in if operator_opt_in is not None else _operator_allows_windows_stat_cache
    try:
        return allow() is True
    except Exception:
        return False


def _stat_change_stamp(st, *, platform: str | None = None) -> int:
    """The per-file change stamp of the stat identity. POSIX: st_ctime, set by
    the kernel on every content or metadata change and never settable from
    user space. Windows: the birthtime (settable, hence the cache is off there
    by default)."""
    plat = os.name if platform is None else platform
    if plat == "nt":
        return getattr(st, "st_birthtime_ns", 0)
    return st.st_ctime_ns


def _stat_row(rel: str, st, *, platform: str | None = None) -> str:
    stamp = _stat_change_stamp(st, platform=platform)
    return f"{rel}\0{st.st_size}\0{st.st_mtime_ns}\0{stamp}\0{st.st_ino}"


def _stat_is_racy(newest_stamp_ns: int, walk_started_ns: int, *, platform: str | None = None) -> bool:
    """POSIX: may a later write still carry the newest recorded ctime? True when
    that ctime is inside the racy window before the walk began, or after it (a
    clock that went back is not trusted either). Windows: the stamp is not a
    kernel change stamp at all; its residual is the operator's accepted window."""
    plat = os.name if platform is None else platform
    if plat == "nt":
        return False
    return newest_stamp_ns >= walk_started_ns - _STAT_RACY_WINDOW_NS


def _entry_stat(entry: os.DirEntry):
    return entry.stat(follow_symlinks=False)


def package_stat_identity(
    pkg_dir: Path | str, *, version: str | None = None, platform: str | None = None
) -> str | None:
    """Stat-only identity of the files ``compute_package_fingerprint`` digests
    (see ``_stat_walk``); None means UNKNOWN and is never a match."""
    walk = _stat_walk(pkg_dir, version=version, platform=platform)
    return None if walk is None else walk[0]


def _stat_walk(
    pkg_dir: Path | str, *, version: str | None = None, platform: str | None = None
) -> tuple[str, int] | None:
    """Stat-only identity of the files ``compute_package_fingerprint`` digests.

    Same admission rule as the digest (``_FP_EXCLUDE_DIRS`` + ``_fp_admits``),
    names and stat only, never contents. None means UNKNOWN -- an unreadable
    tree, an empty one, or a symlink anywhere in it (the digest's rglob may
    follow what this walk does not, so the two could disagree) -- and the
    caller must then pay the full hash. Unknown is never a match. Returns the
    identity and the newest change stamp in it (for the racy-tree check).
    """
    base = Path(pkg_dir)
    if any(part in _FP_EXCLUDE_DIRS for part in base.parts):
        return None
    rows: list[str] = []
    newest = 0
    stack: list[tuple[str, str]] = [(str(base), "")]
    try:
        while stack:
            directory, prefix = stack.pop()
            with os.scandir(directory) as entries:
                for entry in entries:
                    if entry.is_symlink():
                        return None
                    rel = f"{prefix}{entry.name}"
                    if entry.is_dir(follow_symlinks=False):
                        if entry.name not in _FP_EXCLUDE_DIRS:
                            stack.append((entry.path, f"{rel}/"))
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    if not _fp_admits(rel, Path(entry.name).suffix.lower()):
                        continue
                    st = _entry_stat(entry)
                    newest = max(newest, _stat_change_stamp(st, platform=platform))
                    rows.append(_stat_row(rel, st, platform=platform))
    except OSError:
        return None
    if not rows:
        return None
    rows.sort()
    h = hashlib.sha256()
    h.update(b"aidocs-pkg-stat-v1\0")
    h.update((version or "").encode("utf-8"))
    h.update(b"\0")
    for row in rows:
        h.update(row.encode("utf-8", "surrogatepass"))
        h.update(b"\n")
    return "stat:" + h.hexdigest(), newest


def _verify_cache_path(home: Path | str) -> Path:
    """Beside the canonical trust record -- the same runtime root, the same custody."""
    from .runtime_provisioner import runtime_root

    return runtime_root(home) / _VERIFY_CACHE_FILENAME


def _verify_cache_key(home: Path | str, *, create: bool) -> bytes | None:
    path = _verify_cache_path(home).with_name(_VERIFY_KEY_FILENAME)
    try:
        data = path.read_bytes()
        if len(data) >= 32:
            return data
        return None
    except FileNotFoundError:
        pass
    except OSError:
        return None
    if not create:
        return None
    key = secrets.token_bytes(32)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        fd = os.open(path, flags, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(key)
    except FileExistsError:
        # Lost a creation race: the winner's key is the key.
        return _verify_cache_key(home, create=False)
    except OSError:
        return None
    return key


def _verify_cache_mac(home: Path | str, data: dict, *, create: bool = False) -> str | None:
    key = _verify_cache_key(home, create=create)
    if key is None:
        return None
    body = json.dumps({k: data.get(k) for k in _VERIFY_MAC_FIELDS}, sort_keys=True)
    return hmac.new(key, body.encode("utf-8"), hashlib.sha256).hexdigest()


def _read_verify_cache(
    home: Path | str,
    *,
    pkg_dir: Path,
    stat_identity: str,
    trust_fingerprint: str,
) -> dict | None:
    """The recorded digest, or None whenever ANY condition for believing it fails."""
    try:
        data = json.loads(_verify_cache_path(home).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("schema") != _VERIFY_CACHE_SCHEMA:
        return None
    if (
        data.get("pkg_dir") != str(pkg_dir)
        or data.get("stat_identity") != stat_identity
        or data.get("trust_fingerprint") != trust_fingerprint
        or not str(data.get("fingerprint") or "").startswith("sha256:")
    ):
        return None
    try:
        hashed_at = float(data["full_hashed_at"])
    except (KeyError, TypeError, ValueError):
        return None
    now = time.time()
    if hashed_at > now + _VERIFY_CLOCK_SKEW_S or now - hashed_at > FULL_REHASH_INTERVAL_S:
        return None
    mac = _verify_cache_mac(home, data)
    if mac is None or not hmac.compare_digest(mac, str(data.get("mac") or "")):
        return None
    return {
        "fingerprint": data["fingerprint"],
        "file_count": data.get("file_count"),
        "code_files": data.get("code_files"),
        "data_files": data.get("data_files"),
        "version": data.get("version"),
        "method": "runtime_payload_digest_v3",
        "served_from": "stat_cache",
    }


def _write_verify_cache(
    home: Path | str,
    *,
    pkg_dir: Path,
    stat_identity: str,
    trust_fingerprint: str,
    cur: dict,
) -> None:
    """Record a FULL verification. Best effort: a failed write only costs speed."""
    import tempfile

    data = {
        "schema": _VERIFY_CACHE_SCHEMA,
        "pkg_dir": str(pkg_dir),
        "stat_identity": stat_identity,
        "fingerprint": cur.get("fingerprint"),
        "version": cur.get("version"),
        "file_count": cur.get("file_count"),
        "code_files": cur.get("code_files"),
        "data_files": cur.get("data_files"),
        "trust_fingerprint": trust_fingerprint,
        "full_hashed_at": time.time(),
    }
    try:
        mac = _verify_cache_mac(home, data, create=True)
        if mac is None:
            return
        data["mac"] = mac
        path = _verify_cache_path(home)
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".pvc-", suffix=".tmp", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, sort_keys=True)
            os.replace(tmp, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
    except Exception:
        return


def _current_fingerprint(home: Path | str | None, stored: str) -> dict:
    """The installed package's digest, served from the stat-keyed cache when
    the tree provably has not changed since its last full verification.

    No ``home`` means no trust-record location to sit beside, and a Windows
    runtime without the operator's explicit opt-in: both keep the old,
    always-full behaviour (see _stat_cache_enabled).
    """
    if home is None or not _stat_cache_enabled():
        return compute_package_fingerprint()
    base: Path | None = None
    ver: str | None = None
    ident: str | None = None
    newest = 0
    walk_started_ns = time.time_ns()
    try:
        base = package_dir()
        ver = package_version()
        walk = _stat_walk(base, version=ver)
        if walk is not None:
            ident, newest = walk
    except Exception:
        ident = None
    if ident is not None and base is not None:
        hit = _read_verify_cache(
            home, pkg_dir=base, stat_identity=ident, trust_fingerprint=stored
        )
        if hit is not None:
            return hit
    cur = compute_package_fingerprint()
    # Record only if the tree held still for the whole hash (a digest taken
    # across a concurrent write describes no single tree) and is not racy (a
    # same-tick rewrite would be invisible to the recorded identity).
    if (
        ident is not None
        and base is not None
        and cur.get("version") == ver
        and not _stat_is_racy(newest, walk_started_ns)
        and package_stat_identity(base, version=ver) == ident
    ):
        _write_verify_cache(
            home, pkg_dir=base, stat_identity=ident, trust_fingerprint=stored, cur=cur
        )
    return cur


def _read_direct_url_editable(dist_name: str = "aidocs_mcp") -> bool | None:
    try:
        import importlib.metadata as md

        du = md.distribution(dist_name).read_text("direct_url.json")
        if not du:
            return None
        return bool(json.loads(du).get("dir_info", {}).get("editable"))
    except Exception:
        return None


def _has_record(dist_name: str = "aidocs_mcp") -> bool:
    try:
        import importlib.metadata as md

        return bool(md.distribution(dist_name).files)
    except Exception:
        return False


def detect_provenance(
    pkg_dir: Path | str | None = None,
    *,
    editable: bool | None = None,
    has_record: bool | None = None,
    pyproject_present: bool | None = None,
) -> str:
    """official_wheel | custom | dev_editable (truthful). Editable wins — it is
    the only mutable, untrusted case.
    """
    ed = editable if editable is not None else _read_direct_url_editable()
    if ed:
        return PROV_EDITABLE
    # source-tree fallback: a pyproject within a few parents ⟹ editable/source.
    if pyproject_present is None:
        base = Path(pkg_dir) if pkg_dir else package_dir()
        pyproject_present = any(
            (up / "pyproject.toml").is_file() for up in (base, *list(base.parents)[:4])
        )
    if pyproject_present:
        # A pyproject within a few parents is the normal dev-checkout signal — BUT
        # a DEPLOYED SIGNED RELEASE is also a copied source tree that ships
        # pyproject (for its build) and is run from source (e.g. PYTHONPATH).
        # Per this module's doctrine the root of trust is the SIGNED RELEASE, not
        # the install method (see status_for_provenance), so a source tree whose
        # signed manifest VERIFIES against the running code is NOT a mutable dev
        # checkout. A TRUE `pip install -e` marker already returned above; this
        # only relaxes the heuristic case. Cheap gate first — a dev checkout ships
        # no signed manifest, so it stays editable WITHOUT paying verify_release
        # (preserving the startup/hook budget); only a present manifest is verified.
        _base = Path(pkg_dir) if pkg_dir else package_dir()
        _signed = (_base / "trust" / "release_manifest.json").is_file() and has_trusted_basis(
            pkg_dir=pkg_dir,
        )
        if not _signed:
            return PROV_EDITABLE
    rec = has_record if has_record is not None else _has_record()
    return PROV_OFFICIAL if rec else PROV_CUSTOM


def has_trusted_basis(
    *,
    signature: str | None = None,
    release_manifest: str | None = None,
    pkg_dir: Path | str | None = None,
) -> bool:
    """Whether a NON-editable install has a real basis to be trusted as an
    official CodeNexus release. The root of trust is a SIGNED RELEASE: a pinned
    Ed25519 public key + a builder-signed manifest whose fingerprint matches the
    running code (see ``release_trust.verify_release``). Mere wheel presence
    never auto-blesses; an unsigned / tampered / stale / wrong-key install
    yields False — the deliberate "remote stays suspicious" floor.

    An explicit ``signature``/``release_manifest`` argument is an injected basis
    used by tests/callers that have already verified out-of-band; it short-
    circuits to True without re-reading the on-disk artifacts.
    """
    if signature or release_manifest:
        return True
    try:
        from .release_trust import verify_release

        return bool(verify_release(pkg_dir).ok)
    except Exception:
        # Verification machinery itself unavailable/erroring ⟹ no basis. Fail
        # closed: an error never becomes trust.
        return False


def status_for_provenance(prov: str, *, trusted_basis: bool = False) -> str:
    """Trust status. Provenance is detection; status is trust. The root of trust
    is the signed release (``trusted_basis``), NOT the pip install method — so a
    NON-editable install with a verified signed basis is `blessed` whether it is
    a wheel or a custom/copied tree, while a wheel WITHOUT a basis stays
    `wheel_unverified`. Editable is always `dev` (mutable, never trustable).
    """
    if prov == PROV_EDITABLE:
        return "dev"
    if trusted_basis:
        return "blessed"
    return "wheel_unverified" if prov == PROV_OFFICIAL else "custom"


def _console_sibling(path: str | None) -> str | None:
    """``.../pythonw.exe`` → its ``.../python.exe`` SIBLING when that file
    exists; anything else passes through unchanged.

    pythonw.exe is the GUI-subsystem shim of the SAME runtime — the #333A
    windowless hook command pins it so hook spawns stop flashing a console.
    Trust rows record the CONSOLE binary, so identity/fingerprint checks must
    compare against the sibling; otherwise every verified install would report
    phantom interpreter drift the moment the hook went windowless, and
    ``_hook_integrity_ok`` would DECLINE enforcement — the gate silently off.
    Existence-guarded: no sibling on disk → no translation (fail toward the
    honest mismatch, never toward inventing a binary).
    """
    if not path:
        return path
    s = str(path)
    if s.replace("\\", "/").rsplit("/", 1)[-1].lower() != "pythonw.exe":
        return s
    sib = Path(s).with_name("python.exe")
    try:
        if sib.is_file():
            return str(sib)
    except OSError:
        pass
    return s


def _interpreter_fingerprint() -> str:
    """Executable-bytes fingerprint of the RUNNING interpreter, via the existing
    provisioner hash (sha256 of the binary + size), so a swapped/tampered
    interpreter is detectable against the recorded DB trust row. Falls back to a
    clearly-weaker path+build hash only if the executable is unreadable.

    Runs under pythonw.exe (#333A windowless hook) fingerprint the python.exe
    console SIBLING — the binary the trust row recorded — so the windowless
    flip cannot masquerade as interpreter drift (see ``_console_sibling``).
    """
    import sys

    try:
        from .runtime_provisioner import runtime_fingerprint

        fp = runtime_fingerprint(_console_sibling(sys.executable) or sys.executable)
        if fp:
            return fp
    except Exception:
        pass
    h = hashlib.sha256()
    h.update((_console_sibling(sys.executable) or sys.executable or "").encode("utf-8"))
    h.update(b"\0")
    h.update((sys.version or "").encode("utf-8"))
    return "sha256-weak:" + h.hexdigest()


def _resolve_trust(
    home: Path | str | None,
    *,
    manifest: dict | None,
    trust: dict | None,
    trust_source: str | None,
) -> tuple[str | None, str | None, str, bool, dict | None]:
    """Resolve the authoritative stored trust DB-FIRST, with runtime.json as a
    degraded projection only. Returns
    (stored_fingerprint, stored_version, source, stale_projection, record).

    source ∈ {"injected", "db", "runtime_json_degraded", "none"}. When the DB
    and the runtime.json projection disagree, the DB wins and stale_projection
    is True (the file is a stale cache, truthfully reported).
    """
    if trust is not None:
        return (
            trust.get("package_fingerprint"),
            trust.get("package_version"),
            trust_source or "injected",
            False,
            trust,
        )
    db_rec = None
    if home is not None:
        try:
            from .runtime_trust_store import RuntimeTrustStore

            db_rec = RuntimeTrustStore(home).current()
        except Exception:
            db_rec = None
    if manifest is not None:
        json_m = manifest
    elif home is not None:
        from .runtime_provisioner import read_manifest

        json_m = read_manifest(home) or {}
    else:
        json_m = {}
    json_fp = json_m.get("package_fingerprint")
    json_ver = json_m.get("package_version")
    if db_rec and db_rec.get("package_fingerprint"):
        stale = bool(
            json_fp
            and (
                json_fp != db_rec["package_fingerprint"]
                or str(json_ver) != str(db_rec.get("package_version"))
            ),
        )
        return (db_rec["package_fingerprint"], db_rec.get("package_version"), "db", stale, db_rec)
    if json_fp:
        return (json_fp, json_ver, "runtime_json_degraded", False, None)
    return (None, None, "none", False, None)


def verify_package_integrity(
    home: Path | str | None = None,
    *,
    manifest: dict | None = None,
    current: dict | None = None,
    provenance: str | None = None,
    trust: dict | None = None,
    trust_source: str | None = None,
    interpreter_fp: str | None = None,
) -> dict:
    """Compare the CURRENT installed package + interpreter against the
    AUTHORITATIVE recorded trust. The canonical SQLite DB is the ONLY source
    that can grant remote trust; runtime.json is a projection (allows local
    startup, never remote). Returns {ok, provenance, status, mutable, drifted,
    interpreter_drift, unverified, remote_trustworthy, version, trust_source,
    stale_projection, reason}.
    """
    prov = provenance if provenance is not None else detect_provenance()

    # Editable is mutable by definition — short-circuit BEFORE the (relatively
    # expensive) full-package hash AND before any trust lookup, so dev file
    # edits never lock out local MCP/hooks and the hook budget is honored.
    # Doctrine: dev stays alive; remote stays suspicious.
    if prov == PROV_EDITABLE:
        return {
            "provenance": prov,
            "status": "dev",
            "version": package_version(),
            "ok": True,
            "mutable": True,
            "drifted": False,
            "interpreter_drift": False,
            "unverified": False,
            "remote_trustworthy": False,
            "trust_source": "live_provenance",
            "stale_projection": False,
            "reason": (
                "editable/dev install — MUTABLE; integrity not pinned; never remote-trustworthy"
            ),
        }
    # Resolve the stored trust FIRST (cheap: a SQLite read / file read) before
    # computing the expensive full-package fingerprint. When nothing is stored
    # to compare against, the current fingerprint cannot change the verdict
    # (unverified ⇒ local-ok, remote-False either way), so we skip the hash
    # entirely. This is law-preserving — the verdict is byte-identical — and it
    # makes the Outer Gate refusal path (which calls verify without a home, so
    # never has a stored row) and every first-run/degraded check faster.
    # Doctrine: faster refusal is good; this never turns unknown into allowed.
    stored, stored_ver, source, stale, rec = _resolve_trust(
        home,
        manifest=manifest,
        trust=trust,
        trust_source=trust_source,
    )
    if not stored:
        ver = (current or {}).get("version") if current is not None else package_version()
        return {
            "provenance": prov,
            "status": status_for_provenance(prov),
            "version": ver,
            "ok": True,
            "mutable": False,
            "drifted": False,
            "interpreter_drift": False,
            "unverified": True,
            "remote_trustworthy": False,
            "trust_source": source,
            "stale_projection": stale,
            "reason": (
                "no recorded package trust — unverified; run `aidocs runtime --record-package`"
            ),
        }
    # Something IS stored → we must know the package digest to compare for
    # drift. S1: served from the stat-keyed cache when the tree provably did
    # not change since its last FULL verification (see _current_fingerprint).
    cur = current if current is not None else _current_fingerprint(home, stored)
    base = {
        "provenance": prov,
        "status": status_for_provenance(prov),
        "version": cur.get("version"),
    }
    pkg_drift = cur["fingerprint"] != stored or str(cur.get("version")) != str(stored_ver)
    # Interpreter drift: only meaningful when the authoritative row carries an
    # interpreter fingerprint. Computed lazily so we never hash the interpreter
    # binary when there is nothing to compare against (hook-budget friendly).
    stored_interp = (rec or {}).get("interpreter_fingerprint")
    interp_drift = False
    if stored_interp:
        cur_interp = interpreter_fp if interpreter_fp is not None else _interpreter_fingerprint()
        interp_drift = bool(cur_interp and cur_interp != stored_interp)
    drifted = pkg_drift or interp_drift
    # ONLY the DB (source=="db") can grant remote trust, and only by an explicit
    # remote_trustworthy flag on the matched row. runtime.json (degraded) and
    # any drift can never make a package remote-trustworthy.
    remote = source == "db" and not drifted and bool((rec or {}).get("remote_trustworthy"))
    src_note = (
        "the canonical trust DB"
        if source == "db"
        else "the runtime.json projection (DB unavailable — degraded)"
    )
    if pkg_drift:
        reason = (
            f"package drift: installed law/data/version differ from "
            f"{src_note} — refusing (re-record via `aidocs runtime "
            f"--record-package` after a legitimate upgrade)"
        )
    elif interp_drift:
        reason = (
            "interpreter drift: running interpreter executable differs "
            "from the recorded trust row — refusing (swapped/tampered "
            "interpreter)"
        )
    elif stale:
        reason = "stale runtime.json projection (DB is authoritative)"
    else:
        reason = ""
    return {
        **base,
        "ok": (not drifted),
        "mutable": False,
        "drifted": drifted,
        "interpreter_drift": interp_drift,
        "unverified": False,
        "remote_trustworthy": remote,
        "trust_source": source,
        "stale_projection": stale,
        "reason": reason,
    }


def startup_integrity_gate(home: Path | str | None = None, **kw) -> dict:
    """The fail-closed check MCP/hook startup calls. ok=False ONLY on proven
    drift of a non-editable install; editable/unverified are allowed to run
    locally (but are not remote-trustworthy).
    """
    v = verify_package_integrity(home, **kw)
    return {**v, "ok": (not v.get("drifted"))}


def package_integrity_fields() -> dict:
    """The projection fields written into runtime.json (a CACHE — never the
    authority). The canonical copy lives in the runtime_trust DB. remote trust
    is only granted with a trusted basis (signature/release manifest), which we
    do not have yet — so a plain wheel records remote_trustworthy=False.
    """
    cur = compute_package_fingerprint()
    prov = detect_provenance()
    basis = has_trusted_basis()
    return {
        "package_fingerprint": cur["fingerprint"],
        "package_version": cur.get("version"),
        "package_provenance": prov,
        "package_status": status_for_provenance(prov, trusted_basis=basis),
        # The signed release is the root of trust, not the pip install method: a
        # NON-editable install whose signed manifest matches the running code is
        # remote-trustworthy (wheel OR copied tree). Editable is never trusted.
        "package_remote_trustworthy": (prov != PROV_EDITABLE and basis),
        "package_interpreter_fingerprint": _interpreter_fingerprint(),
        "package_files": cur["file_count"],
        "package_data_files": cur.get("data_files", 0),
        "package_mutable": (prov == PROV_EDITABLE),
        "package_recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def record_package_integrity(
    home: Path | str | None = None,
    *,
    source: str = "cli",
    actor: str | None = None,
    note: str | None = None,
) -> dict:
    """Record the current package/interpreter trust. CANONICAL write goes to the
    runtime_trust SQLite DB (an immutable, audited row); runtime.json is then
    refreshed as a PROJECTION/cache only. Returns the projection dict (for the
    CLI display + back-compat) augmented with the canonical record metadata.
    """
    from .runtime_provisioner import _write_manifest, read_manifest

    base = Path(home) if home else Path.home()
    fields = package_integrity_fields()

    # 1) Canonical authority: append an audited trust row to SQLite.
    rec: dict | None = None
    try:
        from .runtime_trust_store import RuntimeTrustStore

        rec = RuntimeTrustStore(base).record(
            {
                "interpreter_fingerprint": fields["package_interpreter_fingerprint"],
                "package_fingerprint": fields["package_fingerprint"],
                "package_version": fields["package_version"],
                "provenance": fields["package_provenance"],
                "status": fields["package_status"],
                "remote_trustworthy": fields["package_remote_trustworthy"],
            },
            source=source,
            actor=actor,
            note=note,
            payload={"files": fields["package_files"]},
        )
    except Exception:
        rec = None

    # 2) Projection/cache: runtime.json. Truthful about whether the canonical DB
    # write actually happened: if the DB write FAILED, the file is labelled
    # `projection_failed` (NOT `projection_of_db`) so nothing downstream mistakes
    # an authority-less file for a real recorded trust. Doctrine: a file may
    # project authority, it does not become authority.
    m = read_manifest(base) or {}
    m.update(fields)
    if rec is not None:
        m["package_trust_source"] = "projection_of_db"
        m["package_trust_db_recorded_at"] = rec.get("recorded_at")
        m["package_trust_db_id"] = rec.get("id")
    else:
        m["package_trust_source"] = "projection_failed"
        m["package_trust_db_recorded_at"] = None
        m["package_trust_db_id"] = None
        m["package_status"] = "unverified"  # no DB row ⇒ not recorded trust
    try:
        _write_manifest(base, m)
    except Exception:
        pass
    m["canonical_record"] = rec
    m["recorded"] = rec is not None
    return m


# #889: the variables that can make an interpreter import a package OTHER than
# its own. Named here so the rule has one home and reads as a deliberate axis
# rather than an ad-hoc pair of string literals at the spawn site.
_IMPORT_AXIS_ENV = frozenset({"PYTHONPATH", "PYTHONHOME"})


def _default_subprocess_runner(argv: list[str]) -> tuple[int, str, str]:
    import os
    import subprocess

    # #333 Phase 2: daemon runs console-less (pythonw); without this flag
    # every spawn allocates a NEW visible console window.
    # #345: routed through audited_run (ledger row per spawn).
    from .shell_egress_service import audited_run

    # #889 ROOT CAUSE. Every caller of this runner spawns a CHOSEN interpreter
    # to ask what THAT install looks like -- the entire purpose of
    # `verify_under_selected_interpreter` and `record_selected_interpreter_trust`.
    # PYTHONPATH outranks site-packages, so the deploy's
    # `PYTHONPATH=<repo>/mcp/server` (deploy_aidocs_gate.sh step 5c) was
    # inherited by the spawn and made the RUNTIME interpreter import
    # `aidocs_mcp` FROM THE DEV CHECKOUT, read provenance as editable, and
    # short-circuit to "no drift" WITHOUT HASHING ANYTHING. The trust re-record
    # was then skipped as unnecessary, and the hook -- which carries no
    # PYTHONPATH -- hashed the real wheel and refused every call. That is the
    # `--record-package` treadmill, and it is why choosing the interpreter is
    # not enough: the environment must not be able to redirect its imports.
    #
    # Scrub the IMPORT AXIS ONLY. PATH, TEMP and the operator's own settings
    # must survive, or the spawn breaks in ways far harder to diagnose than the
    # bug being fixed.
    env = {k: v for k, v in os.environ.items() if k not in _IMPORT_AXIS_ENV}

    p = audited_run(
        argv,
        fingerprint=("package_integrity.py", "_default_subprocess_runner", "subprocess.run"),
        reason="package-integrity-runner",
        run=lambda *a, **kw: subprocess.run(*a, **kw),
        capture_output=True,
        text=True,
        timeout=180,
        env=env,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    return p.returncode, p.stdout or "", p.stderr or ""


def _same_interpreter(a: str | None, b: str | None) -> bool:
    import os

    if not a or not b:
        return False
    try:
        return os.path.realpath(a) == os.path.realpath(b)
    except Exception:
        return str(a) == str(b)


def record_selected_interpreter_trust(
    home: Path | str | None,
    python_path: str | None,
    *,
    source: str = "setup",
    runner=None,
    record_home: Path | str | None = None,
) -> dict:
    """Record trust for the SELECTED interpreter that host adapters (.mcp.json /
    Claude hooks / Codex hooks) will actually launch — NOT necessarily the
    Python process running setup. This closes the setup split-brain that left a
    trust row fingerprinting setup's ambient interpreter while the hosts launch
    a different owned runtime (→ interpreter_drift on first MCP start).

    * selected == current process → record in-process.
    * selected != current process → invoke the SELECTED runtime to record ITS
      OWN interpreter+package (`python -m aidocs_mcp.cli runtime
      --record-package --source <source>`), then CONFIRM a row exists in the
      authoritative DB (we trust the DB, not the subprocess's word).

    ``record_home`` pins WHICH store the subprocess writes into (`--home P`).
    Leave it None — the historical behaviour — to let the CLI auto-detect the
    gate-root, which is right for setup, where the caller does not know the
    layout. Pass it when the caller ALREADY KNOWS the home it just provisioned
    into: the confirmation below reads ``RuntimeTrustStore(base)``, so letting
    the subprocess re-guess a different home would make a successful record
    report as "no trust row was recorded" (the C.17 mismatch, inverted).

    Returns {recorded: bool, method, reason}. Never raises. On failure the
    caller marks setup trust truthfully UNRECORDED (local startup still works,
    remote stays refused) — it does not fabricate a row.
    """
    import sys

    base = Path(home) if home else Path.home()
    if _same_interpreter(python_path, sys.executable) or not python_path:
        try:
            m = record_package_integrity(base, source=source)
            return {
                "recorded": bool(m.get("recorded")),
                "method": "in_process",
                "reason": "" if m.get("recorded") else "db_write_failed",
            }
        except Exception as exc:
            return {"recorded": False, "method": "in_process", "reason": repr(exc)}
    argv = [
        str(python_path),
        "-m",
        "aidocs_mcp.cli",
        "runtime",
        "--record-package",
        "--source",
        source,
    ]
    if record_home is not None:
        argv += ["--home", str(record_home)]
    run = runner or _default_subprocess_runner
    try:
        code, out, err = run(argv)
    except Exception as exc:
        return {
            "recorded": False,
            "method": "selected_runtime",
            "reason": f"could not launch selected runtime: {exc!r}",
        }
    if code != 0:
        return {
            "recorded": False,
            "method": "selected_runtime",
            "reason": (f"selected runtime record exited {code}: {(err or out)[:200]}"),
        }
    # Confirm against the authoritative DB — the subprocess CLAIMING success is
    # not enough; only a real row counts.
    try:
        from .runtime_trust_store import RuntimeTrustStore

        rec = RuntimeTrustStore(base).current()
    except Exception:
        rec = None
    if not rec:
        return {
            "recorded": False,
            "method": "selected_runtime",
            "reason": "selected runtime ran but no trust row was recorded",
        }
    return {"recorded": True, "method": "selected_runtime", "reason": ""}


# ── end-to-end trust-chain proof (setup report + doctor) ─────────────────
def _norm_path(p) -> str | None:
    return str(p).replace("\\", "/") if p else None


def _read_json_file(path) -> dict | None:
    try:
        return json.loads(Path(path).read_text("utf-8"))
    except Exception:
        return None


def _interp_from_hook_cmd(cmd: str | None) -> str | None:
    """`<interp> -m aidocs_mcp.claude_hook` → `<interp>` — and the #616
    shim form `<interp> <...>/aidocs_mcp_claude_hook_shim.py` likewise."""
    if not cmd:
        return None
    i = cmd.find(" -m aidocs_mcp")
    if i <= 0:
        from .claude_hooks_install import SHIM_BASENAME

        k = cmd.find(SHIM_BASENAME)
        if k > 0:
            i = cmd.rfind(" ", 0, k)
    return (cmd[:i] if i > 0 else cmd).strip()


def _mcp_command_from(project_root, home=None) -> str | None:
    """The interpreter the project's aidocs MCP entry EXECUTES.

    #1202: an entry naming the generation-following launcher (`aidocs-python`)
    executes the CURRENT generation's python, so that is what is compared --
    the same governing runtime reached through one audited hop, never a
    looser equality. A launcher whose generation cannot resolve answers the
    launcher path, which then honestly fails the comparison.
    """
    if not project_root:
        return None
    d = _read_json_file(Path(project_root) / ".mcp.json")
    if not isinstance(d, dict):  # missing/unreadable .mcp.json
        return None
    try:
        entry = d["mcpServers"]["aidocs"]
        command = entry["command"]
    except Exception:
        return None
    # #1202: launcher hop is an exact-file equivalence, not a trust widening.
    # It answers the current generation's python only for our byte-identical
    # launcher at the generated path over a sealed current generation; the
    # caller still compares that against the SAME selected interpreter.
    try:
        from .runtime_launchers import effective_interpreter

        args = entry.get("args") if isinstance(entry.get("args"), list) else []
        return effective_interpreter(command, args, home)
    except Exception:  # noqa: BLE001 -- the proof reports, it never crashes
        return command


def _mcp_entry_is_static_shim(project_root, home=None) -> bool:
    """Is the project's aidocs MCP entry EXACTLY the static stdio shim (#1202)?"""
    if not project_root:
        return False
    d = _read_json_file(Path(project_root) / ".mcp.json")
    if not isinstance(d, dict):  # missing/unreadable .mcp.json
        return False
    try:
        entry = d["mcpServers"]["aidocs"]
        from .runtime_launchers import is_static_shim_entry

        args = entry.get("args") if isinstance(entry.get("args"), list) else []
        return bool(is_static_shim_entry(entry.get("command"), args, home))
    except Exception:  # noqa: BLE001 -- the proof reports, it never crashes
        return False


def _hook_command_in(obj) -> str | None:
    """Walk an arbitrary hooks JSON tree for the first command that launches the
    aidocs claude_hook.
    """
    if isinstance(obj, dict):
        c = obj.get("command")
        # Both launcher shapes are ours: the module form and the #616
        # fail-closed shim form (whose basename carries the marker).
        if isinstance(c, str) and (
            "aidocs_mcp.claude_hook" in c or "aidocs_mcp_claude_hook_shim" in c
        ):
            return c
        for v in obj.values():
            r = _hook_command_in(v)
            if r:
                return r
    elif isinstance(obj, list):
        for v in obj:
            r = _hook_command_in(v)
            if r:
                return r
    return None


def verify_under_selected_interpreter(
    home: Path | str | None,
    python_path: str | None,
    *,
    runner=None,
) -> dict:
    """The gate's verdict AS THE SELECTED INTERPRETER SEES IT (#889).

    `verify_package_integrity` answers about the install it is RUNNING IN. That
    makes it useless to any caller whose own process is not the one being
    governed -- and the deploy is exactly such a caller: it drives the refresh
    under the DEV venv, where provenance is `dev_editable`, the check
    short-circuits as "MUTABLE; integrity not pinned", and `drifted` is False
    unconditionally. A caller reading that gets a confident answer about the
    wrong install, which is worse than no answer.

    Same shape and same reason as `_check_selected_import` and
    `record_selected_interpreter_trust`: in-process when the selected
    interpreter IS this one, a subprocess otherwise.

    Returns {drifted, checked, reason, provenance, trust_source}. NEVER raises.
    `checked` is False when the verdict could not be obtained at all -- callers
    must not read that as "clean", which is the whole lesson of this item.
    """
    import sys

    base = Path(home) if home else Path.home()
    if not python_path or _same_interpreter(python_path, sys.executable):
        try:
            v = verify_package_integrity(base) or {}
        except Exception as exc:  # noqa: BLE001
            return {"drifted": False, "checked": False, "reason": repr(exc)}
        return {
            "drifted": bool(v.get("drifted")),
            "checked": True,
            "reason": str(v.get("reason") or ""),
            "provenance": v.get("provenance"),
            "trust_source": v.get("trust_source"),
            # #889: a caller cannot tell "the row matched" from "there was no
            # row" or "editable, so no row was ever consulted" using `drifted`
            # alone -- all three report False. Carry the gate's OWN flags so no
            # caller has to re-derive a verdict the gate already reached.
            "unverified": bool(v.get("unverified")),
            "mutable": bool(v.get("mutable")),
            "method": "in_process",
        }

    code_s = (
        "import json,sys;from pathlib import Path;"
        "from aidocs_mcp.package_integrity import verify_package_integrity as v;"
        "r=v(Path(sys.argv[1])) or {};"
        "sys.stdout.write(json.dumps({'drifted':bool(r.get('drifted')),"
        "'reason':str(r.get('reason') or ''),'provenance':r.get('provenance'),"
        "'trust_source':r.get('trust_source'),"
        "'unverified':bool(r.get('unverified')),'mutable':bool(r.get('mutable'))}))"
    )
    run = runner or _default_subprocess_runner
    try:
        code, out, err = run([str(python_path), "-c", code_s, str(base)])
    except Exception as exc:  # noqa: BLE001
        return {"drifted": False, "checked": False, "reason": repr(exc)}
    if code != 0:
        return {"drifted": False, "checked": False, "reason": (err or out)[:200]}
    try:
        parsed = json.loads(out)
    except Exception:  # noqa: BLE001
        return {"drifted": False, "checked": False, "reason": "bad verify output"}
    parsed["checked"] = True
    parsed["method"] = "subprocess"
    return parsed


def verify_release_under_selected_interpreter(
    python_path: str | None,
    *,
    pkg_dir: Path | str | None = None,
    runner=None,
) -> dict:
    """The SIGNED-RELEASE verdict as the SELECTED INTERPRETER sees it (#914).

    THE SIBLING ABOVE ANSWERS THE WRONG QUESTION FOR THE RELEASE AXIS.
    `verify_under_selected_interpreter` asks whether the installed bytes match
    the recorded TRUST ROW. This asks whether they match their ED25519-SIGNED
    MANIFEST -- a different and stronger claim, and the only proof the release
    axis carries.

    WHY IT HAS TO CROSS THE INTERPRETER BOUNDARY, which is the entire reason
    this exists rather than a direct `verify_release()` call. `verify_release`
    resolves the package of the process it runs in. When the deploy drives a
    refresh it runs under the DEV venv, so an in-process call would verify the
    DEV CHECKOUT and report confidently about an install nobody is governed by.
    That is exactly the mistake #889 made three times in one day -- see its
    ROUND 2 and ROUND 3 notes in runtime_refresh -- and it is why
    `_sync_package_trust` cannot simply be extended to the release axis today.

    `pkg_dir` is normally LEFT UNSET, and that is deliberate: each interpreter
    then resolves ITS OWN package, which is the whole point. Pass it only to
    verify a specific tree (tests, or a pulled artefact before it is installed).

    Returns {ok, checked, reason, commit, version, fingerprint, sig_fingerprint,
    build_number, vendored, method}. NEVER raises.

    `checked=False` MEANS NO VERDICT WAS OBTAINED AND MUST NEVER READ AS `ok`.
    That is this file's oldest lesson: `ok=False` with `checked=False` is "we
    could not ask", while `ok=False` with `checked=True` is "we asked and the
    signature did not verify". A caller that collapses them turns an unanswered
    question into a refusal -- or, far worse in the other direction, an
    unanswered question into a pass.

    `vendored` is carried through because #913 puts the vendored-tree
    fingerprints in the SAME signed manifest: a caller deciding whether to trust
    a release-axis install needs the signature verdict and the vendored claim
    from one authenticated source, not two.
    """
    import sys

    def _shape(trust, *, method: str) -> dict:
        return {
            "ok": bool(getattr(trust, "ok", False)),
            "checked": True,
            "reason": str(getattr(trust, "reason", "") or ""),
            "commit": getattr(trust, "commit", None),
            "version": getattr(trust, "version", None),
            "fingerprint": getattr(trust, "fingerprint", None),
            "sig_fingerprint": getattr(trust, "sig_fingerprint", None),
            "build_number": getattr(trust, "build_number", None),
            "vendored": getattr(trust, "vendored", None),
            "method": method,
        }

    if not python_path or _same_interpreter(python_path, sys.executable):
        try:
            # Lazy import: release_trust imports THIS module, so a module-level
            # import here would close the cycle.
            from .release_trust import verify_release

            return _shape(
                verify_release(Path(pkg_dir) if pkg_dir else None),
                method="in_process",
            )
        except Exception as exc:  # noqa: BLE001 - a non-answer, never a pass
            return {"ok": False, "checked": False, "reason": repr(exc)}

    # argv[1] is the pkg_dir or "" for "resolve your own" -- passing the empty
    # string rather than omitting the argument keeps the child's argv shape
    # fixed, so a missing value can never shift the meaning of a position.
    code_s = (
        "import json,sys;from pathlib import Path;"
        "from aidocs_mcp.release_trust import verify_release as v;"
        "p=sys.argv[1];r=v(Path(p) if p else None);"
        "sys.stdout.write(json.dumps({'ok':bool(getattr(r,'ok',False)),"
        "'reason':str(getattr(r,'reason','') or ''),"
        "'commit':getattr(r,'commit',None),'version':getattr(r,'version',None),"
        "'fingerprint':getattr(r,'fingerprint',None),"
        "'sig_fingerprint':getattr(r,'sig_fingerprint',None),"
        "'build_number':getattr(r,'build_number',None),"
        "'vendored':getattr(r,'vendored',None)}))"
    )
    run = runner or _default_subprocess_runner
    try:
        code, out, err = run([str(python_path), "-c", code_s, str(pkg_dir or "")])
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "checked": False, "reason": repr(exc)}
    if code != 0:
        return {"ok": False, "checked": False, "reason": (err or out)[:200]}
    try:
        parsed = json.loads(out)
    except Exception:  # noqa: BLE001
        return {"ok": False, "checked": False, "reason": "bad release-verify output"}
    parsed["checked"] = True
    parsed["method"] = "subprocess"
    return parsed


def _check_selected_import(python_path, *, expected_version=None, runner=None) -> dict:
    """Confirm the SELECTED interpreter can import aidocs_mcp at the expected
    version. In-process when it IS the current interpreter, else a subprocess.
    """
    import sys

    if not python_path or _same_interpreter(python_path, sys.executable):
        return {"ok": True, "version": package_version(), "method": "in_process"}
    code_s = (
        "import json,sys;import aidocs_mcp;"
        "sys.stdout.write(json.dumps({'version': "
        "getattr(aidocs_mcp,'__version__',None)}))"
    )
    run = runner or _default_subprocess_runner
    try:
        code, out, err = run([str(python_path), "-c", code_s])
    except Exception as exc:
        return {"ok": False, "version": None, "reason": repr(exc)}
    if code != 0:
        return {"ok": False, "version": None, "reason": (err or out)[:200]}
    try:
        return {"ok": True, "version": json.loads(out).get("version"), "method": "subprocess"}
    except Exception:
        return {"ok": False, "version": None, "reason": "bad import output"}


def prove_trust_chain(
    home=None,
    project_root=None,
    *,
    python_path=None,
    expected_version=None,
    mcp_command=None,
    claude_command=None,
    codex_command=None,
    interpreter_fp=None,
    import_result=None,
    runner=None,
) -> dict:
    """Prove the selected-runtime trust chain end-to-end:
      1. every host adapter EXECUTES the selected governing runtime — .mcp.json
         and Codex by naming it directly, the Claude hook either directly or
         through the stable launcher + fail-closed shim (see below);
      2. the selected runtime imports the expected aidocs_mcp version;
      3. the runtime_trust DB row's interpreter fingerprint == the selected
         executable's fingerprint;
      4. runtime.json is only a labelled projection (projection_of_db), never
         authority;
      5. first MCP startup under the selected runtime does NOT hit
         interpreter_drift (nor package drift).
    If trust was never recorded (no DB row) or the projection is
    projection_failed, the proof is truthfully `degraded`/`trust_unrecorded` —
    it never claims a chain it cannot show.

    LINK 1 USED TO BE A PATH EQUALITY, and #925k repealed that without telling
    this function (#1047). Once runtime generations exist the Claude hook entry
    must NOT name the governing runtime: a generation directory is removable by
    design, and a host entry pointing at a collected one cannot start at all —
    no shim can rescue a process that never runs. So the host names a stable,
    non-prunable launcher and the fail-closed shim reads the activation pointer
    and delegates INTO the verified generation.

    The consequence of leaving the old equality here was not cosmetic: a
    CORRECT generations install wrote the right stable entry, failed its own
    theorem about it, and `aidocs setup` exited 1.

    WHAT IS STILL FORBIDDEN IS UNCHANGED, and is the actual split-brain this
    link exists to catch: trust recorded for one governing interpreter while
    the host executes a DIFFERENT one that AIDOCS never verified. `delegated`
    is not that — it is the same governing runtime reached through one
    audited hop. The judgment lives in
    `claude_hooks_install.judge_hook_launcher`, shared with the installer, the
    passive repair and both health surfaces, so this proof cannot drift from
    what the writers actually write.
    """
    from .runtime_provisioner import read_manifest, runtime_fingerprint

    base = Path(home) if home else Path.home()
    sel_norm = _norm_path(python_path)

    # 1) host-config interpreter equality
    mcp_static_shim = False
    if mcp_command is None:
        mcp_command = _mcp_command_from(project_root, base)
        mcp_static_shim = _mcp_entry_is_static_shim(project_root, base)
    if claude_command is None:
        claude_command = _hook_command_in(_read_json_file(base / ".claude" / "settings.json") or {})
    if codex_command is None:
        codex_command = _hook_command_in(_read_json_file(base / ".codex" / "hooks.json") or {})
    adapters = {
        "mcp": _norm_path(mcp_command),  # IS the interp
        # Hook commands may pin the pythonw.exe windowless shim (#333A);
        # identity-compare its console sibling — the recorded interpreter.
        "claude": _norm_path(_console_sibling(_interp_from_hook_cmd(claude_command))),
        "codex": _norm_path(_console_sibling(_interp_from_hook_cmd(codex_command))),
    }
    present = {k: v for k, v in adapters.items() if v}
    # THE CLAUDE ADAPTER IS JUDGED BY ROLE, NOT BY STRING EQUALITY (#1047).
    # It is the one adapter with something that can delegate for it, so
    # "different path" and "different governing runtime" stopped being the same
    # statement the moment generations existed. mcp and codex keep the plain
    # equality: nothing delegates for the module form, so naming anything else
    # there really does mean an unverified interpreter runs.
    from .claude_hooks_install import judge_hook_launcher

    claude_verdict = (
        judge_hook_launcher(claude_command, python_path, home=base)
        if claude_command
        else None
    )
    # #1202 (design decision B): an entry running EXACTLY the static stdlib
    # stdio shim governs nothing -- it relays JSON-RPC to the daemon, whose own
    # runtime is what the rest of this proof verifies. Like the hook launcher
    # above it is judged by ROLE, and only by exact-file equivalence (fixed
    # path, byte-identical shim + companion, the stable interpreter that would
    # be written today). Any deviation is still a plain-equality mismatch.
    mismatches: dict[str, str | None] = {
        k: v
        for k, v in present.items()
        if k != "claude" and v != sel_norm and not (k == "mcp" and mcp_static_shim)
    }
    if claude_verdict is not None and not claude_verdict["governed"]:
        mismatches["claude"] = adapters["claude"]

    def _claude_status() -> str:
        if claude_verdict is None:
            return "absent"
        if not claude_verdict["governed"]:
            return "mismatched"
        # An entry that governs but cannot survive generation GC is NOT a trust
        # failure — the shim delegates to the verified generation today. It is a
        # LIFETIME defect, reported as itself so a reader is sent to the right
        # remedy (converge the entry) instead of the wrong one (reprovision the
        # runtime). The health surfaces refuse to call it healthy; this proof
        # refuses to call it a split brain.
        return "matched" if claude_verdict["durable"] else claude_verdict["role"]

    statuses = {
        k: ("matched" if v == sel_norm else "mismatched") if v else "absent"
        for k, v in adapters.items()
        if k != "claude"
    }
    statuses["claude"] = _claude_status()
    if mcp_static_shim:
        statuses["mcp"] = "matched"
    path_eq = {
        "mcp_role": "static_shim" if mcp_static_shim else ("absent" if not adapters["mcp"] else "interpreter"),
        "ok": (not mismatches),
        "proven": bool(present),
        "selected": sel_norm,
        "statuses": statuses,
        **adapters,
        "mismatches": mismatches,
        "claude_role": (claude_verdict or {}).get("role", "absent"),
        "claude_governed": bool((claude_verdict or {}).get("governed")),
        "claude_durable": bool((claude_verdict or {}).get("durable")),
    }

    # 2) selected runtime imports expected aidocs_mcp version
    if import_result is None:
        import_result = _check_selected_import(
            python_path,
            expected_version=expected_version,
            runner=runner,
        )
    imp_ok = bool(import_result.get("ok")) and (
        expected_version is None or str(import_result.get("version")) == str(expected_version)
    )
    imports = {
        "ok": imp_ok,
        "version": import_result.get("version"),
        "expected": expected_version,
        "reason": import_result.get("reason", ""),
    }

    # 3) DB row interpreter fingerprint == selected executable fingerprint
    row = None
    try:
        from .runtime_trust_store import RuntimeTrustStore

        row = RuntimeTrustStore(base).current()
    except Exception:
        row = None
    trust_recorded = row is not None
    sel_fp = interpreter_fp if interpreter_fp is not None else runtime_fingerprint(python_path)
    db_fp = (row or {}).get("interpreter_fingerprint")
    db_match = bool(trust_recorded and db_fp and sel_fp and db_fp == sel_fp)
    db_interp = {"ok": db_match, "db_fp": db_fp, "selected_fp": sel_fp}

    # 4) runtime.json is a labelled projection only
    man = read_manifest(base) or {}
    label = man.get("package_trust_source")
    proj = {
        "ok": (label == "projection_of_db"),
        "label": label,
        "degraded": (label == "projection_failed"),
    }

    # 5) first MCP startup under the selected runtime: no interpreter/package drift
    sim = (
        verify_package_integrity(
            base,
            current={
                "fingerprint": (row or {}).get("package_fingerprint"),
                "version": (row or {}).get("package_version"),
            },
            provenance=(row or {}).get("provenance"),
            interpreter_fp=sel_fp,
        )
        if trust_recorded
        else {"interpreter_drift": False, "drifted": True}
    )
    no_drift = {
        "ok": (not sim.get("interpreter_drift") and not sim.get("drifted")),
        "interpreter_drift": bool(sim.get("interpreter_drift")),
    }

    degraded = (not trust_recorded) or proj["degraded"]
    ok = bool(
        path_eq["ok"]
        and imports["ok"]
        and db_interp["ok"]
        and proj["ok"]
        and no_drift["ok"]
        and trust_recorded,
    )
    if not trust_recorded:
        reason = "trust_unrecorded: no runtime_trust DB row for the selected runtime"
    elif proj["degraded"]:
        reason = "degraded: runtime.json is projection_failed (DB write failed)"
    elif not ok:
        reason = "trust chain incomplete (see per-check results)"
    else:
        reason = ""
    return {
        "ok": ok,
        "trust_recorded": trust_recorded,
        "degraded": degraded,
        "reason": reason,
        "checks": {
            "path_equality": path_eq,
            "selected_imports_expected": imports,
            "db_interpreter_matches": db_interp,
            "runtime_json_is_projection": proj,
            "no_interpreter_drift": no_drift,
        },
    }
