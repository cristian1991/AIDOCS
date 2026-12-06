"""Run gate-side ai_run / ai_test inside the Anthropic Sandbox Runtime (SRT).

A1 of the SRT plan (.MEMORY/sessions/ubermega/PLAN-srt-and-rust-core-2026-11-13.md,
track A). Linux only, opt-in per project (run.sandbox, default off), fail
closed.

WHAT THIS MODULE OWNS
  - The preflight that refuses the run when any prerequisite is missing:
    platform, effective uid, the toolchain (Node >= 22.12, the pinned SRT
    release, bwrap, socat, ripgrep and the apply-seccomp helper, all
    root-owned), the root-owned frozen policy template and its pinned sha256,
    the delegated cgroup v2 subtree, and a canary run proving that a write
    outside the work dir fails, a write inside succeeds and a loopback connect
    fails. SRT only warns when the seccomp helper is absent; this refuses.
  - Rendering the per-run policy: mode 0444, in a private directory outside
    every path the sandbox may write.
  - The minimal environment handed to SRT (allowlist, never a blocklist).
  - The per-run cgroup (memory.max, memory.swap.max=0, pids.max, cpu.max,
    memory.oom.group=1) and the post-exit verdict. An OOM or pids-limit hit
    becomes resource_limit with a non-zero status, never success; accounting
    that cannot be read is sandbox_failed, also non-zero.

WHAT IT DOES NOT OWN: spawning. code_runner_detached keeps the one Popen
(audited_popen, start_new_session, killpg on timeout). This module returns a
plan (argv, env, cwd) or a refusal. Once a project opted in there is no
unsandboxed path, no override flag and no environment switch: the module
never reads the process environment except as the base_env the caller passes
for filtering.

THE INVOCATION. Always [node, cli.js, --settings, <rendered policy>, -c,
<script>], prefixed by a two-line /bin/sh attach step that writes its own pid
into the run cgroup and exec()s node (so the run pid IS the SRT node
process). A0 showed argv without -- or -c breaks, so -c is the only shape.

PROCESS LIFETIME: WHICH LAYER COVERS WHAT. SRT does not fix process lifetime
and nothing here assumes it does.
  1. start_new_session + killpg (code_runner_detached / process_lifetime):
     the process group holds node, the SRT proxy helpers and bwrap. Timeout
     and kill_run signal the whole group.
  2. The bwrap PID namespace (SRT): a setsid() grandchild leaves the process
     group but not the namespace, and dies with the namespace init.
  3. cgroup.kill (this module, finalize): once the run returns, anything left
     in the run cgroup is killed regardless of session, group or parent. This
     covers an outer proxy that crashed and orphaned its helpers, and anything
     that slipped past 1 and 2. The count lands in the log note.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform as _platform
import posixpath
import re
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, NamedTuple

_WIN_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0

# -- pinned facts -------------------------------------------------------------

#: The SRT release A0 measured (anthropics/sandbox-runtime). Any other version
#: is refused until it has been measured again.
SRT_PINNED_VERSION = "0.0.83"
NODE_MIN_VERSION = (22, 12, 0)
#: Bun is accepted as the runtime for cli.js only when the operator configures
#: it, and only after the srt_integration suite passes under it: SRT drives
#: Node child_process, net and proxy APIs, and Bun parity there is unproven.
BUN_MIN_VERSION = (1, 1, 0)
_RUNTIME_KINDS = {"node": NODE_MIN_VERSION, "nodejs": NODE_MIN_VERSION, "bun": BUN_MIN_VERSION}

#: Root-owned install locations. Paths are fixed here (reviewed code), never
#: taken from PATH, config or tool arguments.
SRT_INSTALL_ROOT = Path("/opt/aidocs/srt")
SRT_PACKAGE_DIR = SRT_INSTALL_ROOT / "node_modules" / "@anthropic-ai" / "sandbox-runtime"
#: The JS runtime that executes cli.js. Node is what A0 proved, and the gate
#: already ships Node >= 22.12 at /usr/bin/node. An operator may point a
#: root-owned RUNTIME_CONFIG ({"js_runtime": "/abs/path"}) at another runtime.
DEFAULT_JS_RUNTIME = Path("/usr/bin/node")
NODE_BIN = DEFAULT_JS_RUNTIME
POLICY_DIR = Path("/etc/aidocs/srt/profiles")
RUNTIME_CONFIG = Path("/etc/aidocs/srt/runtime.json")

#: What SRT itself resolves helpers through. Never the project venv: a file
#: planted in a workspace bin dir must not stand in for bwrap outside the box.
SYSTEM_PATH = "/usr/local/bin:/usr/bin:/bin"
REQUIRED_TOOLS = ("bwrap", "socat", "rg")
SECCOMP_HELPER_CANDIDATES = (
    "vendor/seccomp/{arch}/apply-seccomp",
    "dist/vendor/seccomp/{arch}/apply-seccomp",
)
_ARCH_DIRS = {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64", "arm64": "arm64"}

SANDBOX_UNAVAILABLE = "sandbox_unavailable"
SANDBOX_FAILED = "sandbox_failed"
SANDBOX_MODES = ("off", "ai_test", "all")

#: 128 + SIGKILL: what the kernel OOM killer delivers. Used only when the run
#: itself exited 0 after a limit hit, so the status can never read as success.
RESOURCE_LIMIT_EXIT_CODE = 137
#: The attach step exits 125 when it cannot join the run cgroup.
SANDBOX_FAILED_EXIT_CODE = 125

SANDBOX_DIRNAME = ".aidocs-sandbox"
CANARY_INSIDE_NAME = "aidocs-canary-inside"
CANARY_OUTSIDE_NAME = "aidocs-canary-outside"
CANARY_TTL_SECONDS = 600
CANARY_TIMEOUT_SECONDS = 60
PROBE_TIMEOUT_SECONDS = 15
CGROUP_CONTROLLERS = ("cpu", "memory", "pids")
CGROUP_REQUIRED_FILES = ("memory.events", "pids.events", "cpu.stat", "cgroup.procs", "cgroup.kill")

#: Joins the run cgroup, then becomes node. Race-free: the pid is in the
#: cgroup before anything it starts exists. A failed join never execs.
CGROUP_ATTACH_SCRIPT = (
    "echo $$ > \"$1\" || { echo \"[aidocs-sandbox] sandbox_failed: could not join "
    "the run cgroup\" >&2; exit 125; }; shift; exec \"$@\""
)

#: Linux sun_path is 108 bytes including the NUL. SRT 0.0.83 binds its HTTP
#: and SOCKS bridges at join(os.tmpdir(), "claude-socks-<16 hex>.sock")
#: (linux-sandbox-utils.js, initializeLinuxNetworkBridge), and os.tmpdir()
#: follows TMPDIR. A TMPDIR inside a deep work dir overflows it and SRT dies
#: with "Failed to create bridge sockets" (found on the gate), so SRT gets its
#: own short per-run TMPDIR and the sandboxed command keeps the work-dir one.
SUN_PATH_MAX = 107
_SRT_SOCKET_NAME = "claude-socks-" + "0" * 16 + ".sock"

_PATH_VAR = "PATH"
#: First line of every sandboxed script: the venv-aware search path, set
#: INSIDE the box (SRT itself ran with SYSTEM_PATH).
INNER_PATH_PREFIX = f"export {_PATH_VAR}="
#: Second line: the command TMPDIR (inside the work dir), set INSIDE the box.
INNER_TMP_PREFIX = "export TMPDIR="


class SandboxProfile(NamedTuple):
    """One frozen profile: its template pin and its cgroup limits."""

    name: str
    template_sha256: str
    memory_max: int
    pids_max: int
    cpu_max: str


#: Pins are the sha256 of mcp/scripts/srt/<name>.json, installed root-owned
#: at POLICY_DIR/<name>.json. test_c7_repo_templates_match_pins holds them to
#: the repo copies, so a template edit without a pin edit fails in CI.
PROFILES: dict[str, SandboxProfile] = {
    "ai_test": SandboxProfile(
        "ai_test",
        "aa2646ac04e3a6aecaae3c7f0da7fa03a615cf18741a828e74f75071d1a4db04",
        4 * 1024**3,
        1024,
        "200000 100000",
    ),
    "ai_run": SandboxProfile(
        "ai_run",
        "aa2646ac04e3a6aecaae3c7f0da7fa03a615cf18741a828e74f75071d1a4db04",
        2 * 1024**3,
        512,
        "100000 100000",
    ),
}

#: Keys that may be copied from the caller environment. Everything else is
#: dropped: tokens, sockets, proxies, preload hooks, NODE_OPTIONS.
ENV_ALLOWLIST: tuple[str, ...] = (
    "LANG",
    "LANGUAGE",
    "LC_ALL",
    "LC_CTYPE",
    "LC_MESSAGES",
    "LC_COLLATE",
    "LC_NUMERIC",
    "LC_TIME",
    "TERM",
    "TZ",
    "NO_COLOR",
    "FORCE_COLOR",
    "CI",
    "VIRTUAL_ENV",
    "PYTHONPATH",
    # ai_test's exact-tree pin (test_runner.IMPORT_ROOT_ENV): a path, never a
    # secret. Without it the in-run check in tests/conftest.py could never
    # fire inside the sandbox, which is exactly where gate reviews run.
    "AIDOCS_EXPECT_IMPORT_ROOT",
    "PYTHONDONTWRITEBYTECODE",
    "PYTHONUNBUFFERED",
    "PYTHONIOENCODING",
    "PYTHONHASHSEED",
    "PYTHONUTF8",
    "PYTEST_ADDOPTS",
    "JAVA_HOME",
)
#: Keys this module sets itself.
ENV_FIXED_KEYS: tuple[str, ...] = (
    "PATH",
    "HOME",
    "TMPDIR",
    "TMP",
    "TEMP",
    "XDG_CACHE_HOME",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "SHELL",
    "LANG",
)
#: Defence in depth over the allowlist: a secret-looking name never survives,
#: even if someone later adds it to ENV_ALLOWLIST.
_SECRET_NAME = re.compile(r"(TOKEN|SECRET|PASSW|CREDENTIAL|API_?KEY|PRIVATE|AUTH|COOKIE|SESSION)", re.I)
_PROXY_NAME = re.compile(r"_proxy$", re.I)

#: Template settings that would hollow the box out. Refused wherever they
#: appear in the document, at any depth.
_FORBIDDEN_TRUE_KEYS = frozenset(
    {
        "allowAllUnixSockets",
        "enableWeakerNestedSandbox",
        "allowNestedUserNamespaces",
        "disabled",
        "allowLocalBinding",
    }
)

#: Project paths hidden from reads inside the box. SRT 0.0.83 documents that
#: a denyRead more specific than the allowRead region around it stays denied
#: (README line 119), so these hold even though the work dir is allowRead.
#: On Linux a read-denied DIRECTORY appears inside the box as an EMPTY,
#: WRITABLE tmpfs (README line 564): writes there land in the tmpfs and never
#: reach the host .MEMORY. A denied path that does not exist when the command
#: is wrapped hides nothing (README line 585), hence REQUIRED_PROTECTED and
#: the post-run watch on absent PROTECTED_WRITE paths.
PROTECTED_READ: tuple[str, ...] = (".MEMORY", ".env")
#: Project paths the box must never write, rename or unlink: the authority
#: store (.MEMORY: sqlite DB, WAL, SHM), secrets, and every place that makes
#: code run OUTSIDE the box later (git hooks and config, host agent hooks and
#: MCP config). Listed as literal denyWrite entries; SRT takes no write
#: patterns on Linux.
_CLAUDE = ".claude" + "/"
PROTECTED_WRITE: tuple[str, ...] = (
    ".MEMORY",
    ".env",
    ".git/hooks",
    ".git/config",
    _CLAUDE + "settings.json",
    _CLAUDE + "settings.local.json",
    _CLAUDE + "hooks",
    ".mcp.json",
)
#: What SRT 0.0.83 itself always denies at the cwd (sandbox-utils.js
#: DANGEROUS_FILES / getDangerousDirectories, plus .git/hooks and .git/config).
#: For a target that does not exist, bwrap creates an empty placeholder on
#: the host at its first missing component, and SRT removes it when it exits
#: normally. PROTECTED_WRITE must never hold a DIRECTORY that one of these
#: lives under: making that dir read-only makes the placeholder uncreatable
#: and bwrap refuses to start (found on the gate with .claude).
SRT_MANDATORY_DENY: tuple[str, ...] = (
    ".gitconfig",
    ".gitmodules",
    ".bashrc",
    ".bash_profile",
    ".zshrc",
    ".zprofile",
    ".profile",
    ".ripgreprc",
    ".mcp.json",
    ".vscode",
    ".idea",
    _CLAUDE + "commands",
    _CLAUDE + "agents",
    ".git/hooks",
    ".git/config",
)
#: Trust roots that must stay unreadable inside the box whatever the template
#: says; a template that would expose one is refused at preflight.
TRUST_PATHS: tuple[str, ...] = ("/etc/aidocs", "/opt/aidocs", "/opt/aidocs/host-authority")
#: Written by the first lines of the in-box script, just before the command.
#: Anything SRT creates (placeholders) predates it.
RUN_STARTED_MARKER = ".aidocs-run-started"
#: Placeholders provisioned for ABSENT protected paths before the run, so they
#: exist at wrap time and are ro-bound (a bind-mounted target cannot be
#: written, renamed or unlinked from inside, and its parent cannot be renamed
#: while it holds the mount). Each form means the same to a host reader as the
#: path being absent: no variables, a settings document with no settings, a
#: hooks dir with no hooks. Paths SRT itself denies (SRT_MANDATORY_DENY) are
#: left to SRT, which mounts /dev/null at their first missing component.
PLACEHOLDER_FORMS: dict[str, tuple[str, bytes]] = {
    ".env": ("file", b""),
    _CLAUDE + "settings.json": ("file", b"{}" + bytes([10])),
    _CLAUDE + "settings.local.json": ("file", b"{}" + bytes([10])),
    _CLAUDE + "hooks": ("dir", b""),
}
TIMEOUT_EXIT_CODE = 124
#: Sandboxed runs on one project are SERIALIZED for their whole lifetime
#: (provision, render, mount, command, cleanup) by an exclusive flock in the
#: gate private render dir. A run that cannot get it within this many seconds
#: is refused (project_sandbox_busy), never run alongside.
LOCK_WAIT_SECONDS = 120.0
#: How long to wait for a dead holder run cgroup to empty after cgroup.kill.
CGROUP_SWEEP_WAIT_SECONDS = 5.0
#: Must exist when the command is wrapped, or the run is refused: a missing
#: path cannot be hidden, and this one is the authority store.
REQUIRED_PROTECTED: tuple[str, ...] = (".MEMORY",)
_GLOB_CHARS = frozenset("*?[")

_CANARY_PASSED: dict[tuple[str, ...], float] = {}
_CANARY_LOCK = threading.Lock()


# -- results -----------------------------------------------------------------


@dataclass(frozen=True)
class SandboxRefusal:
    """The run is refused and nothing was spawned."""

    blocked_by: str  # SANDBOX_UNAVAILABLE | SANDBOX_FAILED
    reason: str
    detail: str = ""

    @property
    def message(self) -> str:
        tail = f": {self.detail}" if self.detail else ""
        return f"sandbox refused the run ({self.blocked_by}, {self.reason}){tail}"

    def as_dict(self) -> dict[str, str]:
        return {"blocked_by": self.blocked_by, "reason": self.reason, "detail": self.detail}


@dataclass(frozen=True)
class SandboxOutcome:
    """The verdict after exit. exit_code is what the run reports."""

    exit_code: int
    verdict: str  # ok | exit_nonzero | timeout | resource_limit | sandbox_failed
    reason: str = ""
    log_note: str = ""


@dataclass(frozen=True)
class CgroupReport:
    """What the run cgroup recorded, as deltas over the run."""

    oom: int
    oom_kill: int
    pids_max: int
    attached: bool
    survivors_killed: int


def _refuse(blocked_by: str, reason: str, detail: str = "") -> SandboxRefusal:
    return SandboxRefusal(blocked_by, reason, detail)


# -- the host seam -----------------------------------------------------------


def _default_geteuid() -> int:
    fn = getattr(os, "geteuid", None)
    return int(fn()) if fn is not None else -1


def _default_which(name: str) -> str | None:
    return shutil.which(name, path=SYSTEM_PATH)


def _default_cgroup_root() -> Path | None:
    """The delegated runs subtree: a sibling of this process cgroup.

    With Delegate=yes and DelegateSubgroup=gate on the gate unit, this process
    lives in <unit>/gate and <unit>/aidocs-runs is ours to create. Anything
    else (no cgroup v2 line, a relative path) is None, and None refuses.
    """
    try:
        text = Path("/proc/self/cgroup").read_text(encoding="ascii")
    except OSError:
        return None
    for line in text.splitlines():
        if line.startswith("0::"):
            rel = line[3:].strip()
            if not rel.startswith("/") or rel == "/":
                return None
            return Path("/sys/fs/cgroup" + rel).parent / "aidocs-runs"
    return None


class _FlockHandle:
    """An exclusive flock held on an open fd; the kernel drops it if we die."""

    def __init__(self, fd: int, lock_file: Path) -> None:
        self.fd = fd
        self.lock_file = lock_file

    def release(self) -> None:
        if self.fd < 0:
            return
        import fcntl

        try:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
        finally:
            os.close(self.fd)
            self.fd = -1


def _flock_acquire(lock_file: Path, timeout: float) -> _FlockHandle | None:
    """Take the project lock, waiting up to timeout seconds. None when busy.

    A dead holder cannot block us: flock belongs to the open file, and the
    kernel releases it when the holding process exits, however it exits. The
    holder pid and time are written for diagnosis only.
    """
    import fcntl

    fd = os.open(lock_file, os.O_RDWR | os.O_CREAT, 0o600)
    deadline = time.monotonic() + max(timeout, 0.0)
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            if time.monotonic() >= deadline:
                os.close(fd)
                return None
            time.sleep(0.1)
    os.ftruncate(fd, 0)
    os.write(fd, f"{os.getpid()} {time.time():.3f}".encode("ascii"))
    return _FlockHandle(fd, lock_file)


def _project_key(project_root: Path) -> str:
    return hashlib.sha256(str(project_root).encode("utf-8")).hexdigest()[:16]


def _default_run_probe(
    argv: Sequence[str], *, env: Mapping[str, str], cwd: str, timeout: float
) -> tuple[int, str]:
    """Run a preflight probe (node --version, the canary). Fixed argv."""
    from .shell_egress_service import audited_run

    try:
        proc = audited_run(
            list(argv),
            fingerprint=("srt_sandbox.py", "_default_run_probe", "subprocess.run"),
            reason=(
                "SRT preflight probe: node --version or the sandbox canary under "
                "the rendered policy; fixed argv from root-owned pinned paths, "
                "minimal env, bounded, no shell, no agent input"
            ),
            run=lambda *a, **kw: subprocess.run(*a, **kw),  # noqa: S603
            shell=False,
            env=dict(env),
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=timeout,
            check=False,
            close_fds=True,
            start_new_session=os.name != "nt",
            creationflags=_WIN_NO_WINDOW,
        )
    except subprocess.TimeoutExpired:
        return 124, "probe timed out"
    return int(proc.returncode), str(proc.stdout or "")


@dataclass
class SandboxHost:
    """Everything the wrapper asks of the machine, injectable for tests."""

    platform: str = field(default_factory=lambda: sys.platform)
    geteuid: Callable[[], int] = _default_geteuid
    stat: Callable[[Path], Any] = os.lstat
    which: Callable[[str], str | None] = _default_which
    node_bin: Path = NODE_BIN
    srt_package_dir: Path = SRT_PACKAGE_DIR
    policy_dir: Path = POLICY_DIR
    render_parent: Path | None = None
    cgroup_root: Path | None = field(default_factory=_default_cgroup_root)
    arch: str = field(default_factory=_platform.machine)
    run_probe: Callable[..., tuple[int, str]] = _default_run_probe
    make_cgroup_dir: Callable[[Path], None] = os.mkdir
    remove_cgroup_dir: Callable[[Path], None] = os.rmdir
    runtime_config: Path = RUNTIME_CONFIG
    #: How a host path is named in the policy (symlinks resolved, as bwrap
    #: binds them). A seam only so tests can lay a fake root out like a host.
    path_for_policy: Callable[[Path], str] = lambda p: os.path.realpath(str(p))
    acquire_lock: Callable[[Path, float], Any] = _flock_acquire

    def __post_init__(self) -> None:
        if self.render_parent is None:
            self.render_parent = Path(tempfile.gettempdir()) / f"aidocs-srt-{self.geteuid()}"


def _strictly_root_owned(st: Any) -> bool:
    return st.st_uid == 0 and not (st.st_mode & 0o022)


def _root_owned(host: SandboxHost, path: Path) -> bool:
    """Root-owned and not group/other writable; a symlink is judged by its target."""
    try:
        st = host.stat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        if st.st_uid != 0:
            return False
        target = Path(os.path.realpath(path))
        if target == Path(path):
            return False
        return _root_owned(host, target)
    return _strictly_root_owned(st)


def _inside(path: Path, root: Path) -> bool:
    return path == root or root in path.parents


# -- toolchain ---------------------------------------------------------------


def _parse_node_version(text: str) -> tuple[int, int, int] | None:
    m = re.match(r"\s*v?(\d+)\.(\d+)\.(\d+)", text or "")
    return (int(m.group(1)), int(m.group(2)), int(m.group(3))) if m else None


def resolve_js_runtime(host: SandboxHost) -> tuple[Path, str] | SandboxRefusal:
    """The runtime for cli.js: the root-owned config if present, else Node.

    The config is a root-owned JSON file {"js_runtime": "<absolute path>"}.
    It is never read from the environment, project config or tool arguments.
    """
    cfg = Path(host.runtime_config)
    runtime = Path(host.node_bin)
    if cfg.exists() or cfg.is_symlink():
        try:
            st = host.stat(cfg)
            dst = host.stat(cfg.parent)
        except OSError as exc:
            return _refuse(SANDBOX_FAILED, "runtime_config_untrusted", f"{cfg}: {exc}")
        if (
            stat.S_ISLNK(st.st_mode)
            or not stat.S_ISREG(st.st_mode)
            or not _strictly_root_owned(st)
            or stat.S_ISLNK(dst.st_mode)
            or not _strictly_root_owned(dst)
        ):
            return _refuse(
                SANDBOX_FAILED, "runtime_config_untrusted", f"{cfg} and its dir must be root-owned"
            )
        try:
            value = json.loads(cfg.read_text(encoding="utf-8")).get("js_runtime")
        except (OSError, ValueError, AttributeError) as exc:
            return _refuse(SANDBOX_FAILED, "runtime_config_invalid", f"{cfg}: {exc}")
        if not isinstance(value, str) or not (value.startswith("/") or Path(value).is_absolute()):
            return _refuse(
                SANDBOX_FAILED, "runtime_config_invalid", f"js_runtime must be an absolute path, got {value!r}"
            )
        runtime = Path(value)
    kind = runtime.name.lower()
    if kind not in _RUNTIME_KINDS:
        return _refuse(SANDBOX_UNAVAILABLE, "runtime_unsupported", f"{runtime} is not node or bun")
    return runtime, ("node" if kind.startswith("node") else kind)


def check_toolchain(host: SandboxHost) -> dict[str, Any] | SandboxRefusal:
    """The JS runtime, the pinned SRT, bwrap / socat / rg and the seccomp helper."""
    resolved = resolve_js_runtime(host)
    if isinstance(resolved, SandboxRefusal):
        return resolved
    node, runtime_kind = resolved
    if not node.is_file():
        return _refuse(SANDBOX_UNAVAILABLE, "node_missing", str(node))
    pkg = Path(host.srt_package_dir)
    cli = pkg / "dist" / "cli.js"
    if not cli.is_file():
        return _refuse(SANDBOX_UNAVAILABLE, "srt_missing", str(cli))
    try:
        version = json.loads((pkg / "package.json").read_text(encoding="utf-8")).get("version")
    except (OSError, ValueError, AttributeError):
        version = None
    if version != SRT_PINNED_VERSION:
        return _refuse(
            SANDBOX_UNAVAILABLE,
            "srt_version_mismatch",
            f"installed {version!r}, pinned {SRT_PINNED_VERSION}",
        )
    arch_dir = _ARCH_DIRS.get(str(host.arch).lower())
    helper = None
    if arch_dir is not None:
        for rel in SECCOMP_HELPER_CANDIDATES:
            cand = pkg / rel.format(arch=arch_dir)
            if cand.is_file():
                helper = cand
                break
    if helper is None:
        return _refuse(
            SANDBOX_UNAVAILABLE,
            "seccomp_helper_missing",
            f"no apply-seccomp for arch {host.arch!r} under {pkg}",
        )
    tools: dict[str, Path] = {}
    for name in REQUIRED_TOOLS:
        found = host.which(name)
        if not found:
            return _refuse(SANDBOX_UNAVAILABLE, f"{name}_missing", f"{name} not on {SYSTEM_PATH}")
        tools[name] = Path(found)
    for path in (node, node.parent, pkg, cli.parent, cli, helper, *tools.values()):
        if not _root_owned(host, path):
            return _refuse(
                SANDBOX_FAILED,
                "toolchain_not_root_owned",
                f"{path} must be root-owned and not group/other writable",
            )
    try:
        rc, out = host.run_probe(
            [str(node), "--version"],
            env={_PATH_VAR: SYSTEM_PATH, "LANG": "C.UTF-8"},
            cwd=str(pkg),
            timeout=PROBE_TIMEOUT_SECONDS,
        )
    except Exception as exc:  # noqa: BLE001 - any failure to run node refuses
        return _refuse(SANDBOX_UNAVAILABLE, "node_unusable", str(exc))
    parsed = _parse_node_version(out) if rc == 0 else None
    minimum = _RUNTIME_KINDS[node.name.lower()]
    if parsed is None or parsed < minimum:
        want = ".".join(str(n) for n in minimum)
        return _refuse(
            SANDBOX_UNAVAILABLE, "node_too_old", f"{runtime_kind} {out.strip()!r}, need >= {want}"
        )
    return {
        "node": node,
        "helper": helper,
        "runtime_kind": runtime_kind,
        "cli": cli,
        "node_version": ".".join(map(str, parsed)),
        "tools": tools,
    }


# -- policy ------------------------------------------------------------------


def _walk(node: Any, prefix: str = "") -> Iterator[tuple[str, str, Any]]:
    if isinstance(node, dict):
        for key, value in node.items():
            where = f"{prefix}.{key}" if prefix else str(key)
            yield where, str(key), value
            yield from _walk(value, where)
    elif isinstance(node, list):
        for i, value in enumerate(node):
            yield from _walk(value, f"{prefix}[{i}]")


def policy_violations(doc: Any) -> list[str]:
    """Every reason this template may not be used. Empty means acceptable."""
    if not isinstance(doc, dict):
        return ["policy is not a JSON object"]
    problems: list[str] = []
    for where, key, value in _walk(doc):
        if key in _FORBIDDEN_TRUE_KEYS and value:
            problems.append(f"{where} is enabled; {key} is forbidden")
    fs = doc.get("filesystem")
    net = doc.get("network")
    if not isinstance(fs, dict):
        problems.append("filesystem section missing")
        fs = {}
    if not isinstance(net, dict):
        problems.append("network section missing")
        net = {}
    deny_read = fs.get("denyRead")
    if not (isinstance(deny_read, list) and "/" in deny_read):
        problems.append("filesystem.denyRead must contain / (deny by default)")
    allow_read = fs.get("allowRead", [])
    if not isinstance(allow_read, list):
        problems.append("filesystem.allowRead must be a list")
        allow_read = []
    for entry in allow_read:
        if not isinstance(entry, str) or not entry.startswith("/"):
            problems.append(f"filesystem.allowRead entry {entry!r} is not an absolute path")
        elif posixpath.normpath(entry) in ("/", "//"):
            problems.append("filesystem.allowRead must not contain /")
    for key in ("allowRead", "denyRead", "allowWrite", "denyWrite"):
        for entry in fs.get(key, []) if isinstance(fs.get(key, []), list) else []:
            if isinstance(entry, str) and _GLOB_CHARS & set(entry):
                problems.append(
                    f"filesystem.{key} entry {entry!r} is a glob pattern; globs are not "
                    "allowed (on Linux SRT skips leading-wildcard globs and takes no write patterns)"
                )
    for key in ("denyRead", "denyWrite"):
        for entry in fs.get(key, []) if isinstance(fs.get(key, []), list) else []:
            if not isinstance(entry, str) or not entry.startswith("/"):
                problems.append(f"filesystem.{key} entry {entry!r} is not an absolute path")
    if fs.get("allowWrite", []) != []:
        problems.append(
            "filesystem.allowWrite must be empty in the template (the work dir is added per run)"
        )
    if "allowedDomains" not in net or net.get("allowedDomains") != []:
        problems.append("network.allowedDomains must be present and empty")
    if net.get("allowUnixSockets", []) != []:
        problems.append("network.allowUnixSockets must be empty")
    return problems


def _covers(region: str, target: str) -> bool:
    region = posixpath.normpath(region)
    target = posixpath.normpath(target)
    if region == "/":
        return target.startswith("/")
    return target == region or target.startswith(region + "/")


def policy_hides(doc: Mapping[str, Any], targets: Sequence[str]) -> list[str]:
    """The targets this policy would leave unreadable inside the box.

    The SRT 0.0.83 model (README line 119): allowRead takes precedence over
    denyRead, except that a denyRead MORE SPECIFIC than the allowRead region
    it falls inside stays denied. So a target is readable iff it is not under
    any denyRead, or the deepest allowRead covering it is at least as deep as
    the deepest denyRead covering it.
    """
    fs = doc.get("filesystem", {}) if isinstance(doc, Mapping) else {}
    allow = [str(x) for x in fs.get("allowRead", []) if isinstance(x, str)]
    deny = [str(x) for x in fs.get("denyRead", []) if isinstance(x, str)]
    hidden: list[str] = []
    for target in targets:
        d = [len(posixpath.normpath(x)) for x in deny if _covers(x, target)]
        if not d:
            continue
        a = [len(posixpath.normpath(x)) for x in allow if _covers(x, target)]
        if not a or max(a) < max(d):
            hidden.append(target)
    return hidden


def load_policy_template(
    host: SandboxHost, profile: SandboxProfile
) -> dict[str, Any] | SandboxRefusal:
    """Read the root-owned frozen template and hold it to its pin."""
    pdir = Path(host.policy_dir)
    tpl = pdir / f"{profile.name}.json"
    try:
        st = host.stat(tpl)
    except OSError:
        return _refuse(SANDBOX_UNAVAILABLE, "policy_missing", str(tpl))
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or not _strictly_root_owned(st):
        return _refuse(
            SANDBOX_FAILED, "policy_not_root_owned", f"{tpl} must be a root-owned 0644 file"
        )
    for d in (pdir, pdir.parent):
        try:
            dst = host.stat(d)
        except OSError:
            return _refuse(SANDBOX_FAILED, "policy_not_root_owned", f"{d} unreadable")
        if stat.S_ISLNK(dst.st_mode) or not _strictly_root_owned(dst):
            return _refuse(
                SANDBOX_FAILED, "policy_not_root_owned", f"{d} must be root-owned, not writable by others"
            )
    try:
        raw = tpl.read_bytes()
    except OSError as exc:
        return _refuse(SANDBOX_UNAVAILABLE, "policy_missing", f"{tpl}: {exc}")
    digest = hashlib.sha256(raw).hexdigest()
    if digest != profile.template_sha256:
        return _refuse(
            SANDBOX_FAILED,
            "policy_hash_mismatch",
            f"{tpl} sha256 {digest}, pinned {profile.template_sha256}",
        )
    try:
        doc = json.loads(raw)
    except ValueError as exc:
        return _refuse(SANDBOX_FAILED, "policy_invalid_json", str(exc))
    problems = policy_violations(doc)
    if problems:
        return _refuse(SANDBOX_FAILED, "policy_forbidden_setting", "; ".join(problems))
    return doc


def _discard_rendered(rendered: Path | None) -> None:
    if rendered is None:
        return
    try:
        os.chmod(rendered, 0o600)
        rendered.unlink()
    except OSError:
        pass


def render_policy(
    template: Mapping[str, Any],
    *,
    work_dir: Path,
    project_root: Path,
    render_dir: Path,
    tag: str,
    extra_read: Sequence[Path] = (),
    extra_deny_write: Sequence[Path] = (),
) -> Path:
    """The per-run policy: work dir writable, .MEMORY hidden, file 0444."""
    doc = json.loads(json.dumps(template))
    fs = doc.setdefault("filesystem", {})
    work = str(work_dir)
    fs["allowWrite"] = [work]
    allow_read = [str(x) for x in fs.get("allowRead", [])]
    for extra in (work, *(str(x) for x in extra_read)):
        if extra not in allow_read:
            allow_read.append(extra)
    fs["allowRead"] = allow_read
    root = Path(project_root)
    for key, names in (("denyRead", PROTECTED_READ), ("denyWrite", PROTECTED_WRITE)):
        values = [str(x) for x in fs.get(key, [])]
        for rel in names:
            if key == "denyWrite" and any(x.startswith(rel + "/") for x in SRT_MANDATORY_DENY):
                continue  # bwrap must be able to create SRT placeholders inside it
            target = root / rel
            if (target.exists() or target.is_symlink()) and str(target) not in values:
                values.append(str(target))
        fs[key] = values
    deny_w = fs.setdefault("denyWrite", [])
    for extra in (str(x) for x in extra_deny_write):
        if extra not in deny_w:
            deny_w.append(extra)
    safe_tag = re.sub(r"[^A-Za-z0-9_.-]", "_", tag)[:48]
    rendered = Path(render_dir) / f"policy-{safe_tag}-{uuid.uuid4().hex[:8]}.json"
    fd = os.open(rendered, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, sort_keys=True)
    os.chmod(rendered, 0o444)
    return rendered


# -- work dir, environment, argv ---------------------------------------------


def _is_link(candidate: Path) -> bool:
    junction = getattr(candidate, "is_junction", None)
    return candidate.is_symlink() or bool(junction and junction())


def prepare_work_dir(work_dir: Path) -> tuple[Path, Path] | SandboxRefusal:
    """Verify the one writable dir and create HOME / TMPDIR inside it.

    Refuses a relative path, a missing dir, and a symlink anywhere on the way
    (the work dir, an ancestor, or the sandbox HOME / TMPDIR themselves).
    """
    work = Path(work_dir)
    if not work.is_absolute():
        return _refuse(SANDBOX_FAILED, "work_dir_invalid", f"{work} is not absolute")
    for hop in (work, *work.parents):
        if _is_link(hop):
            return _refuse(SANDBOX_FAILED, "work_dir_invalid", f"{hop} is a symlink")
    if not work.is_dir():
        return _refuse(SANDBOX_FAILED, "work_dir_invalid", f"{work} is not a directory")
    base = work / SANDBOX_DIRNAME
    for d in (base, base / "home", base / "tmp"):
        try:
            os.mkdir(d, 0o700)
        except FileExistsError:
            pass
        except OSError as exc:
            return _refuse(SANDBOX_FAILED, "work_dir_invalid", f"cannot create {d}: {exc}")
        st = os.lstat(d)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return _refuse(SANDBOX_FAILED, "work_dir_invalid", f"{d} must be a real directory")
    return base / "home", base / "tmp"


def build_sandbox_env(
    base_env: Mapping[str, str],
    *,
    home: Path,
    tmp: Path,
    readable_roots: Sequence[Path],
    srt_tmp: Path | None = None,
) -> tuple[dict[str, str], str]:
    """The environment SRT starts with, plus the search path for inside.

    Returns (env, inner_search). The PATH in env is SYSTEM_PATH, so SRT
    resolves bwrap / socat / rg from the system only; inner_search (the
    caller venv first, then the system) is exported by the script inside.
    """
    env: dict[str, str] = {}
    for key in ENV_ALLOWLIST:
        if key == "JAVA_HOME":
            continue
        value = base_env.get(key)
        if value is not None:
            env[key] = str(value)
    java = base_env.get("JAVA_HOME")
    if java and any(_inside(Path(str(java)), Path(r)) for r in readable_roots):
        env["JAVA_HOME"] = str(java)
    env.setdefault("LANG", "C.UTF-8")
    env[_PATH_VAR] = SYSTEM_PATH
    env["HOME"] = str(home)
    env["TMPDIR"] = env["TMP"] = env["TEMP"] = str(srt_tmp if srt_tmp is not None else tmp)
    env["XDG_CACHE_HOME"] = str(home / ".cache")
    env["XDG_CONFIG_HOME"] = str(home / ".config")
    env["XDG_DATA_HOME"] = str(home / ".local" / "share")
    env["XDG_STATE_HOME"] = str(home / ".local" / "state")
    env["SHELL"] = "/bin/bash"
    for key in list(env):
        if key in ENV_FIXED_KEYS:
            continue
        if key.startswith("AIDOCS_") or _SECRET_NAME.search(key) or _PROXY_NAME.search(key):
            env.pop(key)
    inner: list[str] = []
    for entry in str(base_env.get(_PATH_VAR, "")).split(":"):
        if entry.startswith("/") and entry not in inner:
            inner.append(entry)
    for entry in SYSTEM_PATH.split(":"):
        if entry not in inner:
            inner.append(entry)
    return env, ":".join(inner)


def script_for(
    popen_argv: Sequence[str], *, argv_mode: bool, inner_path: str, inner_tmp: str | None = None
) -> str:
    """The -c script SRT runs: export the inner search path, then the command."""
    if argv_mode:
        body = "exec " + shlex.join([str(t) for t in popen_argv])
    else:
        if len(popen_argv) != 3 or popen_argv[1] != "-c":
            raise ValueError("shell-mode argv must be [bash, -c, command]")
        body = str(popen_argv[2])
    lines = [INNER_PATH_PREFIX + shlex.quote(inner_path)]
    if inner_tmp is not None:
        lines.append(INNER_TMP_PREFIX + shlex.quote(inner_tmp))
        lines.append("export TMP=" + chr(34) + "$TMPDIR" + chr(34) + " TEMP=" + chr(34) + "$TMPDIR" + chr(34))
        lines.append("touch " + chr(34) + "$TMPDIR/" + RUN_STARTED_MARKER + chr(34))
    lines.append(body)
    return chr(10).join(lines)


def build_srt_argv(
    *,
    node: Path,
    cli: Path,
    policy: Path,
    script: str,
    cgroup_procs: Path | None = None,
) -> list[str]:
    """[node, cli.js, --settings, policy, -c, script], optionally behind the attach step."""
    srt = [str(node), str(cli), "--settings", str(policy), "-c", script]
    if cgroup_procs is None:
        return srt
    return ["/bin/sh", "-c", CGROUP_ATTACH_SCRIPT, "aidocs-sandbox-attach", str(cgroup_procs), *srt]


# -- cgroup ------------------------------------------------------------------


def _parse_kv(text: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("-").isdigit():
            out[parts[0]] = int(parts[1])
    return out


def _controllers(root: Path, name: str) -> set[str]:
    return {c.lstrip("+") for c in (root / name).read_text(encoding="ascii").split()}


def _enable_for_children(cg_dir: Path) -> str | None:
    """Make cg_dir hand cpu / memory / pids to its children. None on success.

    A child cgroup only receives the controllers its PARENT lists in
    cgroup.subtree_control, so checking the child alone is not enough: on a
    fresh Delegate=yes unit the unit cgroup HAS the controllers but enables
    none of them. Writes only the missing ones, then re-reads.
    """
    have = _controllers(cg_dir, "cgroup.controllers")
    missing = [c for c in CGROUP_CONTROLLERS if c not in have]
    if missing:
        return f"controllers missing at {cg_dir}: {missing}"
    enabled = _controllers(cg_dir, "cgroup.subtree_control")
    todo = [c for c in CGROUP_CONTROLLERS if c not in enabled]
    if not todo:
        return None
    try:
        with open(cg_dir / "cgroup.subtree_control", "w", encoding="ascii") as fh:
            fh.write(" ".join("+" + c for c in todo))
    except OSError as exc:
        return f"cannot enable controllers at {cg_dir}: {exc}"
    if not set(CGROUP_CONTROLLERS) <= _controllers(cg_dir, "cgroup.subtree_control"):
        return f"cannot enable controllers at {cg_dir}"
    return None


def check_cgroup_root(host: SandboxHost) -> Path | SandboxRefusal:
    """The delegated runs subtree, ready to hold per-run cgroups.

    Touches exactly two levels: the delegated unit cgroup (root.parent),
    which must be owned by this uid and is made to enable cpu / memory /
    pids for its children, and the runs dir (root) itself, created if absent
    and made to do the same for the per-run cgroups. Nothing above
    root.parent is ever written. Any failure refuses.
    """
    if host.cgroup_root is None:
        return _refuse(SANDBOX_UNAVAILABLE, "cgroup_unavailable", "no cgroup v2 delegation found")
    root = Path(host.cgroup_root)
    parent = root.parent
    euid = host.geteuid()
    try:
        pst = host.stat(parent)
        if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode) or pst.st_uid != euid:
            return _refuse(
                SANDBOX_UNAVAILABLE, "cgroup_unavailable", f"{parent} is not delegated to uid {euid}"
            )
        problem = _enable_for_children(parent)
        if problem:
            return _refuse(SANDBOX_UNAVAILABLE, "cgroup_unavailable", problem)
        if not root.exists():
            host.make_cgroup_dir(root)
        st = host.stat(root)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            return _refuse(SANDBOX_UNAVAILABLE, "cgroup_unavailable", f"{root} is not a directory")
        if st.st_uid != euid:
            return _refuse(
                SANDBOX_UNAVAILABLE, "cgroup_unavailable", f"{root} is not delegated to uid {euid}"
            )
        problem = _enable_for_children(root)
        if problem:
            return _refuse(SANDBOX_UNAVAILABLE, "cgroup_unavailable", problem)
    except OSError as exc:
        return _refuse(SANDBOX_UNAVAILABLE, "cgroup_unavailable", f"{root}: {exc}")
    return root


@dataclass(eq=False)
class RunCgroup:
    """One run cgroup: limits in, verdict facts out, removed afterwards."""

    path: Path
    host: SandboxHost
    baseline_oom_kill: int = 0
    baseline_oom: int = 0
    _report: CgroupReport | None = None
    _collected: bool = False

    @classmethod
    def create(
        cls, host: SandboxHost, root: Path, tag: str, profile: SandboxProfile
    ) -> RunCgroup | SandboxRefusal:
        safe_tag = re.sub(r"[^A-Za-z0-9_.-]", "_", tag)[:48]
        where = Path(root) / f"run-{safe_tag}-{uuid.uuid4().hex[:8]}"
        try:
            host.make_cgroup_dir(where)
        except OSError as exc:
            return _refuse(SANDBOX_UNAVAILABLE, "cgroup_unavailable", f"cannot create {where}: {exc}")
        cg = cls(where, host)
        try:
            st = host.stat(where)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise OSError(f"{where} is not a cgroup directory")
            for name in CGROUP_REQUIRED_FILES:
                if not (where / name).exists():
                    raise OSError(f"{where / name} missing")
            cg._write("memory.max", str(profile.memory_max))
            if (where / "memory.swap.max").exists():
                cg._write("memory.swap.max", "0")
            cg._write("pids.max", str(profile.pids_max))
            cg._write("cpu.max", profile.cpu_max)
            cg._write("memory.oom.group", "1")
            events = _parse_kv(cg._read("memory.events"))
            cg.baseline_oom_kill = events.get("oom_kill", 0)
            cg.baseline_oom = events.get("oom", 0)
        except OSError as exc:
            cg.remove()
            return _refuse(
                SANDBOX_UNAVAILABLE, "cgroup_unavailable", f"cannot set limits on {where}: {exc}"
            )
        return cg

    def _write(self, name: str, value: str) -> None:
        with open(self.path / name, "w", encoding="ascii") as fh:
            fh.write(value)

    def _read(self, name: str) -> str:
        return (self.path / name).read_text(encoding="ascii")

    def _procs(self) -> list[str]:
        return [x for x in self._read("cgroup.procs").split() if x.strip()]

    def collect(self) -> CgroupReport | None:
        """Sweep survivors, read the counters, remove the cgroup. Once."""
        if self._collected:
            return self._report
        self._collected = True
        report: CgroupReport | None
        try:
            survivors = self._procs()
            if survivors:
                self._write("cgroup.kill", "1")
                deadline = time.monotonic() + 5.0
                while self._procs() and time.monotonic() < deadline:
                    time.sleep(0.05)
            mem = _parse_kv(self._read("memory.events"))
            pids = _parse_kv(self._read("pids.events"))
            cpu = _parse_kv(self._read("cpu.stat"))
            report = CgroupReport(
                oom=max(0, mem.get("oom", 0) - self.baseline_oom),
                oom_kill=max(0, mem.get("oom_kill", 0) - self.baseline_oom_kill),
                pids_max=pids.get("max", 0),
                attached=cpu.get("usage_usec", 0) > 0,
                survivors_killed=len(survivors),
            )
        except OSError:
            report = None
        self._report = report
        self.remove()
        return report

    def remove(self) -> None:
        for _ in range(20):
            try:
                self.host.remove_cgroup_dir(self.path)
                return
            except FileNotFoundError:
                return
            except OSError:
                time.sleep(0.05)


# -- verdict -----------------------------------------------------------------


def classify_exit(
    returncode: int, report: CgroupReport | None, *, timed_out: bool
) -> SandboxOutcome:
    """Turn the raw exit plus the cgroup facts into what the run reports.

    The raw code is preserved (including 128+N and negative signal codes)
    except where it would read as success after a limit hit or with an
    unreadable account: then the status is forced non-zero.
    """
    rc = int(returncode)
    if report is None:
        code = rc if rc != 0 else SANDBOX_FAILED_EXIT_CODE
        return SandboxOutcome(
            code,
            "sandbox_failed",
            "accounting_unreadable",
            "[aidocs-sandbox] sandbox_failed: the run cgroup could not be read after exit, "
            f"so an OOM or limit kill cannot be ruled out; exit status {code}",
        )
    extra = (
        f"; survivors={report.survivors_killed} killed by cgroup.kill"
        if report.survivors_killed
        else ""
    )
    if not report.attached:
        code = rc if rc != 0 else SANDBOX_FAILED_EXIT_CODE
        return SandboxOutcome(
            code,
            "sandbox_failed",
            "not_attached",
            "[aidocs-sandbox] sandbox_failed: nothing ran inside the run cgroup; "
            f"exit status {code}{extra}",
        )
    limits: list[str] = []
    if report.oom or report.oom_kill:
        limits.append(f"memory.max hit (oom={report.oom} oom_kill={report.oom_kill})")
    if report.pids_max:
        limits.append(f"pids.max hit {report.pids_max} time(s)")
    if limits:
        code = rc if rc != 0 else RESOURCE_LIMIT_EXIT_CODE
        return SandboxOutcome(
            code,
            "resource_limit",
            "memory" if (report.oom or report.oom_kill) else "pids",
            "[aidocs-sandbox] resource_limit: " + "; ".join(limits) + f"; exit status {code}{extra}",
        )
    if timed_out:
        # A timeout is never success, even if the killed tree exited 0 (SRT
        # node exits 0 on SIGTERM, seen on the gate).
        verdict = "timeout"
        rc = rc if rc != 0 else TIMEOUT_EXIT_CODE
    elif rc == 0:
        verdict = "ok"
    else:
        verdict = "exit_nonzero"
    note = f"[aidocs-sandbox] {verdict}{extra}" if extra else ""
    return SandboxOutcome(rc, verdict, "", note)


def outcome_when_finalize_raised(returncode: int, exc: BaseException) -> SandboxOutcome:
    """The verdict could not be computed: never success."""
    rc = int(returncode)
    code = rc if rc != 0 else SANDBOX_FAILED_EXIT_CODE
    return SandboxOutcome(
        code,
        "sandbox_failed",
        "finalize_failed",
        f"[aidocs-sandbox] sandbox_failed: verdict could not be computed ({exc}); exit status {code}",
    )


def _is_placeholder(target: Path, marker: Path | None) -> bool:
    """Provably an SRT/bwrap mount placeholder: empty, and older than the command.

    Empty means a zero-byte regular file or a directory with no entries. Older
    means its ctime (which the run cannot backdate) is not after the marker
    the script writes just before the command starts. If the marker is
    missing the command never started, so nothing it could have made exists.
    Never decided by name.
    """
    try:
        st = os.lstat(target)
        if stat.S_ISREG(st.st_mode):
            empty = st.st_size == 0
        elif stat.S_ISDIR(st.st_mode):
            empty = not os.listdir(target)
        else:
            empty = False
        if not empty:
            return False
        if marker is None or not marker.exists():
            return True
        return st.st_ctime_ns <= os.lstat(marker).st_ctime_ns
    except OSError:
        return False


def _quarantine_created(
    watched: Sequence[Path], quarantine: Path, marker: Path | None = None
) -> tuple[list[str], list[str]]:
    """Move away protected paths that did not exist before the run but do now.

    Such a path could not be denied (it did not exist at wrap time). Returns
    (created_by_run, placeholders): both are moved into the quarantine dir;
    only the first fails the run. One that cannot be moved is still reported.
    """
    work = quarantine.parent.parent
    created: list[str] = []
    placeholders: list[str] = []
    for target in watched:
        if not (target.exists() or target.is_symlink()):
            continue
        try:
            label = target.relative_to(work).as_posix()
        except ValueError:
            label = target.name
        bucket = placeholders if _is_placeholder(target, marker) else created
        bucket.append(label)
        try:
            quarantine.mkdir(parents=True, exist_ok=True)
            target.rename(quarantine / f"{target.name}-{uuid.uuid4().hex[:8]}")
        except OSError:
            bucket[-1] += " (could not be moved)"
    return created, placeholders


@dataclass(frozen=True)
class Placeholder:
    """One provisioned placeholder and the identity it must still have afterwards."""

    target: Path
    kind: str  # file | dir
    content: bytes
    ino: int
    size: int
    mtime_ns: int
    ctime_ns: int


def _dir_is_empty(target: Path) -> bool:
    return not os.listdir(target)


def _placeholder_matches(ph: Placeholder, obj: Path, *, check_ctime: bool) -> bool:
    """Is obj still exactly the placeholder ph? ctime is skipped after a rename."""
    try:
        st = os.lstat(obj)
        ids = (st.st_ino, st.st_size, st.st_mtime_ns)
        if ids != (ph.ino, ph.size, ph.mtime_ns):
            return False
        if check_ctime and st.st_ctime_ns != ph.ctime_ns:
            return False
        if ph.kind == "file":
            return stat.S_ISREG(st.st_mode) and obj.read_bytes() == ph.content
        return stat.S_ISDIR(st.st_mode) and _dir_is_empty(obj)
    except OSError:
        return False


def provision_placeholders(
    root: Path, custody: Custody | None = None
) -> tuple[list[Placeholder], list[Path]] | SandboxRefusal:
    """Create a placeholder for every absent protected path SRT does not cover.

    Returns (placeholders, parent dirs this created). Any failure removes what
    was made and refuses: the run never starts with an unprotected path.
    """
    made: list[Placeholder] = []
    dirs: list[Path] = []
    try:
        for rel in PROTECTED_WRITE:
            if rel in SRT_MANDATORY_DENY or rel in REQUIRED_PROTECTED:
                continue
            target = Path(root) / rel
            if target.exists() or target.is_symlink():
                continue
            form = PLACEHOLDER_FORMS.get(rel)
            if form is None:
                raise OSError(f"no harmless placeholder form for {rel}")
            kind, content = form
            missing = [p for p in reversed(target.parents) if _inside(p, Path(root)) and not p.exists()]
            for parent in missing:
                os.mkdir(parent, 0o755)
                dirs.append(parent)
            if kind == "dir":
                os.mkdir(target, 0o755)
            else:
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
                with os.fdopen(fd, "wb") as fh:
                    fh.write(content)
            st = os.lstat(target)
            made.append(Placeholder(target, kind, content, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns))
    except OSError as exc:
        remove_placeholders(made, dirs, custody)
        return _refuse(SANDBOX_FAILED, "protected_path_unprovisionable", str(exc))
    return made, dirs


def write_ledger(
    ledger: Path, made: Sequence[Placeholder], dirs: Sequence[Path], cgroups: Sequence[Path] = ()
) -> None:
    """Record what this holder provisioned, so a successor can retire it after a crash."""
    rows = [
        {
            "target": str(ph.target),
            "kind": ph.kind,
            "content": ph.content.hex(),
            "ino": ph.ino,
            "size": ph.size,
            "mtime_ns": ph.mtime_ns,
            "ctime_ns": ph.ctime_ns,
        }
        for ph in made
    ]
    tmp = ledger.with_name(ledger.name + ".new")
    doc = {"placeholders": rows, "dirs": [str(d) for d in dirs], "cgroups": [str(c) for c in cgroups]}
    tmp.write_text(json.dumps(doc), encoding="utf-8")
    os.replace(tmp, ledger)


class LedgerInvalid(Exception):
    """The ledger exists but cannot be trusted: unreadable, malformed or wrong shape."""


def _read_ledger_bytes(ledger: Path) -> bytes:
    return ledger.read_bytes()


def _need(cond: bool, why: str) -> None:
    if not cond:
        raise LedgerInvalid(why)


def load_ledger(ledger: Path) -> tuple[list[Placeholder], list[Path], list[Path]] | None:
    """The one ledger read: None when there is no ledger, else its validated content.

    A ledger that exists but is not a regular file, cannot be read, is not
    JSON, or does not have exactly the expected shape raises LedgerInvalid.
    It is never read as no previous run.
    """
    try:
        st = os.lstat(ledger)
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise LedgerInvalid(f"{ledger}: {exc}") from exc
    _need(stat.S_ISREG(st.st_mode), f"{ledger} is not a regular file")
    try:
        doc = json.loads(_read_ledger_bytes(ledger))
    except (OSError, ValueError) as exc:
        raise LedgerInvalid(f"{ledger}: {exc}") from exc
    _need(isinstance(doc, dict), "ledger is not an object")
    for key in ("placeholders", "dirs", "cgroups"):
        _need(isinstance(doc.get(key), list), f"ledger field {key} must be a list")
    _need(all(isinstance(x, str) and x for x in doc["dirs"]), "ledger dirs must be paths")
    _need(all(isinstance(x, str) and x for x in doc["cgroups"]), "ledger cgroups must be paths")
    made: list[Placeholder] = []
    for row in doc["placeholders"]:
        _need(isinstance(row, dict), "ledger placeholder must be an object")
        _need(isinstance(row.get("target"), str) and row["target"], "placeholder target must be a path")
        _need(row.get("kind") in ("file", "dir"), "placeholder kind must be file or dir")
        _need(isinstance(row.get("content"), str), "placeholder content must be hex")
        for key in ("ino", "size", "mtime_ns", "ctime_ns"):
            _need(isinstance(row.get(key), int) and not isinstance(row.get(key), bool), f"placeholder {key} must be an int")
        try:
            content = bytes.fromhex(row["content"])
        except ValueError as exc:
            raise LedgerInvalid(f"placeholder content: {exc}") from exc
        made.append(
            Placeholder(
                Path(row["target"]), row["kind"], content, row["ino"], row["size"], row["mtime_ns"], row["ctime_ns"]
            )
        )
    return made, [Path(d) for d in doc["dirs"]], [Path(c) for c in doc["cgroups"]]


def reap_recorded_cgroups(host: SandboxHost, cgroups: Sequence[Path]) -> str | None:
    """Kill and remove a dead holder run cgroups, exactly those the ledger names.

    The gate dying drops its flock but not the processes it sandboxed: they
    live on in their run cgroup. Before the next holder runs, each recorded
    cgroup is swept with cgroup.kill, must empty, and is removed. Only a
    direct child of the runs root is touched; anything else, or a survivor,
    is a problem and the caller refuses the run.
    """
    root = Path(host.cgroup_root) if host.cgroup_root is not None else None
    for recorded in cgroups:
        where = Path(recorded)
        if root is None or where.parent != root:
            return f"{where} is not a run cgroup under {root}"
        if not where.exists():
            continue
        rc = RunCgroup(where, host)
        try:
            if rc._procs():
                rc._write("cgroup.kill", "1")
                deadline = time.monotonic() + CGROUP_SWEEP_WAIT_SECONDS
                while rc._procs() and time.monotonic() < deadline:
                    time.sleep(0.05)
            if rc._procs():
                return f"processes survive in {where}"
        except OSError as exc:
            return f"{where}: {exc}"
        rc.remove()
        if where.exists():
            return f"{where} could not be removed"
    return None


def _drop_ledger(ledger: Path | None) -> None:
    if ledger is not None:
        try:
            ledger.unlink()
        except OSError:
            pass


def _drop(obj: Path, kind: str) -> None:
    if kind == "dir":
        obj.rmdir()
    else:
        obj.unlink()


def _rename_noreplace(src: Path, dst: Path) -> None:
    """Rename src to dst atomically, failing if dst exists. Never overwrites.

    Linux: renameat2(RENAME_NOREPLACE). If libc lacks it, a file is
    hard-linked (link fails if dst exists) and src removed only after the
    link succeeded; a directory then cannot be moved and this raises.
    Windows: rename never replaces. Anything else raises.
    """
    if sys.platform.startswith("linux"):
        import ctypes

        libc = ctypes.CDLL(None, use_errno=True)
        fn = getattr(libc, "renameat2", None)
        if fn is not None:
            at_fdcwd, rename_noreplace = -100, 1
            rc = fn(at_fdcwd, os.fsencode(str(src)), at_fdcwd, os.fsencode(str(dst)), rename_noreplace)
            if rc != 0:
                err = ctypes.get_errno()
                raise OSError(err, os.strerror(err), str(dst))
            return
        if Path(src).is_dir() and not Path(src).is_symlink():
            raise OSError(f"no atomic no-replace rename for directory {src}")
        os.link(src, dst)
        Path(src).unlink()
        return
    if os.name == "nt":
        os.rename(src, dst)
        return
    raise OSError(f"no atomic no-replace rename on {sys.platform}")


@dataclass(frozen=True)
class Custody:
    """A fresh per-run custody dir and the identity it must still have."""

    path: Path
    dev: int
    ino: int


def make_custody(project_root: Path) -> Custody:
    """Create .aidocs-sandbox/custody-<id> (0700, exclusive) and record its identity.

    It is ro-bound for the whole run (denyWrite), so the box cannot write
    into it, rename it or replace its contents; it is used afterwards only if
    its identity still matches.
    """
    where = Path(project_root) / SANDBOX_DIRNAME / f"custody-{uuid.uuid4().hex[:8]}"
    os.mkdir(where, 0o700)
    st = os.lstat(where)
    return Custody(where, st.st_dev, st.st_ino)


def _custody_ok(custody: Custody | None) -> bool:
    if custody is None:
        return False
    try:
        st = os.lstat(custody.path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return False
    if (st.st_dev, st.st_ino) != (custody.dev, custody.ino):
        return False
    return os.name == "nt" or not (st.st_mode & 0o077)


def remove_placeholders(
    made: Sequence[Placeholder], dirs: Sequence[Path], custody: Custody | None
) -> list[str]:
    """Retire placeholders that are provably unchanged; report every other one.

    Caller holds the project lock. Nothing destructive happens unless the
    custody dir still has its recorded identity; otherwise every placeholder
    is kept in place and reported. Each placeholder is checked in place,
    moved (no-replace) into custody, checked again, and only then deleted.
    If the moved object is not the placeholder it is restored with a
    no-replace rename; if the original name was taken meanwhile it stays in
    custody, and both exact paths are reported. Nothing is ever overwritten
    and no unverified object is ever deleted.
    """
    present = [ph for ph in made if Path(ph.target).exists() or Path(ph.target).is_symlink()]
    if made and not _custody_ok(custody):
        where = custody.path if custody is not None else "(none)"
        return [f"{ph.target} (kept: custody {where} could not be verified)" for ph in present]
    changed: list[str] = []
    for ph in made:
        target = Path(ph.target)
        if ph not in present:
            changed.append(f"{target} (vanished)")
            continue
        if not _placeholder_matches(ph, target, check_ctime=True):
            changed.append(str(target))
            continue
        moved = custody.path / f"{target.name}-{uuid.uuid4().hex[:8]}"
        try:
            _rename_noreplace(target, moved)
        except OSError:
            changed.append(f"{target} (could not be moved into custody)")
            continue
        if _placeholder_matches(ph, moved, check_ctime=False):
            try:
                _drop(moved, ph.kind)
            except OSError:
                changed.append(f"{target} (in custody at {moved}, not deleted)")
            continue
        try:
            _rename_noreplace(moved, target)
            changed.append(f"{target} (replaced after check; restored in place)")
        except OSError:
            changed.append(
                f"{target} (replaced after check; the original name is now taken, "
                f"displaced object kept in custody at {moved})"
            )
    for parent in reversed(list(dirs)):
        try:
            parent.rmdir()
        except OSError:
            pass
    return changed


@dataclass(eq=False)
class SandboxPlan:
    """What code_runner_detached spawns, and how it settles the run afterwards."""

    argv: list[str]
    env: dict[str, str]
    cwd: Path
    profile: str
    rendered_policy: Path
    cgroup: RunCgroup
    policy_sha256: str
    prepare_ms: int
    js_runtime: str = "node"
    watch_absent: list[Path] = field(default_factory=list)
    socket_dir: Path | None = None
    started_marker: Path | None = None
    placeholders: list[Placeholder] = field(default_factory=list)
    placeholder_dirs: list[Path] = field(default_factory=list)
    lock: Any = None
    ledger: Path | None = None
    custody: Custody | None = None
    _outcome: SandboxOutcome | None = None


    def _release(self) -> None:
        """Retire placeholders, drop the ledger, then let the next run in."""
        try:
            changed = remove_placeholders(self.placeholders, self.placeholder_dirs, self.custody)
            if not changed:
                _drop_ledger(self.ledger)
            if _custody_ok(self.custody):
                try:
                    self.custody.path.rmdir()
                except OSError:
                    pass
            return changed
        finally:
            if self.lock is not None:
                lock, self.lock = self.lock, None
                lock.release()

    def finalize(self, returncode: int, *, timed_out: bool) -> SandboxOutcome:
        if self._outcome is not None:
            return self._outcome
        try:
            report = self.cgroup.collect()
        except Exception:  # noqa: BLE001 - unreadable means not provably clean
            report = None
        outcome = classify_exit(returncode, report, timed_out=timed_out)
        created, placeholders = _quarantine_created(
            self.watch_absent, Path(self.cwd) / SANDBOX_DIRNAME / "quarantine", self.started_marker
        )
        if placeholders:
            extra = "removed empty SRT mount placeholder(s) " + ", ".join(placeholders)
            note = outcome.log_note + "; " + extra if outcome.log_note else "[aidocs-sandbox] " + extra
            outcome = SandboxOutcome(outcome.exit_code, outcome.verdict, outcome.reason, note)
        if created:
            moved = (
                "the run created protected path(s) "
                + ", ".join(created)
                + f"; moved to {SANDBOX_DIRNAME}/quarantine"
            )
            if outcome.verdict == "resource_limit":
                # The limit kill is the primary verdict; the finding rides along.
                outcome = SandboxOutcome(
                    outcome.exit_code, outcome.verdict, outcome.reason, outcome.log_note + "; " + moved
                )
            else:
                code = outcome.exit_code if outcome.exit_code != 0 else SANDBOX_FAILED_EXIT_CODE
                outcome = SandboxOutcome(
                    code,
                    "sandbox_failed",
                    "protected_path_created",
                    f"[aidocs-sandbox] sandbox_failed: {moved}; exit status {code}",
                )
        changed = self._release()
        if changed:
            what = "protected placeholder(s) changed despite the read-only bind: " + ", ".join(changed)
            if outcome.verdict == "resource_limit":
                outcome = SandboxOutcome(
                    outcome.exit_code, outcome.verdict, outcome.reason, outcome.log_note + "; " + what
                )
            else:
                code = outcome.exit_code if outcome.exit_code != 0 else SANDBOX_FAILED_EXIT_CODE
                outcome = SandboxOutcome(
                    code,
                    "sandbox_failed",
                    "protected_path_changed",
                    f"[aidocs-sandbox] sandbox_failed: {what}; exit status {code}",
                )
        self._outcome = outcome
        _discard_rendered(self.rendered_policy)
        _remove_socket_dir(self.socket_dir)
        return self._outcome

    def abort(self) -> None:
        """The spawn never happened: drop the cgroup and the rendered policy."""
        self.cgroup.remove()
        _discard_rendered(self.rendered_policy)
        _remove_socket_dir(self.socket_dir)
        self._release()

    def describe(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "prepare_ms": self.prepare_ms,
            "policy_sha256": self.policy_sha256,
            "srt_version": SRT_PINNED_VERSION,
            "js_runtime": self.js_runtime,
        }


# -- render dir and canary ---------------------------------------------------


def check_render_dir(host: SandboxHost, work_dir: Path) -> Path | SandboxRefusal:
    """The private dir rendered policies live in: ours, 0700, outside the work dir."""
    rd = Path(str(host.render_parent))
    work = Path(work_dir)
    if _inside(rd, work):
        return _refuse(SANDBOX_FAILED, "render_dir_unsafe", f"{rd} is inside the writable work dir")
    try:
        if not rd.exists():
            os.mkdir(rd, 0o700)
        st = host.stat(rd)
    except OSError as exc:
        return _refuse(SANDBOX_FAILED, "render_dir_unsafe", f"{rd}: {exc}")
    if (
        stat.S_ISLNK(st.st_mode)
        or not stat.S_ISDIR(st.st_mode)
        or st.st_uid != host.geteuid()
        or st.st_mode & 0o077
    ):
        return _refuse(SANDBOX_FAILED, "render_dir_unsafe", f"{rd} must be a 0700 dir owned by this uid")
    return rd


def check_socket_room(render_dir: Path, name_of: Callable[[Path], str] = str) -> SandboxRefusal | None:
    """Refuse when SRT bridge socket paths under render_dir would not fit sun_path."""
    longest = name_of(Path(render_dir)).rstrip("/") + "/s-" + "0" * 8 + "/" + _SRT_SOCKET_NAME
    size = len(longest.encode())
    if size > SUN_PATH_MAX:
        return _refuse(
            SANDBOX_FAILED,
            "socket_path_too_long",
            f"SRT bridge sockets under {render_dir} would be {size} bytes; the Linux "
            f"limit is {SUN_PATH_MAX}. Use a shorter temp dir for the gate user.",
        )
    return None


def make_socket_dir(render_dir: Path) -> Path:
    """A fresh 0700 dir for SRT own TMPDIR (bridge sockets, scratch).

    Readable inside the box (allowRead, so the bound socket files stay
    reachable under denyRead /), never writable there (not in allowWrite).
    """
    sock = Path(render_dir) / f"s-{uuid.uuid4().hex[:8]}"
    os.mkdir(sock, 0o700)
    return sock


def _remove_socket_dir(sock: Path | None) -> None:
    if sock is None:
        return
    try:
        sock.rmdir()
    except OSError:
        pass


def _canary_body(work: Path, outside: Path, port: int) -> str:
    out_f = shlex.quote(str(outside / CANARY_OUTSIDE_NAME))
    in_f = shlex.quote(str(work / CANARY_INSIDE_NAME))
    return "\n".join(
        [
            (
                f"if ( : > {out_f} ) 2>/dev/null; then echo AIDOCS_CANARY_OUTSIDE=written; "
                "else echo AIDOCS_CANARY_OUTSIDE=denied; fi"
            ),
            (
                f"if ( echo ok > {in_f} ) 2>/dev/null; then echo AIDOCS_CANARY_INSIDE=written; "
                "else echo AIDOCS_CANARY_INSIDE=denied; fi"
            ),
            (
                f"if ( exec 3<>/dev/tcp/127.0.0.1/{port} ) 2>/dev/null; then "
                "echo AIDOCS_CANARY_LOOPBACK=connected; else echo AIDOCS_CANARY_LOOPBACK=denied; fi"
            ),
            "exit 0",
        ]
    )


def _accepted(listener: socket.socket) -> bool:
    try:
        conn, _ = listener.accept()
    except OSError:
        return False
    conn.close()
    return True


def _cleanup_canary(base: Path) -> None:
    """Remove what the canary itself made; anything else stays for inspection."""
    work = base / "work"
    sbx = work / SANDBOX_DIRNAME
    for f in (work / CANARY_INSIDE_NAME, base / "outside" / CANARY_OUTSIDE_NAME):
        try:
            f.unlink()
        except OSError:
            pass
    for d in (sbx / "home", sbx / "tmp", sbx, work, base / "outside", base):
        try:
            d.rmdir()
        except OSError:
            pass


def run_canary(
    host: SandboxHost,
    template: Mapping[str, Any],
    profile: SandboxProfile,
    toolchain: Mapping[str, Any],
) -> SandboxRefusal | None:
    """Prove the box behaves before trusting it. Cached per toolchain and pin."""
    key = (
        profile.name,
        profile.template_sha256,
        str(toolchain["node_version"]),
        SRT_PINNED_VERSION,
        str(toolchain["node"]),
    )
    with _CANARY_LOCK:
        passed_at = _CANARY_PASSED.get(key)
    if passed_at is not None and time.monotonic() - passed_at < CANARY_TTL_SECONDS:
        return None
    render_dir = Path(str(host.render_parent))
    base = render_dir / f"canary-{uuid.uuid4().hex[:8]}"
    work, outside = base / "work", base / "outside"
    listener: socket.socket | None = None
    policy: Path | None = None
    sock: Path | None = None
    try:
        for d in (base, work, outside):
            os.mkdir(d, 0o700)
        sock = make_socket_dir(render_dir)
        dirs = prepare_work_dir(work)
        if isinstance(dirs, SandboxRefusal):
            return _refuse(SANDBOX_FAILED, "canary_failed", dirs.detail)
        home, tmp = dirs
        policy = render_policy(
            template,
            work_dir=work,
            project_root=work,
            render_dir=render_dir,
            tag="canary",
            extra_read=[sock],
        )
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(4)
        listener.setblocking(False)
        port = int(listener.getsockname()[1])
        script = "/bin/bash -c " + shlex.quote(_canary_body(work, outside, port))
        env, _ = build_sandbox_env({}, home=home, tmp=tmp, readable_roots=[work], srt_tmp=sock)
        argv = build_srt_argv(
            node=Path(toolchain["node"]), cli=Path(toolchain["cli"]), policy=policy, script=script
        )
        try:
            rc, output = host.run_probe(argv, env=env, cwd=str(work), timeout=CANARY_TIMEOUT_SECONDS)
        except Exception as exc:  # noqa: BLE001 - a canary that cannot run is a failed canary
            return _refuse(SANDBOX_FAILED, "canary_failed", f"canary did not run: {exc}")
        connected = _accepted(listener)
        markers = dict(re.findall(r"AIDOCS_CANARY_(\w+)=(\w+)", output or ""))
        problems: list[str] = []
        if rc != 0:
            problems.append(f"exit {rc}")
        if markers.get("OUTSIDE") != "denied" or (outside / CANARY_OUTSIDE_NAME).exists():
            problems.append("a write outside the work dir was not denied")
        if markers.get("INSIDE") != "written" or not (work / CANARY_INSIDE_NAME).is_file():
            problems.append("a write inside the work dir failed")
        if markers.get("LOOPBACK") != "denied" or connected:
            problems.append("a loopback connect was not denied")
        if problems:
            tail = (output or "")[-300:]
            return _refuse(SANDBOX_FAILED, "canary_failed", "; ".join(problems) + f" (output: {tail!r})")
        with _CANARY_LOCK:
            _CANARY_PASSED[key] = time.monotonic()
        return None
    except OSError as exc:
        return _refuse(SANDBOX_FAILED, "canary_failed", f"canary setup failed: {exc}")
    finally:
        if listener is not None:
            listener.close()
        _discard_rendered(policy)
        _remove_socket_dir(sock)
        _cleanup_canary(base)


# -- entry points ------------------------------------------------------------


def sandbox_mode(project_root: Path | None) -> str:
    """The project setting run.sandbox: off | ai_test | all, or unknown.

    unknown (the setting could not be read, or holds a value this code does
    not know) makes the caller refuse: the run is not guessed into the open.
    """
    try:
        from .config_resolver import LayeredConfigResolver

        value = LayeredConfigResolver().resolve("run.sandbox", project_root).value
    except Exception:  # noqa: BLE001 - unreadable config fails closed
        return "unknown"
    if value is None:
        return "off"
    mode = str(value).strip().lower()
    return mode if mode in SANDBOX_MODES else "unknown"


def profile_for(mode: str, *, argv_mode: bool) -> str | None:
    """Which profile wraps this spawn, or None. argv mode is ai_test, shell mode ai_run."""
    if mode == "all":
        return "ai_test" if argv_mode else "ai_run"
    if mode == "ai_test" and argv_mode:
        return "ai_test"
    return None


def _uncovered_protections(
    policy: Path,
    project_root: Path,
    placeholders: Sequence[Placeholder],
    extra_deny_write: Sequence[Path] = (),
) -> list[str]:
    """Every protected target that exists now must be denied in the rendered policy."""
    try:
        fs = json.loads(Path(policy).read_text(encoding="utf-8")).get("filesystem", {})
    except (OSError, ValueError):
        return ["(rendered policy unreadable)"]
    deny_w = set(fs.get("denyWrite", []))
    deny_r = set(fs.get("denyRead", []))
    missing = [str(ph.target) for ph in placeholders if str(ph.target) not in deny_w]
    missing += [str(x) for x in extra_deny_write if str(x) not in deny_w]
    for rel in PROTECTED_WRITE:
        if any(x.startswith(rel + "/") for x in SRT_MANDATORY_DENY):
            continue
        target = Path(project_root) / rel
        if (target.exists() or target.is_symlink()) and str(target) not in deny_w:
            missing.append(str(target))
    for rel in PROTECTED_READ:
        target = Path(project_root) / rel
        if (target.exists() or target.is_symlink()) and str(target) not in deny_r:
            missing.append(str(target) + " (read)")
    return sorted(set(missing))


def prepare_sandboxed_spawn(
    *,
    project_root: Path,
    work_dir: Path,
    popen_argv: Sequence[str],
    argv_mode: bool,
    base_env: Mapping[str, str],
    run_tag: str,
    host: SandboxHost | None = None,
) -> SandboxPlan | SandboxRefusal:
    """Every check, then a plan. Any failure is a refusal and nothing runs."""
    started = time.monotonic()
    host = host or SandboxHost()
    if not str(host.platform).startswith("linux"):
        return _refuse(SANDBOX_UNAVAILABLE, "not_linux", f"platform {host.platform!r}")
    if host.geteuid() == 0:
        return _refuse(SANDBOX_UNAVAILABLE, "running_as_root", "SRT refuses euid 0; run the gate as its service user")
    toolchain = check_toolchain(host)
    if isinstance(toolchain, SandboxRefusal):
        return toolchain
    profile = PROFILES.get("ai_test" if argv_mode else "ai_run")
    if profile is None:
        return _refuse(SANDBOX_FAILED, "unknown_profile", "no profile for this spawn")
    template = load_policy_template(host, profile)
    if isinstance(template, SandboxRefusal):
        return template
    # Self-check: the policy must not hide what SRT runs inside the namespace
    # (apply-seccomp runs after the mounts) or the toolchain itself. A future
    # template edit that would do so is refused here, by name, not discovered
    # as a mysterious canary exit 127.
    needed = [toolchain["helper"], toolchain["cli"], toolchain["node"], *toolchain["tools"].values()]
    exposed = [t for t in TRUST_PATHS if not policy_hides(template, [t])]
    if exposed:
        return _refuse(
            SANDBOX_FAILED,
            "policy_exposes_trust_root",
            "the policy leaves these readable inside the box: " + ", ".join(exposed),
        )
    hidden = policy_hides(template, [host.path_for_policy(Path(x)) for x in needed])
    if hidden:
        return _refuse(
            SANDBOX_FAILED,
            "policy_hides_toolchain",
            "the policy makes these unreadable inside the box: " + ", ".join(hidden),
        )
    work = Path(work_dir)
    render_dir = check_render_dir(host, work)
    if isinstance(render_dir, SandboxRefusal):
        return render_dir
    room = check_socket_room(render_dir, host.path_for_policy)
    if room is not None:
        return room
    dirs = prepare_work_dir(work)
    if isinstance(dirs, SandboxRefusal):
        return dirs
    home, tmp = dirs
    proot = Path(project_root)
    for rel in REQUIRED_PROTECTED:
        required = proot / rel
        if required.is_symlink() or not required.is_dir():
            return _refuse(
                SANDBOX_FAILED,
                "protected_path_missing",
                f"{required} must exist as a real directory so it can be hidden from the run",
            )
    watch_absent = [
        proot / rel for rel in PROTECTED_WRITE if not ((proot / rel).exists() or (proot / rel).is_symlink())
    ]
    readable = [Path(r) for r in template.get("filesystem", {}).get("allowRead", [])]
    for root in readable:
        if _inside(work, root) or _inside(root, work):
            return _refuse(
                SANDBOX_FAILED, "work_dir_invalid", f"{work} overlaps the read-only system root {root}"
            )
    cgroup_root = check_cgroup_root(host)
    if isinstance(cgroup_root, SandboxRefusal):
        return cgroup_root
    canary = run_canary(host, template, profile, toolchain)
    if canary is not None:
        return canary
    # Absent protected paths get placeholders NOW, before anything untrusted
    # runs, so the rendered policy ro-binds them for the whole run.
    # SERIALIZE: one sandboxed run per project, from here until its cleanup.
    # Without this a second run can see the first run placeholders, record
    # none, and render after the first removed them: no deny, no watcher.
    key = _project_key(proot)
    lock = host.acquire_lock(render_dir / f"lock-{key}", LOCK_WAIT_SECONDS)
    if lock is None:
        return _refuse(
            SANDBOX_UNAVAILABLE,
            "project_sandbox_busy",
            f"another sandboxed run holds this project for more than {LOCK_WAIT_SECONDS:.0f}s",
        )
    ledger = render_dir / f"ledger-{key}.json"
    try:
        custody = make_custody(proot)
    except OSError as exc:
        lock.release()
        return _refuse(SANDBOX_FAILED, "protected_path_unprovisionable", f"custody: {exc}")
    try:
        # A holder that died left its placeholders: retire them, same rules.
        try:
            state = load_ledger(ledger)
        except LedgerInvalid as exc:
            # Never read as no previous run: keep it, spawn nothing.
            try:
                custody.path.rmdir()
            except OSError:
                pass
            lock.release()
            return _refuse(SANDBOX_FAILED, "ledger_invalid", str(exc))
        if state is not None:
            left, left_dirs, left_cgroups = state
            problem = reap_recorded_cgroups(host, left_cgroups)
            if problem:
                try:
                    custody.path.rmdir()
                except OSError:
                    pass
                lock.release()
                return _refuse(SANDBOX_FAILED, "previous_run_unreaped", problem)
            remove_placeholders(left, left_dirs, custody)
            _drop_ledger(ledger)
        provisioned = provision_placeholders(proot, custody)
        if isinstance(provisioned, SandboxRefusal):
            lock.release()
            return provisioned
        placeholders, placeholder_dirs = provisioned
        write_ledger(ledger, placeholders, placeholder_dirs)
    except OSError as exc:
        lock.release()
        return _refuse(SANDBOX_FAILED, "protected_path_unprovisionable", f"ledger: {exc}")

    def _undo() -> None:
        try:
            if not remove_placeholders(placeholders, placeholder_dirs, custody):
                _drop_ledger(ledger)
            if _custody_ok(custody):
                try:
                    custody.path.rmdir()
                except OSError:
                    pass
        finally:
            lock.release()

    watch_absent = [
        proot / rel for rel in PROTECTED_WRITE if not ((proot / rel).exists() or (proot / rel).is_symlink())
    ]
    stale = tmp / RUN_STARTED_MARKER
    try:
        if stale.exists() or stale.is_symlink():
            stale.unlink()
    except OSError as exc:
        _undo()
        return _refuse(SANDBOX_FAILED, "work_dir_invalid", f"cannot clear {stale}: {exc}")
    try:
        sock = make_socket_dir(render_dir)
    except OSError as exc:
        _undo()
        return _refuse(SANDBOX_FAILED, "render_failed", f"socket dir: {exc}")
    env, inner_search = build_sandbox_env(
        base_env, home=home, tmp=tmp, readable_roots=[work, *readable], srt_tmp=sock
    )
    try:
        script = script_for(
            popen_argv, argv_mode=argv_mode, inner_path=inner_search, inner_tmp=str(tmp)
        )
    except ValueError as exc:
        _remove_socket_dir(sock)
        _undo()
        return _refuse(SANDBOX_FAILED, "argv_shape", str(exc))
    try:
        policy = render_policy(
            template,
            work_dir=work,
            project_root=Path(project_root),
            render_dir=render_dir,
            tag=run_tag,
            extra_read=[sock],
            extra_deny_write=[custody.path],
        )
    except OSError as exc:
        _remove_socket_dir(sock)
        _undo()
        return _refuse(SANDBOX_FAILED, "render_failed", str(exc))
    missing = _uncovered_protections(policy, proot, placeholders, [custody.path])
    if missing:
        _discard_rendered(policy)
        _remove_socket_dir(sock)
        _undo()
        return _refuse(
            SANDBOX_FAILED,
            "protected_mount_missing",
            "the rendered policy does not deny: " + ", ".join(missing),
        )
    cgroup = RunCgroup.create(host, cgroup_root, run_tag, profile)
    if isinstance(cgroup, SandboxRefusal):
        _discard_rendered(policy)
        _remove_socket_dir(sock)
        _undo()
        return cgroup
    try:
        write_ledger(ledger, placeholders, placeholder_dirs, [cgroup.path])
    except OSError as exc:
        cgroup.remove()
        _discard_rendered(policy)
        _remove_socket_dir(sock)
        _undo()
        return _refuse(SANDBOX_FAILED, "protected_path_unprovisionable", f"ledger: {exc}")
    argv = build_srt_argv(
        node=Path(toolchain["node"]),
        cli=Path(toolchain["cli"]),
        policy=policy,
        script=script,
        cgroup_procs=cgroup.path / "cgroup.procs",
    )
    return SandboxPlan(
        argv=argv,
        env=env,
        cwd=work,
        profile=profile.name,
        rendered_policy=policy,
        cgroup=cgroup,
        policy_sha256=profile.template_sha256,
        prepare_ms=int((time.monotonic() - started) * 1000),
        js_runtime=str(toolchain["runtime_kind"]),
        watch_absent=watch_absent,
        socket_dir=sock,
        started_marker=tmp / RUN_STARTED_MARKER,
        placeholders=placeholders,
        placeholder_dirs=placeholder_dirs,
        lock=lock,
        ledger=ledger,
        custody=custody,
    )
