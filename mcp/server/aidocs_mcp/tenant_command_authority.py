"""Who may start a tenant-chosen command over the web gate -- ONE authority.

On the gate a command runs on the gate host as the gate's own OS user. The same
user can read the gate's secret files and the parent process environment
whatever the child is handed, so the boundary is the ROLE: only a principal
whose live gate role is super admin may start one. Anyone else, and any caller
whose role cannot be established, is refused before anything is spawned. The
allowlisted child environment is defence in depth behind that boundary, never a
substitute for it.

No setting is read here. Nothing a tenant can write (config_set, project files,
token scopes) changes the answer. Local (non-gate) callers are untouched: every
function below is a pass-through when the call did not come from the web gate.

Public module: it imports no gate file. The role verdict is the gate's, reached
through the sealed gate-hooks seam; with no hook registered the answer is no.

Three things make a call web-gate originated, any one of them:
  * a gate dispatch is in scope (``with_gate_execution_scope`` and friends);
  * the gate marked the request (``web_gate_request``);
  * this PROCESS is serving the web gate (``serving_web_gate``), so a thread that
    lost its request context is refused instead of being mistaken for local.
"""

from __future__ import annotations

import contextvars
import logging
import os
import re
import sys
import threading
import weakref
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from typing import Any

from . import gate_hooks, spawn_authority

REFUSAL_CODE = "command_execution_requires_super_admin"
REFUSAL_REASON = (
    "over the web gate only a super admin may start a command on the gate host, "
    "because it runs as the gate's own OS user. Your live gate role is not super "
    "admin, or could not be established. A token scope or a config setting does "
    "not change this. Nothing was started."
)

#: Gate tools whose whole purpose is starting a tenant-chosen command.
COMMAND_TOOLS: frozenset[str] = frozenset({"ai_run", "ai_test"})

#: Consolidator tools: the ``action`` values that start a worker, which is an
#: agent with a shell driven by a tenant-chosen prompt.
_COMMAND_ACTIONS: dict[str, frozenset[str]] = {
    "ai_lane": frozenset({"spawn", "delegate", "resume"}),
    "ai_plan": frozenset({"spawn", "dispatch"}),
    "ai_worker": frozenset({"resume"}),
}

#: Allowlisted for a local governed child, withheld from a gate child: it is a
#: socket to the gate account's own ssh keys.
_WITHHELD_FROM_GATE_CHILD: frozenset[str] = frozenset({"SSH_AUTH_SOCK"})

#: Non-secret switches the server sets on its own git children.
_SERVER_GIT_SWITCHES: frozenset[str] = frozenset(
    {
        "GCM_INTERACTIVE",
        "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_CONFIG_SYSTEM",
        "GIT_PAGER",
        "GIT_TERMINAL_PROMPT",
        "PAGER",
    }
)

#: The only other variables a server call site may add to its gate child.
_SITE_ADDITIONS: dict[tuple[str, str], frozenset[str]] = {
    # The org token, read by the inline credential helper.
    ("gate_git_transport.py", "run_credentialed_git"): frozenset({"AIDOCS_GIT_CREDENTIAL"}),
}

#: ShellEgressService's one spawn. Shared by argv-form git (fixed program) and
#: by shell strings (tenant command), so it is judged by the program it starts.
_EGRESS_SITE = ("shell_egress_service.py", "_run_capture_tree_kill")


logger = logging.getLogger("aidocs.tenant_command_authority")

#: WHY a web-gate program start was refused. The top-level code stays
#: ``command_execution_requires_super_admin`` for every kind (clients and tests key on
#: it); this stable subtype separates what a tenant can act on. Only the first is
#: fixed by the caller's role.
SUBTYPE_ROLE = "caller_role"
SUBTYPE_CONFIG = "checkout_git_configuration"
SUBTYPE_EXECUTABLE = "server_git_executable"

_PUBLIC_MAX = 320

#: The only configuration keys and options a refusal may name to a tenant: a fixed
#: list of constants. A key that is not on it (a name the tenant chose) is never
#: shown; the category alone is.
_SAFE_KEYS = frozenset(
    """core.fsmonitor core.hookspath core.askpass core.sshcommand core.gitproxy core.pager
    core.editor core.alternaterefscommand core.worktree filter.*.clean filter.*.smudge
    filter.*.process filter.*.required diff.external diff.*.textconv diff.*.command
    include.path includeif.*.path credential.helper credential.*.helper remote.*.uploadpack
    remote.*.receivepack remote.*.proxy remote.*.vcs url.*.insteadof url.*.pushinsteadof
    protocol.*.allow submodule.*.update hook.*.command hook.*.event trailer.*.command
    tar.*.command http.proxy sendemail.smtpserver gpg.program gpg.*.program
    merge.*.driver mergetool.*.cmd difftool.*.cmd man.*.cmd web.browser""".split()
)
_SAFE_OPTIONS = frozenset(
    {"--upload-pack", "--receive-pack", "--exec", "--config-env", "--open-files-in-pager",
     "--ext-diff", "--textconv", "--filters"}
)  # fmt: skip


def _with_key(text: str, key: str, safe: frozenset[str]) -> str:
    return f"{text} ({key.lower()})" if key.lower() in safe else text


def _git_public_reason(why: str, subtype: str) -> str:
    """A fixed-vocabulary reason for a tenant. ``why`` (which may repeat names the
    tenant chose) is read only to pick a category, and a key or flag is repeated only
    when it is on the known-safe constant list."""
    if subtype == SUBTYPE_EXECUTABLE:
        return "the server's git could not be started safely"
    text = str(why)
    match = re.fullmatch(r"repository configuration sets (\S+), which is not known to be inert", text)
    if match:
        return _with_key(
            "the checkout's git configuration sets a setting that is not known to be inert",
            match[1],
            _SAFE_KEYS,
        )
    match = re.fullmatch(
        r"repository configuration sets (\S+) to a value that git releases read differently", text
    )
    if match:
        return _with_key(
            "the checkout's git configuration is read differently by different git releases",
            match[1],
            _SAFE_KEYS,
        )
    if text.startswith("repository configuration is read differently"):
        return "the checkout's git configuration is read differently by different git releases"
    match = re.fullmatch(r"the git option (\S+) names a program", text)
    if match:
        return _with_key("git was asked to use an option that names a program", match[1], _SAFE_OPTIONS)
    return "the checkout's git configuration or layout could not be judged to be safe"


def _note_refusal(exc: "TenantCommandRefused") -> None:
    """Internal telemetry: the FULL reason, tenant and subtype. Never a response."""
    try:
        logger.warning(
            "web-gate program start refused: subtype=%s tenant=%s reason=%s",
            exc.subtype, caller_tenant(), exc.internal_reason,
        )  # fmt: skip
    except Exception:  # noqa: BLE001 - telemetry never changes the refusal
        pass


class TenantCommandRefused(PermissionError):
    """A web-gate caller without command authority reached a spawn.

    ``str()``, ``repr()`` and ``args`` hold only the PUBLIC text, so a generic
    ``except Exception`` that stringifies it cannot leak a path or a name the tenant
    chose. The full reason is ``internal_reason`` (logged, never answered)."""

    blocked_by = REFUSAL_CODE
    subtype = SUBTYPE_ROLE

    def __init__(self, detail: str = "") -> None:
        self.internal_reason = str(detail)
        super().__init__(f"{REFUSAL_CODE}: {self.public_detail()}")
        _note_refusal(self)

    def public_detail(self) -> str:
        return f"[{self.subtype}] {REFUSAL_REASON}"


class GitCheckoutRefused(TenantCommandRefused, RuntimeError):
    """Server git would have run in a checkout that could make it run a program, or
    with a git the server could not vouch for.

    Also a ``RuntimeError``: that is what every internal git caller handles. Two
    subtypes, neither fixed by super-admin rights: the checkout's git configuration
    (the repository has to be corrected) and the server's git executable (an operator
    matter)."""

    def __init__(self, why: str, subtype: str = SUBTYPE_CONFIG) -> None:
        self.internal_reason = str(why)
        self.subtype = subtype
        self.public_reason = _git_public_reason(why, subtype)
        PermissionError.__init__(self, f"{REFUSAL_CODE}: {self.public_detail()}")
        _note_refusal(self)

    def public_detail(self) -> str:
        if self.subtype == SUBTYPE_EXECUTABLE:
            tail = "This is a server condition: the operator has to look at it. Nothing was started."
        else:
            tail = (
                "The repository's git configuration has to be corrected before git can run "
                "here. Nothing was started."
            )
        text = f"[{self.subtype}] git is not started here because {self.public_reason}. {tail}"
        return text[:_PUBLIC_MAX]


def public_refusal(exc: BaseException) -> tuple[str, str, str]:
    """(code, subtype, detail): the ONE mapping from a refused program start to what a
    tenant is told. Every place that answers for it uses this, never its own text."""
    subtype = str(getattr(exc, "subtype", SUBTYPE_ROLE))
    detail = exc.public_detail() if isinstance(exc, TenantCommandRefused) else REFUSAL_REASON
    return REFUSAL_CODE, subtype, detail


#: Set by the gate around one request: a 1-tuple holding its principal.
_request: contextvars.ContextVar[tuple[dict | None] | None] = contextvars.ContextVar(
    "_web_gate_command_request",
    default=None,
)
#: Non-zero while this process is serving the web gate. A count of live references,
#: every change under ``_serving_lock``: overlapping scopes in different threads each
#: hold their OWN reference, and the marker drops only when the last one is released.
_serving_depth = 0
_serving_lock = threading.Lock()


class web_gate_request:
    """Mark the current context as one web-gate request by ``principal``.

    A class, not ``@contextmanager``: that helper assigns ``__traceback__`` on a
    passing exception, which a frozen-dataclass refusal (``EditRefusal``) rejects.
    """

    def __init__(self, principal: Any) -> None:
        self._held = dict(principal) if isinstance(principal, dict) else None

    def __enter__(self) -> None:
        self._token = _request.set((self._held,))

    def __exit__(self, *_exc: object) -> None:
        _request.reset(self._token)


@contextmanager
def serving_web_gate() -> Iterator[None]:
    """Mark this PROCESS as the web gate for as long as it serves."""
    global _serving_depth
    with _serving_lock:
        _serving_depth += 1
    try:
        yield
    finally:
        with _serving_lock:
            _serving_depth -= 1


@contextmanager
def web_gate_policy() -> Iterator[None]:
    """Run the block under the web-gate policy. For code that runs git in a tenant checkout
    from OUTSIDE the gate server (a deploy sweep, a CLI), so that no caller has to remember
    the switch and the server's checkout guard, trusted git and pinned environment apply to
    it too.

    It ALWAYS takes its own reference (never "already inside, so skip"): the marker is
    process-wide, so a second thread that skipped because it saw the first call's reference
    would lose the policy the moment the first call left. References are counted under a
    lock, so overlapping calls in any order leave the process marked until the last one
    ends. The gate server's permanent marker (``cmd_serve``) is the same mechanism and is
    simply never released while it serves."""
    with serving_web_gate():
        yield


def web_gate_originated() -> bool:
    from .mcp_server_runtime_helpers import in_gate_dispatch

    return in_gate_dispatch() or _request.get() is not None or _serving_depth > 0


def _caller() -> dict | None:
    """The principal of the current web-gate call, or None when unestablished.

    Inside a gate dispatch only the dispatched principal counts: a dispatch that
    bound none has none, whatever an outer scope held.
    """
    from .mcp_server_runtime_helpers import current_gate_principal, in_gate_dispatch

    if in_gate_dispatch():
        return current_gate_principal()
    held = _request.get()
    return held[0] if held else None


def caller_tenant() -> str:
    """The tenant of the current web-gate caller, from the server-resolved
    principal; '' when there is none or it names no tenant."""
    principal = _caller()
    return str(principal.get("tenant_id") or "").strip() if isinstance(principal, dict) else ""


def may_start_commands(principal: Any) -> bool:
    """True only when the gate positively says this principal is a super admin."""
    hook = gate_hooks.get(gate_hooks.SUPER_ADMIN)
    if hook is None or not isinstance(principal, dict):
        return False
    try:
        return hook(principal) is True
    except Exception:  # noqa: BLE001 - an unanswerable role is a refusal
        return False


def current_caller_refused() -> bool:
    """True when this is a web-gate call that may not start a command."""
    return web_gate_originated() and not may_start_commands(_caller())


def command_prompt_refused(tool_name: str, tool_input: Mapping[str, Any]) -> bool:
    """True when this call would start a command and this web-gate caller may
    not: it must be told so, never asked to confirm or approve it."""
    name = str(tool_name or "").rsplit("__", 1)[-1]
    action = str(tool_input.get("action") or "").strip()
    starts = name in COMMAND_TOOLS or action in _COMMAND_ACTIONS.get(name, frozenset())
    return starts and current_caller_refused()


def refusal_result(command: str = "") -> dict[str, Any]:
    """The tool-shaped refusal every command door returns."""
    return {
        "ok": False,
        "err": REFUSAL_REASON,
        "error": REFUSAL_REASON,
        "blocked_by": REFUSAL_CODE,
        "command": command,
    }


def carry_to_thread(fn: Callable[..., Any]) -> Callable[..., Any]:
    """``fn`` bound to the current web-gate caller, for a plain ``Thread``.

    A new thread starts with an empty context, which would lose the caller. A
    local call gets ``fn`` back unchanged.
    """
    if not web_gate_originated():
        return fn
    principal = _caller()

    def bound(*args: Any, **kwargs: Any) -> Any:
        with web_gate_request(principal):
            return fn(*args, **kwargs)

    return bound


# ── child environment (defence in depth) ─────────────────────────────────────


def _inheritable(name: str) -> bool:
    from .shell_egress_service import CHILD_ENV_ALLOWED_PREFIXES, CHILD_ENV_ALLOWLIST

    upper = str(name).upper()
    if upper in _WITHHELD_FROM_GATE_CHILD:
        return False
    return upper in CHILD_ENV_ALLOWLIST or upper.startswith(CHILD_ENV_ALLOWED_PREFIXES)


def child_base_env(environ: Mapping[str, str]) -> Mapping[str, str]:
    """What a command child may inherit: all of ``environ`` locally, only the
    governed allowlist for a web-gate call."""
    if not web_gate_originated():
        return environ
    return {k: v for k, v in environ.items() if _inheritable(k)}


def scrub_child_env(env: Mapping[str, str] | None) -> Mapping[str, str] | None:
    """The env a web-gate command child is finally given.

    ``None`` means "inherit", so it becomes the allowlisted base. In an explicit
    map every value merely copied from this process is dropped unless its name is
    allowlisted; values the server built for this child are kept. Local calls get
    ``env`` back unchanged.
    """
    if not web_gate_originated():
        return env
    if env is None:
        return child_base_env(os.environ)
    return {k: v for k, v in env.items() if _inheritable(k) or os.environ.get(k) != v}


# ── the spawn chokepoint ─────────────────────────────────────────────────────


def _site_of(fingerprint: Any) -> tuple[str, str]:
    parts = fingerprint.split("::") if isinstance(fingerprint, str) else list(fingerprint or ())
    return (str(parts[0]), str(parts[1])) if len(parts) >= 2 else ("", "")


def _program(argv: Any) -> tuple[str, list[str]]:
    """(lower-cased program name without ``.exe``, the remaining arguments)."""
    if not isinstance(argv, (list, tuple)) or not argv:
        return "", []
    head = str(argv[0]).replace("\\", "/").rsplit("/", 1)[-1].lower()
    return head.removesuffix(".exe"), [str(a) for a in argv[1:]]


def _argv_is(kind: str, argv: Any, kwargs: dict[str, Any]) -> bool:
    """True when ``argv`` is exactly the one thing a fixed-program ``kind`` may
    start: the right binary or artifact, the whole argument vector, and for the
    two that act on a target, a target that belongs to this call."""
    from . import fixed_reader_contracts as contracts

    name, rest = _program(argv)
    vector = [str(a) for a in argv] if isinstance(argv, (list, tuple)) else []
    if kind == "git":
        from . import trusted_git

        return name == "git" and trusted_git.head_acceptable(vector[0] if vector else None)
    if kind == "shell-probe":
        return _is_shell_probe(argv)
    if kind == "ruff":
        return not contracts.ruff_contract(vector, kwargs.get("cwd"))
    if kind == "node-check":
        return not contracts.node_contract(vector)
    if kind == "dotnet-exec":
        return not contracts.dotnet_contract(vector)
    if kind == "taskkill":
        return (
            name == "taskkill"
            and len(rest) == 4
            and rest[:3] == ["/F", "/T", "/PID"]
            and rest[3].isdigit()
            and _owns_pid(int(rest[3]))
        )
    if kind == "docker-cleanup":
        if name != "docker" or len(rest) != 3:
            return False
        if rest[:2] == ["rm", "-f"]:
            shaped = rest[2].startswith("aidocs-sbx-")
        else:
            shaped = rest[:2] == ["network", "rm"] and rest[2].startswith("aidocs-sbx-net-")
        return shaped and _owns_cleanup_target(rest[2])
    return False


# ── ownership of what a cleanup helper acts on ───────────────────────────────

#: pid -> (weak reference to the Popen, tenant that started it). Filled by the
#: one chokepoint every audited process start goes through.
_SPAWNED: dict[int, tuple[Any, str]] = {}
_SPAWNED_LOCK = threading.Lock()
_SPAWNED_CAP = 4096


def note_spawned(proc: Any) -> None:
    """Record who started ``proc`` (the web tenant, '' for local or internal)."""
    pid = getattr(proc, "pid", None)
    if not isinstance(pid, int):
        return
    try:
        ref = weakref.ref(proc)
    except TypeError:
        return  # not weak-referenceable: never claimable, so never killable here
    owner = caller_tenant() if web_gate_originated() else ""
    with _SPAWNED_LOCK:
        if len(_SPAWNED) >= _SPAWNED_CAP:
            for stale in [p for p, (r, _o) in _SPAWNED.items() if r() is None]:
                _SPAWNED.pop(stale, None)
        _SPAWNED[pid] = (ref, owner)


def _internal_thread() -> bool:
    """A server-owned thread acting for the process: no request is being served."""
    from .mcp_server_runtime_helpers import in_gate_dispatch

    return not in_gate_dispatch() and _request.get() is None


def _owns_pid(pid: int) -> bool:
    """Is ``pid`` a LIVE process this server started for the caller's tenant (or,
    for a server thread, any it started)? A number alone proves nothing: it may
    be another tenant's, finished and reused, or never ours."""
    with _SPAWNED_LOCK:
        entry = _SPAWNED.get(pid)
    if entry is None:
        return False
    ref, owner = entry
    proc = ref()
    if proc is None:
        return False
    try:
        if proc.poll() is not None:
            return False
    except Exception:  # noqa: BLE001 - cannot tell it is alive: not ours to kill
        return False
    caller = caller_tenant()
    return owner == caller if caller else _internal_thread()


class cleanup_scope:  # noqa: N801 - a context manager, like web_gate_request
    """The container and network names ONE ledger row owns, for the code that has
    just proved the row is the caller's tenant's. Only names inside the scope may
    be removed by the docker cleanup helper."""

    def __init__(self, tenant_id: str, names: Any) -> None:
        self._held = (str(tenant_id or ""), frozenset(str(n) for n in names))

    def __enter__(self) -> None:
        self._token = _cleanup.set(self._held)

    def __exit__(self, *_exc: object) -> None:
        _cleanup.reset(self._token)


_cleanup: contextvars.ContextVar[tuple[str, frozenset[str]] | None] = contextvars.ContextVar(
    "_sandbox_cleanup_scope", default=None
)


def _owns_cleanup_target(name: str) -> bool:
    scope = _cleanup.get()
    if scope is None or name not in scope[1]:
        return False
    caller = caller_tenant()
    return scope[0] == caller if caller else _internal_thread()


def _is_shell_probe(argv: Any) -> bool:
    """A standard-path system bash running one of the resolver's fixed probes."""
    from . import shell_resolver as resolver

    args = [str(a) for a in argv] if isinstance(argv, (list, tuple)) else []
    standard = (*resolver._POSIX_BASH_PATHS, *resolver._WINDOWS_GIT_BASH_PATHS)
    probes = (["--version"], ["-c", f"printf {resolver._PROBE_SENTINEL}"])
    return (
        bool(args)
        and os.path.normcase(args[0]) in {os.path.normcase(p) for p in standard}
        and args[1:] in probes
    )


def _called_from(site: tuple[str, str]) -> bool:
    """Is the production function this fingerprint names on the call stack?

    The fingerprint is a claim made by whoever calls ``audited_run``; this is the
    evidence: a frame with that function's name whose code lives in that very file
    of this package.
    """
    rel, function = site
    wanted = os.path.normcase(os.path.realpath(os.path.join(os.path.dirname(__file__), rel)))
    frame = sys._getframe(1)
    for _ in range(64):
        if frame is None:
            return False
        code = frame.f_code
        if code.co_name == function and os.path.normcase(os.path.realpath(code.co_filename)) == wanted:
            return True
        frame = frame.f_back
    return False


def _fixed_program_kind(site: tuple[str, str], argv: Any, kwargs: dict[str, Any]) -> str:
    """The confined kind this web-gate spawn is, or '' for a tenant command: the
    site is declared, the argv is its exact contract, and the declared function is
    really the one calling."""
    kind = "git" if site == _EGRESS_SITE else spawn_authority.GATE_FIXED_PROGRAM_SITES.get(site)
    if not kind or not _argv_is(kind, argv, kwargs) or not _called_from(site):
        return ""
    return kind


def _git_config_block(env: Mapping[str, str]) -> dict[str, str]:
    prefixes = ("GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_")
    return {k: v for k, v in env.items() if k.startswith(prefixes)}


def _server_program_env(
    env: Mapping[str, str] | None, site: tuple[str, str]
) -> Mapping[str, str]:
    """The env of a confined server program on a web-gate call.

    The allowlist, the server's own git switches (kept even when this process
    happens to carry the same value: dropping one would switch a protection off;
    a ``GIT_CONFIG_*`` block is kept whole or dropped whole) and the variables
    judged for this one site. Nothing else a call site adds reaches the child.
    """
    if env is None:
        return child_base_env(os.environ)
    judged = _SERVER_GIT_SWITCHES | _SITE_ADDITIONS.get(site, frozenset())
    kept = {k: v for k, v in env.items() if _inheritable(k) or k in judged}
    block = _git_config_block(env)
    if block != _git_config_block(os.environ):
        kept.update(block)
    return kept


# ── the spawn chokepoint ─────────────────────────────────────────────────────


#: ``Popen`` options that choose or alter the launched program apart from argv.
_GIT_FORBIDDEN_KWARGS = ("executable", "args", "preexec_fn")
#: Variables that point git at other programs, repositories or configuration.
#: Normally stripped before this point; one that survives stops the spawn.
_GIT_FORBIDDEN_ENV = frozenset(
    name.upper()
    for name in (
        "GIT_EXEC_PATH",
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_NAMESPACE",
        "GIT_CONFIG",
        "GIT_CONFIG_PARAMETERS",
        "GIT_EXTERNAL_DIFF",
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_ASKPASS",
        "GIT_PROXY_COMMAND",
        "GIT_TEMPLATE_DIR",
    )
)


def _git_spawn_refusal(kwargs: Mapping[str, Any], env: Mapping[str, str] | None) -> str:
    """'' when a fixed git's spawn options leave the program to argv alone."""
    if kwargs.get("shell"):
        return "git is not started through a shell"
    for name in _GIT_FORBIDDEN_KWARGS:
        if kwargs.get(name) is not None:
            return f"git is not started with a {name} option"
    for name in env or ():
        if str(name).upper() in _GIT_FORBIDDEN_ENV:
            return f"git is not started with {str(name).upper()} set"
    return ""


def authorize_spawn(argv: Any, fingerprint: Any, kwargs: dict[str, Any]) -> dict[str, Any]:
    """The spawn kwargs to use (see ``authorize_spawn_argv``)."""
    return authorize_spawn_argv(argv, fingerprint, kwargs)[1]


def authorize_spawn_argv(
    argv: Any, fingerprint: Any, kwargs: dict[str, Any]
) -> tuple[Any, dict[str, Any]]:
    """Called by ``audited_popen`` / ``audited_run`` before anything starts.

    Returns the (argv, spawn kwargs) to LAUNCH, or raises ``TenantCommandRefused``.
    The argv differs from the one passed only for a fixed git: its program is
    replaced by the one trusted absolute path, so what was judged is what runs.
    DENY BY
    DEFAULT for web-gate calls: unless the site is declared fixed-program in
    ``spawn_authority`` AND the argv is the one thing it may start, this is a
    tenant command. Server git is additionally judged against the checkout it
    would run in, for every role. EVERY child a web-gate call starts gets the
    allowlisted environment.
    """
    if not web_gate_originated():
        return argv, kwargs
    site = _site_of(fingerprint)
    kind = _fixed_program_kind(site, argv, kwargs)
    if not kind:
        if not may_start_commands(_caller()):
            raise TenantCommandRefused(f"spawn site {site[0]}::{site[1]}")
        return argv, {**kwargs, "env": scrub_child_env(kwargs.get("env"))}
    env = _server_program_env(kwargs.get("env"), site)
    if kind == "git":
        from . import trusted_git
        from .tenant_git_confinement import checkout_refusal, pinned_env

        try:
            argv = trusted_git.launch_argv(argv)
        except trusted_git.GitIdentityRefused as exc:
            # The identity refusal's own text names a path: it stays internal.
            raise GitCheckoutRefused(str(exc), SUBTYPE_EXECUTABLE) from exc
        if not trusted_git.is_launch_path(argv[0]):
            raise GitCheckoutRefused(
                "git was not launched as the trusted executable", SUBTYPE_EXECUTABLE
            )
        conflict = _git_spawn_refusal(kwargs, env)
        if conflict:
            raise GitCheckoutRefused(conflict, SUBTYPE_EXECUTABLE)
        why = checkout_refusal(argv, kwargs.get("cwd"))
        if why:
            raise GitCheckoutRefused(why)
        env = pinned_env(env, argv)
    return argv, {**kwargs, "env": env}
