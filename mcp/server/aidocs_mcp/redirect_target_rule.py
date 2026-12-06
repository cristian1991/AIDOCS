"""THE redirect-target rule (#1310) -- one home, every gate.

ONE rule for the target word of every unquoted output redirect (``>``,
``>>``, ``N>``, ``&>``, ``<>``, ``>|``, ``>&word``), applied identically
whatever the spelling (``>x``, ``> x``, ``1> x``) and whether the redirect
ends a pipeline or a plain command. Every gate that reads a redirect target
-- bash_policy's redirection-target floor, the parse-tree oracle
(shell_command_insight) and the heuristic judge's write attribution --
classifies it through :func:`classify_redirect_target`, so they cannot
disagree:

``sink``
    the null / standard-stream device OF THE SHELL THAT RUNS IT:
    ``/dev/null``, ``/dev/stdout``, ``/dev/stderr`` under a POSIX shell;
    ``$null`` under PowerShell; ``NUL`` / ``CON`` (any case) under cmd on
    Windows. The dialect is bound ONLY by host_proven_dialect(). It
    writes no file: ALLOWED, and not attributed as a file write. A spelling
    from another shell / platform is NOT a sink there.
``rooted``
    absolute, drive-letter, ``~`` or any other device / system path:
    REFUSED (``redirect_target.rooted``).
``unbounded``
    the target still needs run-time expansion IN ITS DIALECT -- POSIX
    ``$`` / backtick, PowerShell ``$``, cmd ``%VAR%`` / delayed ``!VAR!``;
    an UNKNOWN dialect counts any of them (fail closed):
    its destination is unknown at admission, so it cannot be credited as
    workspace-confined -- REFUSED (``redirect_target.unbounded``), naming the
    literal workspace-relative remedy. bash_policy first FOLDS literal
    assignments made in the same command; a target that resolves that way is
    judged by its resolved value (``S=dist; ... > $S/x`` is ``> dist/x``,
    allowed; ``S=/etc; ... > $S/x`` is rooted, refused).
``workspace``
    anything else (``dist/x.sha256``, ``./out.txt``): the floor allows it;
    other layers still judge what the command itself does.

``>&N`` / ``>&-`` is fd duplication and names no file.

Stdlib only, no package imports -- imported by bash_policy, the parse-tree
oracle and the judge, and loaded BY FILE PATH by the host destructive floor
(deployed beside the hook shim as aidocs_redirect_target_rule.py).
"""

from __future__ import annotations

import contextlib
import contextvars
import re

REDIRECT_TARGET_RULE = (
    "Redirect-target rule: a `>`/`>>` target may be a workspace-relative path "
    "(dist/x.sha256, out.txt) or the running shell's null device (/dev/null "
    "in bash, $null in PowerShell, NUL in cmd); a rooted path or a "
    "variable/substitution target whose destination is unknown is refused — "
    "redirect to a literal workspace-relative path (e.g. > dist/out.txt), or "
    "write the file with the Write tool."
)

#: Sinks are scoped to the shell that RUNS the redirect, and NUL / CON to the
#: platform where they are devices (Argus review of 7bdb31933): each spelling
#: is a sink only where it is one. Everywhere else it is an ordinary word --
#: `> NUL` in bash makes a file named NUL, `> $null` in bash is an unresolved
#: variable, `> /dev/null` in PowerShell or cmd is a rooted path.
#: CON (Argus round 3): cmd's console device. Writing to it echoes to the
#: console and creates no file, so it is a sink exactly like NUL. This ONE
#: table is also the host destructive floor's (it loads this module), so the
#: two can never disagree about CON again.
POSIX_SINKS: frozenset[str] = frozenset({"/dev/null", "/dev/stdout", "/dev/stderr"})
PS_SINKS: frozenset[str] = frozenset({"$null"})               # compared case-insensitively
CMD_SINKS: frozenset[str] = frozenset({"nul", "nul:", "con"})  # case-insensitive; Windows only
assert "con" in CMD_SINKS and "con" not in POSIX_SINKS | PS_SINKS, "CON is a cmd-only sink"
ROOTED_TARGET_RE: re.Pattern[str] = re.compile(r"^(?:/|~|[A-Za-z]:[\\/])")
_WORD_END = frozenset(";|&<>()")

#: Shell dialects. A name this module cannot place is UNKNOWN, and UNKNOWN
#: fails closed (no sink, every expansion marker unresolved).
POSIX, PS, CMD, UNKNOWN = "posix", "ps", "cmd", "unknown"
_DIALECTS = (POSIX, PS, CMD, UNKNOWN)

#: THE ONLY interpreter bindings (Argus round 3 on a047d2379). A tool LABEL
#: proves nothing about the interpreter behind it -- OpenCode, for one, runs
#: whatever shell the user configures (https://opencode.ai/docs/config/#shell)
#: -- so a dialect is bound only where the HOST documents the interpreter:
#:   * Claude Code: its tools reference documents the Bash tool as running a
#:     POSIX shell (Git Bash on Windows) and the PowerShell tool as running
#:     PowerShell. Those two, and nothing else.
#: OpenCode is deliberately absent: its tool.execute.before input carries
#: only { tool, sessionID, callID } and its shell.env hook only the env
#: (checked against data/opencode_plugin.js), so the configured `shell`
#: never reaches the plugin and cannot be forwarded as proof.
#: Every other (host, tool) pair -- generic labels such as `shell`,
#: `monitor`, `wsl`, `ai_run` included -- is UNKNOWN and fails closed.
_HOST_PROVEN_INTERPRETERS: dict[tuple[str, str], str] = {
    ("claude_code", "bash"): POSIX,
    ("claude_code", "powershell"): PS,
}

#: Unresolved-expansion markers per dialect (Argus round 2 on 0a542067a):
#: POSIX `$` / backtick; PowerShell `$` (its backtick is an escape, not a
#: substitution); cmd `%VAR%` and delayed `!VAR!` expansion
#: (learn.microsoft.com, cmd -- substituting environment variable values).
#: UNKNOWN: ANY of them.
_POSIX_UNRESOLVED = re.compile(r"[$`]")
_PS_UNRESOLVED = re.compile(r"\$")
_CMD_UNRESOLVED = re.compile(r"%[^%\s]+%|![^!\s]+!")
_UNRESOLVED_BY_DIALECT = {POSIX: (_POSIX_UNRESOLVED,), PS: (_PS_UNRESOLVED,), CMD: (_CMD_UNRESOLVED,)}
_ANY_UNRESOLVED = (_POSIX_UNRESOLVED, _CMD_UNRESOLVED)


def host_proven_dialect(host_kind: str | None, tool_name: str | None) -> str:
    """The dialect of the interpreter the HOST proves runs ``tool_name``, or
    ``unknown``. See _HOST_PROVEN_INTERPRETERS."""
    host = str(host_kind or "").strip().lower()
    tool = str(tool_name or "").strip().lower().removeprefix("mcp__aidocs__")
    return _HOST_PROVEN_INTERPRETERS.get((host, tool), UNKNOWN)


#: The dialect a HOST ADAPTER proved for the command now being judged. The
#: native shell leg (shell_enforcement) re-enters the core law as `ai_run`,
#: which drops the host tool; the adapter binds the proven dialect here, in
#: process, for the duration of that one delegate call. Never set from tool
#: arguments (model-writable), so a caller cannot spoof it.
_ADAPTER_PROVEN_DIALECT: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "aidocs_adapter_proven_dialect", default=None
)


@contextlib.contextmanager
def adapter_proven_dialect(host: str | None, tool_name: str | None):
    """Bind host_proven_dialect(host, tool_name) for the enclosed core-law
    call. ``host`` / ``tool_name`` must come from the host adapter's own
    envelope, never from tool arguments."""
    token = _ADAPTER_PROVEN_DIALECT.set(host_proven_dialect(host, tool_name))
    try:
        yield
    finally:
        _ADAPTER_PROVEN_DIALECT.reset(token)


def current_adapter_proven_dialect() -> str | None:
    """The dialect bound by adapter_proven_dialect(), or None when unbound."""
    return _ADAPTER_PROVEN_DIALECT.get()


def trusted_dialect(host_kind: str | None, tool_name: str | None) -> str:
    """THE trusted-dialect resolver (Argus round 4 on 450c554b1). EVERY
    consumer -- bash policy (via the orchestrator), the heuristic judge, the
    host destructive floor and, through the policy, the parse oracle -- asks
    this one function with the same inputs, so they share one dialect:

      1. a host adapter's in-process proof for the command being judged
         (adapter_proven_dialect; the native leg's `ai_run` re-entry) wins;
      2. otherwise the host-proven binding of (host_kind, tool_name);
      3. otherwise ``unknown`` -- never an assumed POSIX.
    """
    bound = current_adapter_proven_dialect()
    if bound is not None:
        return bound
    return host_proven_dialect(host_kind, tool_name)


def shell_dialect(dialect: str | None) -> str:
    """Normalise an EXPLICIT dialect name (``posix`` / ``ps`` / ``cmd`` /
    ``unknown``). Anything else -- a tool label included -- is ``unknown``:
    a label proves no interpreter; bind one with host_proven_dialect()."""
    name = str(dialect or "").strip().lower()
    return name if name in _DIALECTS else UNKNOWN


def is_null_sink(word: str, shell: str = POSIX, platform: str | None = None) -> bool:
    """Is ``word`` the null / standard-stream device FOR THIS shell and
    platform? ``/dev/*`` only under a POSIX shell, ``$null`` only under
    PowerShell, ``NUL`` only under cmd on Windows. An UNKNOWN dialect has no
    sinks (fail closed)."""
    import sys

    w = (word or "").strip()
    dialect = shell_dialect(shell)
    if dialect == POSIX:
        return w in POSIX_SINKS
    if dialect == PS:
        return w.lower() in PS_SINKS
    if dialect == CMD:
        plat = sys.platform if platform is None else platform
        return plat.startswith("win") and w.lower() in CMD_SINKS
    return False


def could_be_null_sink(word: str) -> bool:
    """Is ``word`` a sink spelling in ANY dialect? For the DESTRUCTIVE reading
    only: when the interpreter is unknown, `mv repo /dev/null` must still be
    judged as the destruction of `repo` (fail closed), even though no sink is
    CREDITED to an unknown dialect for allowing a write."""
    w = (word or "").strip()
    return w in POSIX_SINKS or w.lower() in PS_SINKS or w.lower() in CMD_SINKS


def is_unresolved(word: str, shell: str = POSIX) -> bool:
    """Does ``word`` need run-time expansion in ``shell``? UNKNOWN: any
    dialect's marker counts (fail closed)."""
    pats = _UNRESOLVED_BY_DIALECT.get(shell_dialect(shell), _ANY_UNRESOLVED)
    return any(p.search(word or "") for p in pats)


def classify_redirect_target(word: str, shell: str = POSIX, platform: str | None = None) -> str:
    """``sink`` | ``unbounded`` | ``rooted`` | ``workspace`` for one redirect
    target word (already quote-removed) as ``shell`` on ``platform`` would
    read it. See the module docstring."""
    w = (word or "").strip()
    if is_null_sink(w, shell, platform):
        return "sink"
    if is_unresolved(w, shell):
        return "unbounded"
    if ROOTED_TARGET_RE.match(w):
        return "rooted"
    return "workspace"


def redirect_target_words(surface: str) -> list[str]:
    """The quote-removed target word of every UNQUOTED output redirect.

    Honours shell quoting (2026-10-30): a ``>`` inside a single- or
    double-quoted word is data, not a redirect (``sed 's/^/>> /'``). The
    target word is read with quote removal, so ``> '/etc/x'`` still yields
    ``/etc/x``. ``>&N`` / ``>&-`` yields nothing.
    """
    s = surface or ""
    n = len(s)
    quote = ""
    out: list[str] = []
    i = 0
    while i < n:
        c = s[i]
        if quote == "'":
            if c == "'":
                quote = ""
            i += 1
            continue
        if c == "\\":
            i += 2
            continue
        if quote == '"':
            if c == '"':
                quote = ""
            i += 1
            continue
        if c in "'\"":
            quote = c
            i += 1
            continue
        if c != ">":
            i += 1
            continue
        # `N>`, `&>`, `<>` and `>|` all open a FILE (r0b2-13 B4); only `>&N`
        # / `>&-` (fd duplication / close) name no file.
        j = i + 1
        if j < n and s[j] in ">|":
            j += 1
        if j < n and s[j] == "&":
            k = j + 1
            while k < n and s[k].isspace():
                k += 1
            m = k
            while m < n and (s[m].isdigit() or s[m] == "-"):
                m += 1
            if m > k and (m >= n or s[m].isspace() or s[m] in _WORD_END):
                i = m
                continue
            j += 1
        while j < n and s[j].isspace():
            j += 1
        word: list[str] = []
        wq = ""
        while j < n:
            ch = s[j]
            if wq:
                if ch == wq:
                    wq = ""
                elif ch == "\\" and wq == '"' and j + 1 < n:
                    j += 1
                    word.append(s[j])
                else:
                    word.append(ch)
                j += 1
                continue
            if ch in "'\"":
                wq = ch
                j += 1
                continue
            if ch == "\\" and j + 1 < n:
                word.append(s[j + 1])
                j += 2
                continue
            if ch.isspace() or ch in _WORD_END:
                break
            word.append(ch)
            j += 1
        if word:
            out.append("".join(word))
        i = max(i + 1, j)
    return out
