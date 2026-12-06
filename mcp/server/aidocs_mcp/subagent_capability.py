"""#1313 part B: a subagent's ask goes to its PARENT, not to the operator.

THE INVARIANT (one decision, :func:`resolve_subagent_ask`):

    A subagent action that would have prompted the operator is admitted ONLY by
    a one-use authorization minted by its verified parent through the grant
    door, bound to (child, parent, worktree, exact normalized action, cwd),
    unexpired and unreplayed, with every hard gate rechecked at use. Anything
    in the CEILING class is never parent-approvable and escalates to the
    operator.

WHAT A PARENT MAY APPROVE (``delegable_now``, recomputed at request, at mint
and at spend): a TYPED operation (``typed_operation``; a native shell command
has none, so it is never parent-approvable) of the child's own worktree (its
#1303 ownership record: lease, worktree, branch), that the operator put in the
PARENT tier (``subagent_tiers``), outside the ceiling, while an
operator-issued delegation record names this parent and this operation
(``_parent_delegation``, the parent's rank resolved live). A policy that
would merely ask the parent is not authority. No git op and no shell command
is parent-eligible (``subagent_tiers.PARENT_ELIGIBLE``). The authorization's
MAC binds the exact delegation record it was minted under; the SPEND
requires that record still live and is one conditional UPDATE taken under
the write lock with the clock read inside it: uses left AND unexpired AND
unrevoked. A subagent FREEZE never enters this decision; the parent gets an
informational notice (``notify_parent_freeze``), deduplicated in the store,
at-most-once. Every tool decision first runs ``subagent_preflight_refusal``:
a subagent's write under any git dir is refused, a native pytest is refused
with the exact ``ai_test`` call to use, any other native git is refused
(``GIT_DENIED_REASON``: the parent does git for the child; ``ai_git`` refuses
every op the same way), and any push is refused: a subagent never pushes. The
parent is told the child id and the lease's commissioned branch name only
when the worktree's HEAD file names that branch and the name is eligible; no
process is spawned for it, the parent verifies branch, commit and destination
itself, and the notice carries no push command (``notify_parent_push``).

HOW IT HOLDS
  * Every subagent ask path calls :func:`resolve_subagent_ask` and nothing else
    decides (the gate's bash_policy ask, the sticky-grant ask, the native-shell
    ask; pinned by tests/security/test_subagent_asks_parent_1313.py). It is
    reached only from an ASK: a hard DENY or a FREEZE never gets here, so every
    hard gate has already run again on the retry before an authorization can
    turn its ask into an admit.
  * The request travels to the verified parent over the #1307 ``parent``
    address (receipt-confirmed per #1309: a subagent ``request`` sent through
    the alias is stored receipt_required). XAACP carries the request and the
    decision, never the authority.
  * THE GRANT DOOR is ``EscalationStore`` (rbac_escalations +
    rbac_escalation_grants, the scoped single-use grant store): the request is
    a ``rbac_escalations`` row, the authorization a ``rbac_escalation_grants``
    row with max_uses=1, a short TTL, and a command_hash that is an HMAC over
    the full binding (so a planted or hand-edited row never matches).
  * The parent decides with the ordinary XAACP reply on the request message
    (accepted = approve once; rejected / blocked = deny), or with the typed
    :func:`approve` / :func:`deny`. Either way the mint runs here, through
    ``_mint`` and its checks: the decider must be the stored verified parent,
    never the requester; a CEILING request is refused; the binding comes from
    the stored request only (the decider supplies an id, never a scope).
  * The retry recomputes the binding from the live call. Only an identical
    (child, parent, session, worktree, tool, action, cwd) matches; the grant is
    consumed atomically (``uses_consumed < max_uses``), so a second retry finds
    nothing and files a new request.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import shlex
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger("aidocs.subagent_capability")

#: The grant-door permission every row of this domain carries. No RBAC role
#: holds it, so the dashboard's operator-approval path can never mint for it.
PERMISSION = "subagent.capability"
#: How long a request waits for its parent's decision.
REQUEST_TTL_S = 15 * 60
#: How long an approval stays spendable, measured from the decision.
AUTH_TTL_S = 10 * 60
#: Per-child rate limit on NEW requests (identical pending ones are deduped
#: and never count).
RATE_WINDOW_S = 60
RATE_MAX = 5
#: The XAACP message kind (a #1309 receipt-required parent request kind).
MESSAGE_KIND = "request"
#: The metadata marker on the request message.
METADATA_KIND = "subagent_capability_request"

SUBAGENT_ASK_DENIED = "subagent_ask_denied"
SUBAGENT_ASK_ADMITTED = "subagent_ask_admitted"

SOURCE_BASH_POLICY = "bash_policy"
SOURCE_STICKY_GRANT = "sticky_grant"
SOURCE_NATIVE_SHELL = "native_shell"

_MAC_KEY_NAME = "subagent_capability.key"
_MAC_DOMAIN = b"aidocs.subagent_capability.binding.v1"


@dataclass(frozen=True)
class AskDecision:
    """The one answer for a subagent ask: admitted once, or denied with why."""

    admitted: bool
    reason: str
    status: str
    request_id: str = ""
    operator_only: bool = False
    blocked_by: str = SUBAGENT_ASK_DENIED


# ── normalization + binding ─────────────────────────────────────────────────

_SHELL_TOOLS = frozenset({"bash", "powershell", "pwsh", "sh", "zsh", "cmd", "monitor"})


def _tool_key(tool_name: str) -> str:
    return str(tool_name or "").strip().lower().removeprefix("mcp__aidocs__")


def normalize_action(tool_name: str, tool_input: Any) -> str:
    """The EXACT action, canonical: a shell command verbatim (only its outer
    whitespace stripped -- collapsing inner whitespace could merge two
    different commands), anything else as sorted-key JSON of its input."""
    if _tool_key(tool_name) in _SHELL_TOOLS and isinstance(tool_input, dict):
        return str(tool_input.get("command") or "").strip()
    try:
        return json.dumps(tool_input, sort_keys=True, separators=(",", ":"), default=str)
    except (TypeError, ValueError):
        return repr(tool_input)


def normalize_path(path: str | os.PathLike | None) -> str:
    """A real, case-normalized absolute path ('' for none): a symlink or a
    differently spelled path to the same place binds the same."""
    raw = str(path or "").strip()
    if not raw:
        return ""
    try:
        resolved = os.path.realpath(os.path.abspath(raw))
    except (OSError, ValueError):
        resolved = os.path.abspath(raw)
    return os.path.normcase(resolved).replace("\\", "/")


def _current_branch(worktree: str) -> str:
    """The branch the worktree's HEAD names ('' if detached / unknown). Read
    from the HEAD file (no git process)."""
    if not worktree:
        return ""
    dot = Path(worktree) / ".git"
    try:
        if dot.is_file():
            text = dot.read_text(encoding="utf-8", errors="replace").strip()
            if not text.startswith("gitdir:"):
                return ""
            gitdir = Path(text.split(":", 1)[1].strip())
            if not gitdir.is_absolute():
                gitdir = Path(worktree) / gitdir
        else:
            gitdir = dot
        head = (gitdir / "HEAD").read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""
    if head.startswith("ref:"):
        return head.split(":", 1)[1].strip().removeprefix("refs/heads/")
    return ""


def binding_for(
    *,
    child_actor: str,
    child_agent: str,
    parent_actor: str,
    session_id: str,
    worktree: str,
    tool: str,
    action: str,
    cwd: str,
    branch: str = "",
    lease_id: str = "",
) -> dict[str, str]:
    """The full binding. ``worktree`` / ``branch`` / ``lease_id`` come from the
    child's #1303 ownership record (``worktree_lifecycle``), never the payload.
    The parent's rank is NOT part of it: rank is authority, resolved live at
    mint and at spend (``_parent_delegation``)."""
    return {
        "child_actor": str(child_actor),
        "child_agent": str(child_agent),
        "parent_actor": str(parent_actor),
        "session_id": str(session_id),
        "worktree": str(worktree),
        "branch": str(branch),
        "lease_id": str(lease_id),
        "tool": str(tool),
        "action": str(action),
        "cwd": str(cwd),
    }


def binding_digest(binding: dict[str, str]) -> str:
    blob = json.dumps(binding, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def binding_mac(digest: str, record_id: str) -> str:
    """HMAC over the binding digest AND the id of the delegation record the
    authorization was minted under, keyed by a machine-held key outside the
    agent-writable .MEMORY tree: a planted grant row cannot carry a valid one,
    and a grant spends only while that exact record is the live one."""
    from .local_mac_key import mac_key

    msg = _MAC_DOMAIN + b"\x00" + digest.encode("ascii") + b"\x00" + str(record_id).encode("utf-8")
    return hmac.new(mac_key(_MAC_KEY_NAME), msg, hashlib.sha256).hexdigest()


# ── the CEILING (operator-only, never parent-approvable) ────────────────────

_PROTECTED_REF_RE = re.compile(
    r"^(?:refs/heads/)?(?:main|master|trunk|production|prod|stable|release(?:[/_-].*)?)$",
    re.IGNORECASE,
)
_GIT_OPTS_WITH_VALUE = frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"})
_PUSH_WIDE_FLAGS = frozenset({"--all", "--mirror", "--tags", "--delete", "-d", "--prune", "--follow-tags"})
_PUSH_VALUE_OPTS = frozenset({"--repo", "--receive-pack", "--exec", "-o", "--push-option", "--signed"})
_REF_WRITING_ON_CURRENT = frozenset(
    {"commit", "merge", "rebase", "reset", "cherry-pick", "revert", "pull", "am", "stash", "filter-branch"}
)

_DEPLOY_RE = re.compile(
    r"\bdeploy\w*\b|\bkubectl\s+(?:apply|rollout|delete|set|scale)\b|\bterraform\s+(?:apply|destroy)\b"
    r"|\bhelm\s+(?:install|upgrade|uninstall)\b|\bgh\s+release\b|\bflyctl\b|\bvercel\b"
    r"|\bnetlify\s+deploy\b|\bpromote\b",
    re.IGNORECASE,
)
_CREDENTIAL_RE = re.compile(
    r"\.ssh\b|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\.aws[\\/]|\.netrc\b|\.git-credentials\b"
    r"|\bgit\s+credential\b|\bcredential|\bsecrets?\b|(?:^|[\s\\/'\"=])\.env\b|\bgh\s+auth\b"
    r"|\bkeyring\b|\bcmdkey\b|find-generic-password|[\\/]trust[\\/]|\bprintenv\b|_TOKEN\b"
    r"|\bpasswd\b|[\\/]shadow\b|\.pem\b|\.pfx\b|\.p12\b|\bvault\b|\bapi[_-]?key\b|\bmac_key\b",
    re.IGNORECASE,
)
_HOST_SECURITY_RE = re.compile(
    r"\.claude[\\/]+(?:settings|hooks)|settings(?:\.local)?\.json\b|Set-MpPreference|Add-MpPreference"
    r"|netsh\s+advfirewall|\bufw\b|\biptables\b|\bnft\b|\bsetenforce\b|Set-ExecutionPolicy"
    r"|\breg(?:\.exe)?\s+(?:add|delete|import)\b|\bsudo\b|\bdoas\b|\bicacls\b|\btakeown\b"
    r"|\bsc(?:\.exe)?\s+(?:config|create|delete|stop)\b|\bschtasks\b.*\s/(?:create|change|delete)\b"
    r"|\bbcdedit\b|\bauditpol\b|\bsecedit\b|\bcrontab\b|\bsystemctl\s+(?:disable|mask|stop|edit)\b"
    r"|(?:^|\s)/etc/",
    re.IGNORECASE,
)
_GRANT_POLICY_RE = re.compile(
    r"bash\.allow|bash_policy|sticky_grant|aidocs_identity|\brbac|escalation|shell_ask_\w+"
    r"|\.MEMORY[\\/]+\.index|[\\/]\.aidocs[\\/]|config_set|config_store|ai_protect"
    r"|permission_catalog|subagent_capability|\bgrants?\b|\bpolicy\b|\bidentity\b|\broles?\b",
    re.IGNORECASE,
)
_SOUL_RE = re.compile(r"\bsouls?\b|soul\.md|ai_soul", re.IGNORECASE)
#: Tools whose every use changes grants, policy, identity or souls.
_CEILING_TOOL_RE = re.compile(
    r"config_set|ai_protect|ai_seat|ai_soul|admin_|ai_session|ai_concurrency_reset|grant|rbac|policy"
    r"|ai_project|related_project_register|ai_memory",
    re.IGNORECASE,
)
_WRITE_TOOLS = frozenset({"edit", "write", "multiedit", "notebookedit", "ai_replace", "ai_batch_edit",
                          "ai_create_file", "ai_insert_lines", "ai_delete"})
_SHELL_WRITE_RE = re.compile(r">>?\s*([^\s|;&<>]+)")
_SHELL_WRITERS = frozenset({"cp", "mv", "tee", "rm", "install", "ln", "copy", "move", "del", "set-content",
                            "out-file", "add-content", "remove-item", "copy-item", "move-item"})


def _segments(command: str) -> list[list[str]]:
    out: list[list[str]] = []
    for raw in re.split(r"(?:\|\||&&|[;|&\n])", command or ""):
        raw = raw.strip()
        if not raw:
            continue
        try:
            toks = shlex.split(raw, posix=True)
        except ValueError:
            toks = raw.split()
        if toks:
            out.append(toks)
    return out


def _git_subcommand(toks: list[str]) -> tuple[str, list[str]] | None:
    for i, tok in enumerate(toks):
        base = os.path.basename(tok).lower().removesuffix(".exe")
        if base != "git":
            continue
        j = i + 1
        while j < len(toks) and toks[j].startswith("-"):
            j += 2 if toks[j] in _GIT_OPTS_WITH_VALUE else 1
        if j < len(toks):
            return toks[j].lower(), toks[j + 1 :]
        return None
    return None


def _push_ceiling(args: list[str], current_branch: str) -> str:
    positional: list[str] = []
    skip = False
    for a in args:
        if skip:
            skip = False
            continue
        if a in _PUSH_WIDE_FLAGS:
            return f"git push {a} can update protected refs"
        if a in _PUSH_VALUE_OPTS:
            skip = True
            continue
        if a.startswith("-"):
            continue
        positional.append(a)
    refspecs = positional[1:]
    if not refspecs:
        return "git push without an explicit refspec targets an implicit (unprovable) ref"
    for spec in refspecs:
        spec = spec.lstrip("+")
        src, sep, dst = spec.partition(":")
        if sep and not src:
            return "git push deleting a remote ref"
        target = dst if sep else src
        if not target or target.upper() == "HEAD":
            target = current_branch
            if not target:
                return "git push of HEAD from a detached or unknown branch"
        if target.startswith("refs/tags/"):
            return "git push of a tag"
        if _PROTECTED_REF_RE.match(target):
            return f"git push targeting protected ref {target!r}"
    return ""


def _git_ceiling(command: str, worktree: str) -> str:
    current = _current_branch(worktree)
    for toks in _segments(command):
        found = _git_subcommand(toks)
        if found is None:
            continue
        sub, args = found
        if sub == "push":
            why = _push_ceiling(args, current)
            if why:
                return why
            continue
        if sub in {"update-ref", "symbolic-ref", "branch", "tag", "checkout", "switch", "worktree"}:
            if any(_PROTECTED_REF_RE.match(a.lstrip("+")) for a in args if not a.startswith("-")):
                if sub in {"update-ref", "symbolic-ref", "tag"} or any(
                    a in {"-f", "--force", "-D", "-d", "-m", "-M", "-B", "-C", "--delete"} for a in args
                ):
                    return f"git {sub} updating a protected ref"
        if sub in _REF_WRITING_ON_CURRENT and current and _PROTECTED_REF_RE.match(current):
            return f"git {sub} writes the checked-out protected branch {current!r}"
    return ""


def _shell_write_targets(command: str) -> list[str]:
    targets = [m.group(1) for m in _SHELL_WRITE_RE.finditer(command or "")]
    for toks in _segments(command):
        base = os.path.basename(toks[0]).lower().removesuffix(".exe")
        if base in _SHELL_WRITERS and len(toks) > 1:
            targets.extend(t for t in toks[1:] if not t.startswith("-"))
    return targets


def _dnt_ceiling(project_root: Path | None, cwd: str, paths: list[str]) -> str:
    if project_root is None or not paths:
        return ""
    try:
        from .protected_file_registry_store import ProtectedFileRegistryStore

        registry = ProtectedFileRegistryStore()
        root = Path(normalize_path(project_root))
        base = Path(normalize_path(cwd)) if cwd else root
        for p in paths:
            full = Path(normalize_path(p if Path(p).is_absolute() else str(base / p)))
            try:
                rel = full.relative_to(root)
            except ValueError:
                continue
            if registry.find_family_by_path(Path(project_root), str(rel).replace("\\", "/")):
                return f"write to protected (DNT) file {str(rel)!r}"
    except Exception:  # noqa: BLE001 - an unreadable registry fails closed
        return "protected-file registry unreadable; a write cannot be proven unprotected"
    return ""


def ceiling_reason(
    *,
    tool_name: str,
    tool_input: Any,
    action: str,
    worktree: str = "",
    cwd: str = "",
    project_root: Path | None = None,
    source: str = SOURCE_BASH_POLICY,
) -> str:
    """Why this action is OPERATOR-ONLY, or '' when a parent may approve it.

    Enforced in code at request time, at decision time and again at use time,
    so neither a stale classification nor a compromised parent can mint one.
    Pattern matching fails toward the operator: a false positive costs one
    relay, a false negative would hand the parent the ceiling.
    """
    if source == SOURCE_STICKY_GRANT:
        return "grant/policy change: a sticky-grant registration"
    tool = _tool_key(tool_name)
    if _CEILING_TOOL_RE.search(tool):
        return f"grant/policy/identity change: tool {tool_name!r}"
    text = action or ""
    if tool in _SHELL_TOOLS:
        why = _git_ceiling(text, worktree)
        if why:
            return f"protected ref: {why}"
    elif tool == "ai_git":
        why = _ai_git_ceiling(tool_input, worktree)
        if why:
            return f"protected ref: {why}"
    checks = (
        (_DEPLOY_RE, "deploy"),
        (_CREDENTIAL_RE, "credential access"),
        (_HOST_SECURITY_RE, "host security settings"),
        (_SOUL_RE, "souls"),
        (_GRANT_POLICY_RE, "grant/policy/identity change"),
    )
    for rx, label in checks:
        m = rx.search(text)
        if m:
            return f"{label}: {m.group(0).strip()!r}"
    paths: list[str] = []
    if tool in _WRITE_TOOLS and isinstance(tool_input, dict):
        paths = [str(tool_input[k]) for k in ("file_path", "path", "notebook_path") if tool_input.get(k)]
    elif tool in _SHELL_TOOLS:
        paths = _shell_write_targets(text)
    return _dnt_ceiling(project_root, cwd, paths)


def _ai_git_ceiling(tool_input: Any, worktree: str) -> str:
    """Why an ai_git call writes a protected ref, or ''."""
    args = tool_input if isinstance(tool_input, dict) else {}
    op = str(args.get("op") or "status").strip().lower()
    current = _current_branch(worktree)
    if op == "push":
        spec = str(args.get("refspec") or "").strip()
        if spec.startswith("+") or spec.startswith(":"):
            return "ai_git push forcing or deleting a remote ref"
        dst = spec.partition(":")[2] if ":" in spec else (spec or current)
        if _PROTECTED_REF_RE.match(dst.removeprefix("refs/heads/")) or dst.startswith("refs/tags/"):
            return f"ai_git push targeting protected ref {dst!r}"
    if op == "switch" and _PROTECTED_REF_RE.match(str(args.get("branch") or "")):
        return f"ai_git switch to protected branch {args.get('branch')!r}"
    if op in {"commit", "pull", "stash_pop"} and current and _PROTECTED_REF_RE.match(current):
        return f"ai_git {op} writes the checked-out protected branch {current!r}"
    return ""


# ── I1: typed operations; native shell has none ─────────────────────────────
#
# A parent may only ever approve a TYPED operation: a server-run tool call
# with a typed name (``subagent_tiers.typed_op_name``). A native shell command
# has no typed name, so it is never parent-delegable whatever it runs. A
# subagent's native pytest and own-worktree git are not asked at all: they are
# denied with the exact server call to use instead (``native_shell_redirect``).


def _inside(path: str, root: str) -> bool:
    p, r = normalize_path(path), normalize_path(root)
    return bool(p and r) and (p == r or p.startswith(r.rstrip("/") + "/"))


def typed_operation(*, tool_name: str, tool_input: Any, cwd: str, tree: str, branch: str) -> tuple[str, str]:
    """``(op, "")`` when this call is a typed operation run in this child's
    own worktree, else ``("", why)``. Pure: no I/O beyond path normalisation."""
    from .subagent_tiers import typed_op_name

    if _tool_key(tool_name) in _SHELL_TOOLS:
        return "", "a native shell command is never parent-approvable (no typed operation)"
    op = typed_op_name(tool_name, tool_input)
    if not op:
        return "", f"tool {tool_name!r} is not a typed operation"
    if not tree or not cwd or not _inside(cwd, tree):
        return "", "the call is not inside the child's own commissioned worktree"
    if _PROTECTED_REF_RE.match(branch or "") or not _BRANCH_NAME_RE.match(branch or ""):
        return "", f"the worktree's branch {branch!r} is protected or unknown"
    return op, ""


_BRANCH_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]*$")
#: pytest options whose NEXT word is their value.
_PYTEST_VALUE_OPTS = frozenset({"-k", "-m", "-n", "-p", "-c", "-o", "--maxfail", "--rootdir", "--basetemp",
                                "--confcutdir", "--junitxml", "--deselect", "--ignore", "-W"})
_PYTEST_NAMES = frozenset({"pytest", "py.test"})
_PYTHON_RE = re.compile(r"^(?:python[0-9.]*|py|pypy[0-9.]*)$")
_RUN_WRAPPERS = frozenset({"uv", "poetry", "pipenv", "pdm", "hatch", "rye"})
#: Programs that run their -c / /c argument as a command line.
_SHELL_PROGRAMS = frozenset({"sh", "bash", "zsh", "dash", "cmd", "powershell", "pwsh"})
#: Programs that run the command that follows their own options.
_PREFIX_PROGRAMS = frozenset({"env", "timeout", "nice", "nohup", "time", "stdbuf", "xargs", "command", "exec"})
NATIVE_SHELL_REDIRECTED = "subagent_native_shell_redirect"
#: ``$( ... )`` and backtick command substitutions (innermost text).
_SUBSTITUTION_RE = re.compile(r"\$\(([^()]*)\)|`([^`]*)`")
GIT_METADATA_BLOCKED = "subagent_git_metadata_write"
#: The fixed phrase every subagent push refusal carries.
PUSH_DENIED_REASON = "your parent pushes your branch; it is told which branch you asked to push"
PUSH_NOTICE_KIND = "subagent_push_notice"
#: The fixed phrase every subagent git refusal carries (ai_git, any op, or native git).
GIT_DENIED_REASON = "your parent does git for you; report the changed files in your result"
#: The fixed lead of every git-metadata write refusal.
GIT_METADATA_REFUSED = "AIDOCS: denied for a subagent -- git metadata is out of reach"


def _q(value: str) -> str:
    return "'" + str(value).replace("\\", "\\\\").replace("'", "\\'") + "'"


def _prog(tok: str) -> str:
    return os.path.basename(tok).lower().removesuffix(".exe")


def _programs(toks: list[str], depth: int = 0) -> list[list[str]]:
    """The command lines ``toks`` actually runs: env assignments skipped, and
    looked through prefix programs (env, timeout, xargs, ...), a shell's
    ``-c`` / ``/c`` string and a ``<runner> run`` wrapper."""
    i = 0
    while i < len(toks) and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[i]):
        i += 1
    if i >= len(toks) or depth > 4:
        return []
    prog, rest = _prog(toks[i]), toks[i + 1:]
    if prog in _SHELL_PROGRAMS:
        for j, tok in enumerate(rest):
            if tok.lower() in {"-c", "/c", "-command"} and j + 1 < len(rest):
                return [p for seg in _segments(rest[j + 1]) for p in _programs(seg, depth + 1)]
        return [toks[i:]]
    if prog in _PREFIX_PROGRAMS:
        k = 0
        while k < len(rest) and (rest[k].startswith("-") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", rest[k])
                                 or rest[k].replace(".", "", 1).isdigit()):
            k += 1
        return _programs(rest[k:], depth + 1)
    if prog in _RUN_WRAPPERS and "run" in rest:
        after = rest[rest.index("run") + 1:]
        for k, tok in enumerate(after):
            if _prog(tok) in _PYTEST_NAMES or _prog(tok) == "git" or _PYTHON_RE.match(_prog(tok)):
                return _programs(after[k:], depth + 1)
        return [toks[i:]]
    return [toks[i:]]


def _pytest_args(toks: list[str]) -> list[str] | None:
    """The arguments of a pytest run by this program line (``pytest`` /
    ``py.test`` / ``python -m pytest``), or None."""
    if not toks:
        return None
    prog, rest = _prog(toks[0]), toks[1:]
    if prog in _PYTEST_NAMES:
        return rest
    if _PYTHON_RE.match(prog):
        for j, tok in enumerate(rest):
            if tok == "-m" and j + 1 < len(rest):
                return rest[j + 2:] if rest[j + 1] == "pytest" else None
            if not tok.startswith("-"):
                return None
    return None


def _ai_test_call(args: list[str], *, rel_cwd: str) -> str:
    paths: list[str] = []
    name_filter = ""
    i = 0
    while i < len(args):
        a = args[i]
        if a in _PYTEST_VALUE_OPTS:
            if a == "-k" and i + 1 < len(args):
                name_filter = args[i + 1]
            i += 2
            continue
        if not a.startswith("-"):
            paths.append(a)
        i += 1
    parts = []
    if paths:
        parts.append(f"paths={_q(' '.join(paths))}")
    if name_filter:
        parts.append(f"name_filter={_q(name_filter)}")
    if rel_cwd:
        parts.append(f"cwd={_q(rel_cwd)}")
    return f"ai_test({', '.join(parts)})"


def native_shell_redirect(*, command: str, cwd: str, project_root: Path | None) -> tuple[str, list[str]]:
    """What this native command is to a subagent, as ``(kind, calls)``:
    ``("push", [])`` for any git push, ``("ai_test", [...])`` for pytest,
    ``("git", [])`` for any other git (its parent does git for it), ``("", [])``
    otherwise."""
    rel_cwd = ""
    if cwd and project_root is not None:
        root, here = normalize_path(project_root), normalize_path(cwd)
        if here != root and here.startswith(root.rstrip("/") + "/"):
            rel_cwd = here[len(root.rstrip("/")) + 1:]
    tests: list[str] = []
    other_git = push = False
    # Command substitutions run too: judge their contents as command lines.
    inner = [m.group(1) or m.group(2) or "" for m in _SUBSTITUTION_RE.finditer(command or "")]
    for segment in _segments(command) + [s for text in inner for s in _segments(text)]:
        for toks in _programs(segment):
            args = _pytest_args(toks)
            if args is not None:
                tests.append(_ai_test_call(args, rel_cwd=rel_cwd))
                continue
            if _prog(toks[0]) != "git":
                continue
            found = _git_subcommand(toks)
            if found is not None and found[0] == "push":
                push = True
            else:
                other_git = True
    if push:
        return "push", []
    if tests:
        return "ai_test", tests
    if other_git:
        return "git", []
    return "", []


def subagent_native_shell_refusal(
    *, project_root: Path | None, agent_id: str, tool_name: str, tool_input: Any, cwd: str = ""
) -> str:
    """For an attributed subagent's native pytest or git, the deny reason,
    naming the exact server call to use instead (a push: the parent pushes,
    and is told what to push); '' for everything else (the main thread,
    other commands, non-shell tools). Nothing is filed: there is nothing to
    ask."""
    if not str(agent_id or "").strip() or _tool_key(tool_name) not in _SHELL_TOOLS:
        return ""
    command = str((tool_input or {}).get("command") or "") if isinstance(tool_input, dict) else ""
    kind, calls = native_shell_redirect(command=command, cwd=cwd, project_root=project_root)
    if not kind:
        return ""
    if project_root is not None:
        _audit(Path(project_root), "", event_kind="escalation_denied", action="native_shell_redirect",
               status="redirected", payload={"agent": str(agent_id), "tool": _tool_key(tool_name),
                                             "command": command, "kind": kind, "redirect": calls})
    if kind == "push":
        if project_root is not None:
            hsid, _kind = _host()
            own = _ownership(Path(project_root), str(agent_id), hsid)
            if own.get("tree"):
                notify_parent_push(project_root=Path(project_root), agent_id=str(agent_id), tree=own["tree"],
                                   lease_branch=own.get("lease_branch", ""))
        return (f"AIDOCS: denied for a subagent -- {PUSH_DENIED_REASON}; {GIT_DENIED_REASON}. "
                "A subagent never pushes. Do not retry.")
    if kind == "git":
        return (f"AIDOCS: denied for a subagent -- {GIT_DENIED_REASON}. A subagent runs no git, native or "
                "through ai_git (no automatic git until #1313A); this is final. Do not retry.")
    lines = "\n".join(f"    {c}" for c in calls)
    return (
        "AIDOCS: denied for a subagent -- tests run through AIDOCS's test runner, never a subagent's "
        "native shell (a parent cannot approve a native test run).\n"
        f"  Use instead:\n{lines}\n"
        "Do not retry the native command."
    )


# ── R2: git metadata is out of a subagent's reach ───────────────────────────

#: Tools whose arguments name a file they write (or move/delete).
_METADATA_WRITE_TOOLS = frozenset({"edit", "write", "multiedit", "notebookedit", "ai_replace", "ai_batch_edit",
                                   "ai_create_file", "ai_insert_lines", "ai_delete", "ai_file"})
_PATH_KEYS = ("file_path", "path", "notebook_path", "to", "dest", "destination", "target", "new_path")
#: ``.git`` as a whole path component anywhere in a command line.
_DOT_GIT_IN_TEXT_RE = re.compile(r"(?:^|[\s'\"=:;|&(<>/\\])\.git(?=$|[\s'\"/\\;|&)<>])")


def _git_dirs(root: str | os.PathLike | None) -> list[str]:
    """The git dir and common dir a checkout at ``root`` uses (resolved from
    its ``.git`` dir or file), normalized; [] when there is none."""
    if not root:
        return []
    dot = Path(root) / ".git"
    out: list[str] = []
    try:
        if dot.is_dir():
            out.append(normalize_path(dot))
        elif dot.is_file():
            text = dot.read_text(encoding="utf-8", errors="replace").strip()
            if text.startswith("gitdir:"):
                gitdir = Path(text.split(":", 1)[1].strip())
                gitdir = gitdir if gitdir.is_absolute() else Path(root) / gitdir
                out.append(normalize_path(gitdir))
                common = gitdir / "commondir"
                if common.is_file():
                    c = Path(common.read_text(encoding="utf-8", errors="replace").strip())
                    out.append(normalize_path(c if c.is_absolute() else gitdir / c))
    except OSError:
        pass
    return out


def _is_git_metadata(path: str, *, base: str, protected: list[str]) -> bool:
    raw = str(path or "").strip()
    if not raw:
        return False
    full = normalize_path(raw if os.path.isabs(raw) else os.path.join(base, raw))
    if ".git" in full.split("/"):
        return True
    return any(full == p or full.startswith(p.rstrip("/") + "/") for p in protected)


def _write_paths(tool: str, tool_input: Any) -> list[str]:
    if not isinstance(tool_input, dict):
        return []
    paths = [str(tool_input[k]) for k in _PATH_KEYS if isinstance(tool_input.get(k), str) and tool_input.get(k)]
    for item in tool_input.get("edits") or []:
        if isinstance(item, dict):
            paths += [str(item[k]) for k in ("path", "file_path") if isinstance(item.get(k), str) and item.get(k)]
    return paths


def subagent_git_metadata_refusal(
    *, project_root: Path | None, agent_id: str, tool_name: str, tool_input: Any, cwd: str = ""
) -> str:
    """For an attributed subagent, the deny reason when this call would write
    under any git dir -- the common dir, its worktree gitdir, or any ``.git``
    file or directory (resolved through symlinks) -- through a write tool or
    a native shell command that names one; '' otherwise. The main thread is
    untouched. A shell command is judged on its text: any ``.git`` path
    component or a path inside a resolved git dir refuses it."""
    tool = _tool_key(tool_name)
    if not str(agent_id or "").strip() or (tool not in _METADATA_WRITE_TOOLS and tool not in _SHELL_TOOLS):
        return ""
    base = str(cwd or project_root or "")
    protected = _git_dirs(project_root) + _git_dirs(cwd)
    hsid, _kind = _host()
    if project_root is not None:
        own = _ownership(Path(project_root), str(agent_id), hsid)
        protected += _git_dirs(own.get("tree"))
    hit = ""
    if tool in _METADATA_WRITE_TOOLS:
        hit = next((p for p in _write_paths(tool, tool_input) if _is_git_metadata(p, base=base, protected=protected)),
                   "")
    elif tool in _SHELL_TOOLS:
        command = str((tool_input or {}).get("command") or "") if isinstance(tool_input, dict) else ""
        if _DOT_GIT_IN_TEXT_RE.search(command):
            hit = ".git"
        else:
            words = [t for toks in _segments(command) for t in toks] + _shell_write_targets(command)
            hit = next((w for w in words if ("/" in w or "\\" in w)
                        and _is_git_metadata(w, base=base, protected=protected)), "")
    if not hit:
        return ""
    if project_root is not None:
        _audit(Path(project_root), "", event_kind="escalation_denied", action="git_metadata_write",
               status="refused", payload={"agent": str(agent_id), "tool": tool, "target": hit})
    return (f"{GIT_METADATA_REFUSED}: {tool} would write {hit!r}, inside a git directory. A subagent may "
            "not change git config, refs, hooks, objects or worktree metadata; git in your worktree runs "
            "through ai_git. Do not retry.")


def subagent_preflight_refusal(
    *, project_root: Path | None, agent_id: str, tool_name: str, tool_input: Any, cwd: str = ""
) -> tuple[str, str]:
    """THE ONE CHECK every tool decision runs first for a subagent (the gate
    pipeline and the native-shell adapter): ``(reason, blocked_by)`` when the
    call is refused -- a git-metadata write, or a native pytest / git that the
    server runs instead -- else ``("", "")``."""
    why = subagent_git_metadata_refusal(project_root=project_root, agent_id=agent_id, tool_name=tool_name,
                                        tool_input=tool_input, cwd=cwd)
    if why:
        return why, GIT_METADATA_BLOCKED
    why = subagent_native_shell_refusal(project_root=project_root, agent_id=agent_id, tool_name=tool_name,
                                        tool_input=tool_input, cwd=cwd)
    return (why, NATIVE_SHELL_REDIRECTED) if why else ("", "")


#: One push notice per (child, parent, branch) per window of this many seconds.
PUSH_NOTICE_WINDOW_S = 300


def _push_ineligible(lease: str) -> str:
    """Why ``lease`` is not an eligible push destination, '' when it is.
    Judged on the name alone."""
    if not lease:
        return "the ownership record names no commissioned branch"
    if not _BRANCH_NAME_RE.match(lease) or ".." in lease or lease.endswith((".lock", "/", ".")):
        return f"the commissioned branch {lease!r} is not a valid branch name"
    if _PROTECTED_REF_RE.match(lease):
        return f"the commissioned branch {lease!r} is protected"
    return ""


def push_ask_text(child: str, lease: str) -> str:
    """The one sentence a push notice carries."""
    return (f"child {child} asks you to push its branch {lease}; verify branch, commit and destination "
            "yourself before pushing")


def notify_parent_push(*, project_root: Path, agent_id: str, tree: str, lease_branch: str) -> dict:
    """Tell the verified parent, informationally, that its subagent asks it
    to push the lease's commissioned branch.

    The notice carries the commissioned branch NAME from the lease record and
    the child id, nothing more: the server spawns no process on this path and
    proves nothing about commits, so the parent verifies branch, commit and
    destination itself. It goes out only when the worktree's HEAD file names
    ``lease_branch`` and that name is an eligible destination (a valid name,
    never main or a protected ref); otherwise nothing is sent and the status
    is ``unverified``. It never carries a runnable push command.
    Deduplicated per (child, parent, branch) per ``PUSH_NOTICE_WINDOW_S`` by
    a claimed row; a send that raises or fails gives the claim back. Never
    raises."""
    try:
        root = Path(project_root)
        tree_n = normalize_path(tree)
        lease = str(lease_branch or "").strip().removeprefix("refs/heads/")
        pair = _resolve_pair(root)
        if not pair.get("ok"):
            return {"ok": False, "status": str(pair.get("status") or "no_parent")}
        why = _push_ineligible(lease) or ("" if tree_n else "no proven own worktree")
        if not why:
            live = _current_branch(tree_n)  # reads the HEAD file; no process
            if live != lease:
                why = f"the worktree is on {live or 'a detached HEAD'!r}, not its commissioned branch {lease!r}"
        if why:
            _audit(root, pair["session_id"], event_kind="escalation_denied", action="push_notice",
                   status="unverified", payload={"child": pair["child_actor"], "agent": str(agent_id),
                                                 "lease_branch": lease, "why": why})
            return {"ok": False, "status": "unverified", "why": why}
        digest = hashlib.sha256(json.dumps(["push", lease]).encode("utf-8")).hexdigest()
        claim = {"child": pair["child_actor"], "parent": pair["parent_actor"], "digest": digest,
                 "window": int(time.time() // PUSH_NOTICE_WINDOW_S)}
        store = _store()
        if not store.claim_notice(root, **claim):
            return {"ok": True, "status": "deduplicated"}
        from . import conductor_comms

        child = pair["child_agent"] or pair["child_actor"]
        body = push_ask_text(child, lease) + ".\nSubagents never push; push it from your own checkout."
        try:
            sent = conductor_comms.xaacp_dispatch(
                root, mode="xaacp_send", target_actor_id=conductor_comms.XAACP_PARENT_ALIAS, message_kind="info",
                subject=conductor_comms.xaacp_derived_subject(f"Subagent asks you to push: {lease}"),
                body=body, metadata={"kind": PUSH_NOTICE_KIND, "parent_may_approve": False, "branch": lease,
                                     "child": child, "needs": "parent_push"},
            )
        except Exception:
            store.release_notice(root, **claim)
            raise
        if not (sent or {}).get("ok"):
            store.release_notice(root, **claim)
        return {"ok": bool((sent or {}).get("ok")), "status": str((sent or {}).get("status") or "")}
    except Exception as exc:  # noqa: BLE001 - a lost notice changes no verdict
        logger.warning("push notice to parent failed: %s", type(exc).__name__)
        return {"ok": False, "status": "error"}


# ── I2: delegated authority, recomputed from server state ───────────────────


def _ownership(project_root: Path, child_agent: str, host_session_id: str) -> dict:
    """The child's #1303 ownership record: its ONE leased, live worktree and
    the branch checked out there. ``{}`` when none is proven."""
    try:
        from .worktree_lifecycle import resolve_agent_work_tree

        res = resolve_agent_work_tree(project_root, agent_id=child_agent, host_session_id=host_session_id)
    except Exception:  # noqa: BLE001
        return {}
    tree = res.get("tree")
    if tree is None:
        return {"reason": str(res.get("reason") or "no ownership record")}
    tree_n = normalize_path(str(tree))
    return {"tree": tree_n, "branch": _current_branch(tree_n), "lease_id": str(res.get("lease_id") or ""),
            "lease_branch": str(res.get("lease_branch") or "")}


def _parent_delegation(project_root: Path, binding: dict, *, op: str, host_session_id: str,
                       host_kind: str) -> tuple[dict | None, str]:
    """The operator-issued delegation that lets THIS parent approve ``op`` now,
    and '' -- or (None, why). The parent's own session must not be frozen; a
    policy that would merely ask the parent is NOT authority. The parent's
    rank is resolved HERE, live, at every call (mint and spend), never taken
    from the stored request."""
    from .mcp_server_runtime_helpers import reset_request_host_identity, set_request_host_identity
    from .subagent_tiers import delegation_for

    token = set_request_host_identity(host_session_id, host_kind=host_kind, agent_id="")
    try:
        from .freeze_service import get_existing_freeze

        if get_existing_freeze(project_root, binding.get("session_id", ""), host_session_id=host_session_id,
                               host_kind=host_kind, strict=True):
            return None, "the parent's session is frozen"
    except Exception as exc:  # noqa: BLE001 - "could not look" is not "not frozen"
        return None, f"the parent's freeze state is unknown ({type(exc).__name__})"
    finally:
        reset_request_host_identity(token)
    parent_actor = binding.get("parent_actor", "")
    session_id = binding.get("session_id", "")
    record = delegation_for(project_root, op=op, parent_actor=parent_actor,
                            parent_rank=_parent_rank(project_root, session_id, parent_actor), session_id=session_id)
    if record is None:
        return None, f"no live operator-issued delegation lets this parent approve {op}"
    return record, ""


def _binding_input(binding: dict) -> Any:
    try:
        return json.loads(binding.get("action") or "")
    except ValueError:
        return {"command": binding.get("action", "")}


def live_record(project_root: Path, binding: dict, *, host_session_id: str, host_kind: str) -> dict | None:
    """The delegation record that covers this binding right now (rank
    resolved live), or None. Its id is part of the grant's MAC."""
    from .subagent_tiers import typed_op_name

    record, _why = _parent_delegation(project_root, binding,
                                      op=typed_op_name(binding.get("tool", ""), _binding_input(binding)),
                                      host_session_id=host_session_id, host_kind=host_kind)
    return record


def delegable_now(project_root: Path, binding: dict, *, host_session_id: str, host_kind: str,
                  source: str = SOURCE_BASH_POLICY) -> str:
    """THE delegation check, run at request, at mint AND at spend. '' when the
    parent may approve this exact binding right now, else why it is
    OPERATOR-ONLY. Everything is recomputed from server state: the child's
    ownership record (lease), the typed operation, the operator's PARENT tier,
    the ceiling, and a live operator-issued delegation record."""
    from .subagent_tiers import TIER_PARENT, parent_tier

    if source == SOURCE_STICKY_GRANT:
        return "grant/policy change: a sticky-grant registration"
    own = _ownership(project_root, binding.get("child_agent", ""), host_session_id)
    if not own.get("tree"):
        return f"no #1303 ownership record for this child ({own.get('reason') or 'unproven'})"
    if own["tree"] != binding.get("worktree") or own["branch"] != binding.get("branch") \
            or own["lease_id"] != binding.get("lease_id"):
        return "the child's ownership record no longer matches the request"
    tool_input = _binding_input(binding)
    op, why = typed_operation(tool_name=binding.get("tool", ""), tool_input=tool_input,
                              cwd=binding.get("cwd", ""), tree=own["tree"], branch=own["branch"])
    if not op:
        return f"not a typed operation: {why}"
    if op not in parent_tier(project_root):
        return f"{op} is not in the operator's {TIER_PARENT.upper()} tier"
    ceiling = ceiling_reason(tool_name=binding.get("tool", ""), tool_input=tool_input,
                             action=binding.get("action", ""), worktree=own["tree"], cwd=binding.get("cwd", ""),
                             project_root=project_root, source=source)
    if ceiling:
        return ceiling
    _record, why = _parent_delegation(project_root, binding, op=op, host_session_id=host_session_id,
                                      host_kind=host_kind)
    return why


def _host() -> tuple[str, str]:
    from .mcp_server_runtime_helpers import current_calling_host_kind, current_calling_host_session_id

    return str(current_calling_host_session_id() or ""), str(current_calling_host_kind() or "")


# ── identity ────────────────────────────────────────────────────────────────


def _resolve_pair(project_root: Path) -> dict:
    """The verified (child, parent, session), DERIVED from the authenticated
    caller (#1307). Never an argument."""
    from . import conductor_comms

    try:
        resolved = conductor_comms.xaacp_resolve_parent_route(project_root)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "status": "parent_unresolvable", "error": type(exc).__name__}
    if not resolved.get("ok"):
        return {"ok": False, "status": str(resolved.get("status") or "no_parent")}
    caller = resolved.get("caller") or {}
    parent = resolved.get("route") or {}
    child_actor = str(caller.get("actor_id") or "").strip()
    parent_actor = str(parent.get("actor_id") or "").strip()
    session_id = str(caller.get("session_id") or "").strip()
    if not child_actor or not parent_actor or child_actor == parent_actor or not session_id:
        return {"ok": False, "status": "parent_unresolvable"}
    return {
        "ok": True,
        "child_actor": child_actor,
        "child_agent": str(caller.get("host_agent_id") or "").strip(),
        "parent_actor": parent_actor,
        "session_id": session_id,
    }


def _parent_rank(project_root: Path, session_id: str, actor_id: str) -> str:
    """The parent's operator-assigned XAACP rank in this session ('' when it
    has none or it cannot be read): the only rank a delegation may name."""
    try:
        from . import conductor_comms
        from .xaacp_ranks import identities

        with conductor_comms._connect(project_root) as conn:
            found = identities(conn, session_id, [actor_id], project_root=project_root)
        return str((found.get(actor_id) or {}).get("rank") or "")
    except Exception:  # noqa: BLE001 - no readable rank is no rank
        return ""


def _caller_actor(project_root: Path) -> dict:
    from . import conductor_comms

    try:
        route = conductor_comms.xaacp_resolve_caller_route(project_root)
    except Exception:  # noqa: BLE001
        return {}
    actor = str(route.get("actor_id") or "").strip()
    if not actor or actor == conductor_comms.MSG_ROLE_UNMAPPED:
        return {}
    return {"actor_id": actor, "actor_kind": str(route.get("actor_kind") or "")}


# ── audit ───────────────────────────────────────────────────────────────────


def _audit(project_root: Path, session_id: str, *, event_kind: str, action: str, status: str, payload: dict) -> None:
    try:
        from .execution_index_store import ExecutionIndexStore

        ExecutionIndexStore().record_event(
            project_root,
            event_kind=event_kind,
            source_kind="subagent_capability",
            session_id=session_id,
            capability_name="subagent_capability",
            action_kind=f"subagent_capability_{action}",
            target_entity=PERMISSION,
            status=status,
            payload=payload,
            permission_name=PERMISSION,
        )
    except Exception:  # noqa: BLE001 - the authoritative write already committed
        logger.warning("subagent_capability audit write lost (%s/%s)", action, status)


# ── wording (one home) ──────────────────────────────────────────────────────


def legacy_deny_reason(ask_reason: str | None, *, why_no_parent: str = "") -> str:
    """#1308's continue guidance, used when no request could be filed."""
    need = str(ask_reason or "").strip() or "this tool call needs operator confirmation"
    tail = f" (no parent request was filed: {why_no_parent})" if why_no_parent else ""
    return (
        "AIDOCS: denied for a subagent -- this call would need the operator's "
        "confirmation, and a subagent's confirmation prompt may never reach the "
        "operator, so it is not shown.\n"
        f"  Needed: {need}\n"
        "  Continue without this tool (use another permitted route), or report "
        f"the need to your parent agent so it can ask the operator.{tail} Do not "
        "retry the same call."
    )


def _requested_reason(ask_reason: str, request_id: str, *, pending: bool) -> str:
    need = str(ask_reason or "").strip() or "this tool call needs confirmation"
    lead = "already pending with" if pending else "sent to"
    return (
        "AIDOCS: denied for a subagent -- this call needs a confirmation the "
        "operator would never see, so it was not shown to them.\n"
        f"  Needed: {need}\n"
        f"  Request {lead} your parent (id {request_id}); retry after approval. "
        "Retry the EXACT same call (same command, cwd and worktree): an approval "
        "admits that action once. Meanwhile continue without this tool, or report "
        "the need to your parent."
    )


def _operator_only_reason(ask_reason: str, request_id: str, ceiling: str) -> str:
    need = str(ask_reason or "").strip() or "this tool call needs confirmation"
    filed = (
        f"  Request sent to your parent (id {request_id}) to RELAY to the operator; "
        "your parent cannot approve it.\n"
        if request_id
        else ""
    )
    return (
        "AIDOCS: denied for a subagent -- this action is OPERATOR-ONLY "
        f"(ceiling: {ceiling}) and is never parent-approvable.\n"
        f"  Needed: {need}\n{filed}"
        "  Continue without this tool, or report the need to your parent so it can "
        "ask the operator. Do not retry the same call."
    )


def _denied_by_parent_reason(ask_reason: str, request_id: str) -> str:
    need = str(ask_reason or "").strip() or "this tool call needs confirmation"
    return (
        "AIDOCS: denied for a subagent -- your parent DENIED request "
        f"{request_id}.\n  Needed: {need}\n  Continue without this tool, or report "
        "the need to your parent. Do not retry the same call."
    )


# ── the grant door (EscalationStore) ────────────────────────────────────────


def _store():
    from .escalation_store import EscalationStore

    return EscalationStore()


def _pending_request(store, project_root: Path, session_id: str, digest: str):
    for req in store.list_pending(project_root, session_id=session_id):
        if req.gate_permission == PERMISSION and str((req.extra or {}).get("digest") or "") == digest:
            return req
    return None


def _live_grant(store, project_root: Path, binding: dict, mac: str):
    grant = store.find_live_grant(
        project_root,
        user_id=binding["child_actor"],
        machine_id=binding["parent_actor"],
        session_id=binding["session_id"],
        permission_name=PERMISSION,
        command_hash=mac,
        tool_name=binding["tool"],
    )
    # find_live_grant treats a NULL command_hash as "any command"; this domain
    # never does -- the MAC must be present and equal, the cwd exact, once only.
    if grant is None or not grant.command_hash or not hmac.compare_digest(grant.command_hash, mac):
        return None
    if (grant.path or "") != binding["cwd"] or grant.scope != "once" or grant.max_uses != 1:
        return None
    return grant


def _request_binding(req) -> dict[str, str]:
    extra = req.extra or {}
    return binding_for(
        child_actor=str(extra.get("child_actor") or ""),
        child_agent=str(extra.get("child_agent") or ""),
        parent_actor=str(extra.get("parent_actor") or ""),
        session_id=str(req.session_id or ""),
        worktree=str(extra.get("worktree") or ""),
        branch=str(extra.get("branch") or ""),
        lease_id=str(extra.get("lease_id") or ""),
        tool=str(extra.get("tool") or ""),
        action=str(extra.get("action") or ""),
        cwd=str(extra.get("cwd") or ""),
    )


def _mint(project_root: Path, req, *, decider: str, decided_at: float, reason: str) -> dict:
    """THE ONE MINT. Every approval -- typed op, XAACP reply, retry-time
    reconcile -- reaches the grant door only through here."""
    store = _store()
    extra = req.extra or {}
    binding = _request_binding(req)
    session_id = binding["session_id"]
    base = {"request_id": req.request_id, "decider": decider}
    if req.gate_permission != PERMISSION:
        return {"ok": False, "status": "not_a_capability_request", **base}
    if decider and (decider == binding["child_actor"] or decider == str(req.requester_label or "")):
        return {"ok": False, "status": "self_approval_refused", **base}
    if not decider or decider != binding["parent_actor"]:
        return {"ok": False, "status": "forbidden", "error": "only the verified parent may decide", **base}
    # The stored request must still BE what it claims: its digest re-derives.
    if binding_digest(binding) != str(extra.get("digest") or ""):
        return {"ok": False, "status": "tampered", **base}
    # I1 + I2 at MINT: the same delegation check the spend runs, recomputed
    # from server state (ownership record, typed allowlist, the parent's own
    # standing). The stored operator_only flag can only refuse, never admit.
    hsid, host_kind = _host()
    ceiling = delegable_now(project_root, binding, host_session_id=hsid,
                            host_kind=host_kind or str(extra.get("host_kind") or ""),
                            source=str(extra.get("source") or SOURCE_BASH_POLICY))
    if not ceiling and extra.get("operator_only"):
        ceiling = str(extra.get("ceiling") or "filed as operator-only")
    if ceiling:
        _audit(project_root, session_id, event_kind="escalation_denied", action="approve_refused",
               status="operator_only", payload={**base, "ceiling": ceiling})
        return {"ok": False, "status": "operator_only", "ceiling": ceiling, **base}
    remaining = AUTH_TTL_S - max(0.0, time.time() - float(decided_at))
    # The authorization is bound to the exact record it is minted under (its
    # id is in the MAC) and never outlives it.
    from .subagent_tiers import delegation_expires_epoch

    record = live_record(project_root, binding, host_session_id=hsid,
                         host_kind=host_kind or str(extra.get("host_kind") or ""))
    if record is None:
        return {"ok": False, "status": "operator_only", "ceiling": "no live delegation record", **base}
    remaining = min(remaining, delegation_expires_epoch(record) - time.time())
    if remaining <= 0:
        # An approval nobody spent in time closes its request, so the next ask
        # files a fresh one instead of sitting behind a dead approval.
        store.decide(project_root, req.request_id, approve=False, approver_user_id=None,
                     approver_label="system:approval_expired", reason="approval expired unspent")
        _audit(project_root, session_id, event_kind="escalation_denied", action="approve_refused",
               status="expired", payload=base)
        return {"ok": False, "status": "expired", **base}
    if store.list_grants_for_request(project_root, req.request_id):
        return {"ok": False, "status": "already_minted", **base}
    decided = store.decide(project_root, req.request_id, approve=True, approver_user_id=None,
                           approver_label=decider, reason=str(reason or ""))
    if decided is None:
        return {"ok": False, "status": "not_pending", **base}
    grant = store.create_grant(
        project_root,
        request_id=req.request_id,
        user_id=binding["child_actor"],
        machine_id=binding["parent_actor"],
        session_id=session_id,
        permission_name=PERMISSION,
        approved_by_user_id=decider,
        ttl_seconds=int(remaining),
        max_uses=1,
        operation_fingerprint=binding_mac(binding_digest(binding), str(record["id"])),
        tool_name=binding["tool"],
        path=binding["cwd"],
        task_id=str(req.task_id or ""),
        scope="once",
    )
    # The request's job is done; the grant carries the authority. Consuming the
    # request keeps it out of every "approved, apply me" poll.
    store.consume(project_root, req.request_id)
    _audit(project_root, session_id, event_kind="escalation_approved", action="approve", status="minted",
           payload={**base, "grant_id": grant.grant_id, "expires_at": grant.expires_at, "binding": binding,
                    "reason": str(reason or "")})
    return {"ok": True, "status": "approved", "grant_id": grant.grant_id, "expires_at": grant.expires_at, **base}


def _close_denied(project_root: Path, req, *, decider: str, reason: str) -> dict:
    store = _store()
    binding = _request_binding(req)
    base = {"request_id": req.request_id, "decider": decider}
    if not decider or decider != binding["parent_actor"]:
        return {"ok": False, "status": "forbidden", **base}
    store.decide(project_root, req.request_id, approve=False, approver_user_id=None,
                 approver_label=decider, reason=str(reason or ""))
    _audit(project_root, binding["session_id"], event_kind="escalation_denied", action="deny", status="denied",
           payload={**base, "reason": str(reason or "")})
    return {"ok": True, "status": "denied", **base}


def _reconcile(project_root: Path, req) -> dict | None:
    """The parent may decide with a plain XAACP reply (also on a gate-bound
    project, where the reply lands on the gate). Read the request message's
    decision AS ITS SENDER and, if the addressee ACCEPTED it, mint through
    ``_mint`` with every check. XAACP enforces addressee-only answers, and the
    message id is the one the server stored when it filed the request, so a
    look-alike message the child sent itself never counts."""
    extra = req.extra or {}
    mid = str(extra.get("message_id") or "")
    if not mid:
        return None
    from . import conductor_comms

    try:
        read = conductor_comms.xaacp_dispatch(
            project_root, mode="xaacp_read", session_id=str(req.session_id or ""), message_id=mid
        )
    except Exception:  # noqa: BLE001
        return None
    msg = (read or {}).get("message") or {}
    if not (read or {}).get("ok") or str(msg.get("id") or "") != mid:
        return None
    if str(msg.get("target_actor_id") or "") != str(extra.get("parent_actor") or ""):
        return None
    state = str(msg.get("decision_status") or msg.get("status") or "").strip().lower()
    decider = str(extra.get("parent_actor") or "")
    if state == "accepted":
        return _mint(project_root, req, decider=decider, decided_at=float(msg.get("answered_at") or 0.0),
                     reason=str(msg.get("response") or ""))
    if state in {"rejected", "blocked", "completed"}:
        return _close_denied(project_root, req, decider=decider, reason=str(msg.get("response") or ""))
    return None


def _rate_limited(store, project_root: Path, child_actor: str) -> bool:
    return store.count_requests_since(
        project_root,
        requester_label=child_actor,
        gate_permission=PERMISSION,
        since_epoch=time.time() - RATE_WINDOW_S,
    ) >= RATE_MAX


def _file_request(project_root: Path, *, binding: dict, digest: str, ask_reason: str, ceiling: str,
                  source: str, task: str, host_kind: str = "") -> dict:
    from . import conductor_comms

    store = _store()
    operator_only = bool(ceiling)
    extra = {**binding, "digest": digest, "reason": str(ask_reason or ""), "ceiling": ceiling,
             "operator_only": operator_only, "source": source, "task": task, "host_kind": host_kind}
    req = store.create_request(
        project_root,
        requester_label=binding["child_actor"],
        gate_permission=PERMISSION,
        gate_phrase=binding["action"][:500],
        requester_user_id=None,
        session_id=binding["session_id"],
        task_id=task or None,
        ttl_seconds=REQUEST_TTL_S,
        extra=extra,
        machine_id=binding["parent_actor"],
        command_snippet=binding["action"],
    )
    if operator_only:
        how = (
            f"OPERATOR-ONLY (ceiling: {ceiling}). You CANNOT approve this; relay it to the "
            "operator if it is needed."
        )
    else:
        how = (
            "Reply decision=accepted to approve this EXACT action ONCE (it expires "
            f"{AUTH_TTL_S // 60} min after your decision), or decision=rejected with a reason. "
            "Approving an interpreter or script approves whatever it runs."
        )
    body = (
        f"Request {req.request_id} from your subagent {binding['child_agent'] or binding['child_actor']}.\n"
        f"tool: {binding['tool']}\naction: {binding['action']}\ncwd: {binding['cwd']}\n"
        f"worktree: {binding['worktree']}\ntask: {task}\nwhy it asked: {ask_reason}\n\n{how}"
    )
    sent = conductor_comms.xaacp_dispatch(
        project_root,
        mode="xaacp_send",
        target_actor_id=conductor_comms.XAACP_PARENT_ALIAS,
        message_kind=MESSAGE_KIND,
        subject=conductor_comms.xaacp_derived_subject(
            f"{'Operator-only' if operator_only else 'Capability'} request {req.request_id}: {binding['tool']}"
        ),
        body=body,
        metadata={
            "kind": METADATA_KIND,
            "capability_request_id": req.request_id,
            "parent_may_approve": not operator_only,
            "ceiling": ceiling,
            "tool": binding["tool"],
            "command": binding["action"],
            "cwd": binding["cwd"],
            "worktree": binding["worktree"],
        },
        ttl_seconds=float(REQUEST_TTL_S),
    )
    if not (sent or {}).get("ok"):
        store.cancel_request(project_root, req.request_id, reason="parent delivery failed")
        return {"ok": False, "status": str((sent or {}).get("status") or "send_failed")}
    mid = str(sent.get("message_id") or "")
    store.merge_extra(project_root, req.request_id, {"message_id": mid})
    _audit(project_root, binding["session_id"], event_kind="escalation_requested", action="request",
           status="operator_only" if operator_only else "pending",
           payload={"request_id": req.request_id, "binding": binding, "ceiling": ceiling,
                    "message_id": mid, "reason": str(ask_reason or "")})
    return {"ok": True, "request_id": req.request_id, "message_id": mid}


# ── THE ONE DECISION ────────────────────────────────────────────────────────


def resolve_subagent_ask(
    *,
    project_root: Path | None,
    agent_id: str,
    tool_name: str,
    tool_input: Any,
    cwd: str = "",
    ask_reason: str = "",
    source: str = SOURCE_BASH_POLICY,
) -> AskDecision:
    """Admit a subagent's ASK once on a matching parent authorization, or deny
    it (filing / deduping a request to the verified parent). Never raises: any
    failure is a deny."""
    try:
        return _resolve(project_root=project_root, agent_id=agent_id, tool_name=tool_name,
                        tool_input=tool_input, cwd=cwd, ask_reason=ask_reason, source=source)
    except Exception as exc:  # noqa: BLE001 - fail closed: an ask never becomes an allow by accident
        logger.exception("subagent ask resolution failed; denying")
        return AskDecision(False, legacy_deny_reason(ask_reason, why_no_parent=type(exc).__name__), "error")


def _resolve(*, project_root, agent_id, tool_name, tool_input, cwd, ask_reason, source) -> AskDecision:
    if project_root is None or not str(agent_id or "").strip():
        return AskDecision(False, legacy_deny_reason(ask_reason), "no_context")
    root = Path(project_root)
    pair = _resolve_pair(root)
    if not pair.get("ok"):
        status = str(pair.get("status") or "no_parent")
        return AskDecision(False, legacy_deny_reason(ask_reason, why_no_parent="your parent could not be resolved"),
                           status)
    hsid, host_kind = _host()
    own = _ownership(root, pair["child_agent"], hsid)
    tool = _tool_key(tool_name)
    action = normalize_action(tool_name, tool_input)
    cwd_n = normalize_path(cwd)
    binding = binding_for(child_actor=pair["child_actor"], child_agent=pair["child_agent"],
                          parent_actor=pair["parent_actor"], session_id=pair["session_id"],
                          worktree=own.get("tree", ""), branch=own.get("branch", ""),
                          lease_id=own.get("lease_id", ""), tool=tool, action=action, cwd=cwd_n)
    digest = binding_digest(binding)
    # I1 + I2: the one delegation check, recomputed for THIS attempt (spend time).
    ceiling = delegable_now(root, binding, host_session_id=hsid, host_kind=host_kind, source=source)
    store = _store()
    pending = _pending_request(store, root, pair["session_id"], digest)
    record = live_record(root, binding, host_session_id=hsid, host_kind=host_kind) if not ceiling else None
    if record is None and not ceiling:
        ceiling = "no live delegation record"
    if not ceiling:
        # R4: only a grant minted under THIS live record matches its MAC.
        mac = binding_mac(digest, str(record["id"]))
        grant = _live_grant(store, root, binding, mac)
        if grant is None and pending is not None:
            settled = _reconcile(root, pending)
            if settled is not None and settled.get("ok"):
                if settled.get("status") == "denied":
                    return AskDecision(False, _denied_by_parent_reason(ask_reason, pending.request_id),
                                       "denied_by_parent", request_id=pending.request_id)
                grant = _live_grant(store, root, binding, mac)
                pending = None
            elif settled is not None:
                pending = None  # the parent's accept could not mint (expired, ...): a fresh request
        if grant is not None:
            # I3: ONE conditional UPDATE spends it -- uses left AND unexpired AND
            # unrevoked, judged at the instant of the spend, not at lookup.
            used = store.consume_grant_live(root, grant.grant_id)
            if used is not None:
                _audit(root, binding["session_id"], event_kind="escalation_consumed", action="consume",
                       status="admitted", payload={"grant_id": grant.grant_id, "request_id": grant.request_id,
                                                   "binding": binding})
                return AskDecision(True, "", "admitted", request_id=grant.request_id, blocked_by="")
    if pending is not None:
        if ceiling:
            return AskDecision(False, _operator_only_reason(ask_reason, pending.request_id, ceiling),
                               "operator_only", request_id=pending.request_id, operator_only=True)
        return AskDecision(False, _requested_reason(ask_reason, pending.request_id, pending=True),
                           "pending", request_id=pending.request_id)
    if _rate_limited(store, root, binding["child_actor"]):
        _audit(root, binding["session_id"], event_kind="escalation_denied", action="request",
               status="rate_limited", payload={"binding": binding})
        why = f"rate limit: at most {RATE_MAX} new requests per {RATE_WINDOW_S}s per subagent"
        return AskDecision(False, legacy_deny_reason(ask_reason, why_no_parent=why), "rate_limited",
                           operator_only=bool(ceiling))
    filed = _file_request(root, binding=binding, digest=digest, ask_reason=ask_reason, ceiling=ceiling,
                          source=source, task=binding["lease_id"], host_kind=host_kind)
    if not filed.get("ok"):
        status = str(filed.get("status") or "send_failed")
        return AskDecision(False, legacy_deny_reason(ask_reason, why_no_parent=status), status,
                           operator_only=bool(ceiling))
    if ceiling:
        return AskDecision(False, _operator_only_reason(ask_reason, filed["request_id"], ceiling),
                           "operator_only", request_id=filed["request_id"], operator_only=True)
    return AskDecision(False, _requested_reason(ask_reason, filed["request_id"], pending=False), "requested",
                       request_id=filed["request_id"])


# ── I4: a subagent's FREEZE stays operator-only; the parent is told ─────────

FREEZE_NOTICE_KIND = "subagent_freeze_notice"
#: One notice per (child, parent, freeze digest) per window of this many seconds.
FREEZE_NOTICE_WINDOW_S = 300


def notify_parent_freeze(*, project_root: Path | None, agent_id: str, tool_name: str, tool_input: Any,
                         reason: str) -> dict:
    """Tell the verified parent, informationally, that its subagent hit a
    FREEZE. The freeze itself is untouched and is NEVER parent-approvable: no
    request is filed, nothing can be minted from this notice, and its text
    says the operator must decide. Deduplicated DURABLY: a unique
    (child, parent, freeze digest, window) row in the grant store is claimed
    before sending, so two processes never both notify; a failed send gives
    the claim back. Never raises; a failed notice changes no verdict."""
    try:
        if project_root is None or not str(agent_id or "").strip():
            return {"ok": False, "status": "no_context"}
        root = Path(project_root)
        pair = _resolve_pair(root)
        if not pair.get("ok"):
            return {"ok": False, "status": str(pair.get("status") or "no_parent")}
        action = normalize_action(tool_name, tool_input)
        digest = hashlib.sha256(
            json.dumps([_tool_key(tool_name), action, str(reason or "")], separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        claim = {"child": pair["child_actor"], "parent": pair["parent_actor"], "digest": digest,
                 "window": int(time.time() // FREEZE_NOTICE_WINDOW_S)}
        store = _store()
        if not store.claim_notice(root, **claim):
            return {"ok": True, "status": "deduplicated"}
        from . import conductor_comms

        body = (
            f"FYI: your subagent {pair['child_agent'] or pair['child_actor']} hit an operator FREEZE.\n"
            # The freeze's own text is NOT relayed: it can carry the operator's
            # confirmation phrase, which must reach the operator only.
            f"tool: {_tool_key(tool_name)}\naction: {action}\n\n"
            "This needs the OPERATOR. You cannot approve it and no request was filed; "
            "relay it to the operator if the work needs it."
        )
        try:
            sent = conductor_comms.xaacp_dispatch(
                root, mode="xaacp_send", target_actor_id=conductor_comms.XAACP_PARENT_ALIAS, message_kind="info",
                subject=conductor_comms.xaacp_derived_subject(
                    f"Subagent frozen (needs the operator): {_tool_key(tool_name)}"),
                body=body, metadata={"kind": FREEZE_NOTICE_KIND, "parent_may_approve": False, "needs": "operator"},
            )
        except Exception:
            store.release_notice(root, **claim)
            raise
        if not (sent or {}).get("ok"):
            store.release_notice(root, **claim)
        else:
            _audit(root, pair["session_id"], event_kind="escalation_requested", action="freeze_notice",
                   status="operator_only", payload={"child": pair["child_actor"], "action": action,
                                                    "reason": str(reason or ""),
                                                    "message_id": str(sent.get("message_id") or "")})
        return {"ok": bool((sent or {}).get("ok")), "status": str((sent or {}).get("status") or "")}
    except Exception as exc:  # noqa: BLE001
        logger.warning("freeze notice to parent failed: %s", type(exc).__name__)
        return {"ok": False, "status": "error"}


# ── the parent's typed operations ───────────────────────────────────────────


def approve(project_root: Path, request_id: str, reason: str = "approved once") -> dict:
    """The parent approves ONE request. Identity is derived; the scope is the
    stored request's, never the caller's."""
    return decide(project_root, request_id, approve=True, reason=reason)


def deny(project_root: Path, request_id: str, reason: str) -> dict:
    return decide(project_root, request_id, approve=False, reason=reason)


def decide(project_root: Path, request_id: str, *, approve: bool, reason: str = "") -> dict:
    """The parent's decision on ONE request. A deny of a request already
    approved REVOKES its unspent authorization (the revocation door)."""
    root = Path(project_root)
    decider = _caller_actor(root)
    req = _store().get(root, str(request_id or "").strip())
    base = {"request_id": str(request_id or "")}
    if not decider:
        return {"ok": False, "status": "unidentified", **base}
    if req is None or req.gate_permission != PERMISSION:
        return {"ok": False, "status": "not_found", **base}
    actor = decider["actor_id"]
    extra = req.extra or {}
    if actor in {str(req.requester_label or ""), str(extra.get("child_actor") or "")}:
        _audit(root, str(req.session_id or ""), event_kind="escalation_denied", action="approve_refused",
               status="self_approval_refused", payload={**base, "decider": actor})
        return {"ok": False, "status": "self_approval_refused", **base}
    if actor != str(extra.get("parent_actor") or ""):
        _audit(root, str(req.session_id or ""), event_kind="escalation_denied", action="approve_refused",
               status="forbidden", payload={**base, "decider": actor})
        return {"ok": False, "status": "forbidden", "error": "only the verified parent may decide", **base}
    if req.status != "pending":
        if approve:
            return {"ok": False, "status": f"not_pending:{req.status}", **base}
        revoked = _store().revoke_grants_for_request(root, req.request_id)
        _audit(root, str(req.session_id or ""), event_kind="escalation_denied", action="revoke",
               status="revoked", payload={**base, "grants_revoked": revoked, "decider": actor,
                                          "reason": str(reason or "")})
        return {"ok": True, "status": "revoked", "grants_revoked": revoked, **base}
    if approve:
        outcome = _mint(root, req, decider=actor, decided_at=time.time(), reason=reason)
        if not outcome.get("ok"):
            return outcome
    else:
        outcome = _close_denied(root, req, decider=actor, reason=reason)
    _record_reply(root, req, approve=approve, reason=reason)
    return outcome


def _record_reply(project_root: Path, req, *, approve: bool, reason: str) -> None:
    """Close the XAACP request message with the same decision (best effort:
    the authority already lives in the grant door)."""
    mid = str((req.extra or {}).get("message_id") or "")
    if not mid:
        return
    try:
        from . import conductor_comms

        conductor_comms.xaacp_dispatch(
            project_root, mode="xaacp_reply", session_id=str(req.session_id or ""), message_id=mid,
            decision="accepted" if approve else "rejected",
            body=str(reason or ("approved once" if approve else "denied")),
        )
    except Exception:  # noqa: BLE001
        logger.warning("capability request %s: XAACP reply not recorded", req.request_id)


