"""May the web gate start a server git child in this checkout?

Git runs programs named by the repository's own configuration, and the set of
keys that can do so grows with git. So the rule is an allowlist: every key of
every configuration file git would read from the checkout, from a repository
nested in it, or from a repository it is pointed at by path, must be one known
to name no program and to pull in no other file. Anything else, and anything
that cannot be read, refuses. System and global configuration belong to the gate
account, which a tenant cannot write; hooks and the rest are pinned inert by
``_PINNED``. Nothing here starts a process.

Public module: it imports no gate file.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping, Sequence
from pathlib import Path

from .git_config_syntax import parse_config
from .git_helpers import _null_hooks_path, _split_globals

_MAX_BYTES = 1_000_000
#: More directories than this and nested repositories cannot all be found.
_MAX_DIRS = 200_000
_REMOTE_HELPER = re.compile(r"^[A-Za-z0-9+.-]+::")
#: A ``HEAD`` git accepts: a symbolic ref, or an object id.
_HEAD = re.compile(r"ref:\s*refs/\S+|[0-9a-f]{40}|[0-9a-f]{64}")
_FALSE = frozenset({"false", "no", "off", "0", ""})
_BOOLEAN = _FALSE | {"true", "yes", "on", "1"}

#: section -> variables allowed without a subsection.
_PLAIN: dict[str, frozenset[str]] = {
    "core": frozenset(
        """abbrev autocrlf bare checkstat commitgraph compression eol filemode
        fscache hidedotfiles ignorecase logallrefupdates longpaths
        loosecompression multipackindex precomposeunicode preloadindex
        protecthfs protectntfs quotepath repositoryformatversion safecrlf
        sharedrepository sparsecheckout sparsecheckoutcone splitindex symlinks
        trustctime untrackedcache""".split()
    ),
    "extensions": frozenset({"objectformat", "partialclone", "refstorage", "worktreeconfig"}),
    "fetch": frozenset({"prune", "prunetags"}),
    "gc": frozenset({"auto", "autodetach"}),
    "index": frozenset({"sparse", "version"}),
    "init": frozenset({"defaultbranch"}),
    "lfs": frozenset({"repositoryformatversion"}),
    "maintenance": frozenset({"auto"}),
    "merge": frozenset({"conflictstyle", "ff"}),
    "pull": frozenset({"ff", "rebase"}),
    "push": frozenset({"autosetupremote", "default"}),
    "rerere": frozenset({"enabled"}),
    "user": frozenset({"email", "name", "useconfigonly"}),
}
#: Sections whose every variable is presentation only.
_PRESENTATION = frozenset({"advice", "color", "column"})
#: section -> variables allowed with a subsection.
_NAMED: dict[str, frozenset[str]] = {
    "branch": frozenset({"description", "merge", "pushremote", "rebase", "remote"}),
    "remote": frozenset(
        """fetch followremotehead mirror partialclonefilter promisor prune
        prunetags push pushurl skipdefaultupdate skipfetchall tagopt url""".split()
    ),
    "submodule": frozenset({"active", "branch", "url"}),
}
#: Allowed only while the value cannot name a program.
#: rebase.autostash / autosquash / updaterefs / stat are booleans git reads as a switch
#: (autostash wraps the rebase in git's own internal stash, autosquash reorders fixup
#: lines, updaterefs moves branch refs the rebase passes, stat prints a diffstat): none
#: names a program or a file to read. Held to a boolean value, so none can carry a
#: command. rebase.instructionFormat (a format string), rebase.missingCommitsCheck,
#: sequence.editor and the rest of the section stay refused.
_ONLY_BOOLEAN = frozenset(
    {
        ("core", "fsmonitor"),
        ("rebase", "autostash"),
        ("rebase", "autosquash"),
        ("rebase", "updaterefs"),
        ("rebase", "stat"),
    }
)
_ONLY_FALSE = frozenset({("commit", "gpgsign"), ("tag", "gpgsign")})

#: Command-scope settings every gate git child carries, over any file.
_PINNED = (
    ("core.hooksPath", None),
    ("core.fsmonitor", "false"),
    ("protocol.ext.allow", "never"),
    ("diff.ignoreSubmodules", "all"),
)

#: Options that name a program git then runs.
_PROGRAM_OPTION_PREFIXES = (
    "--upload-pack",
    "--receive-pack",
    "--exec",
    "--config-env",
    "--open-files-in-pager",
)
_PROGRAM_OPTIONS = frozenset({"--ext-diff", "--textconv", "--filters"})

#: Verbs that read no configuration of an existing checkout.
_NO_CHECKOUT_VERBS = frozenset({"clone", "init", "version"})
_CONFIG_READS = frozenset({"--get", "--get-all", "--get-regexp", "--list", "-l"})
#: Verbs that may name another repository by path.
_TRANSPORT_VERBS = frozenset({"clone", "fetch", "ls-remote", "pull", "push"})
#: Verbs that never enter a repository nested in the worktree.
_NO_NESTED_VERBS = frozenset(
    """cat-file check-ref-format config count-objects describe for-each-ref log
    ls-remote ls-tree merge-base name-rev rev-list rev-parse show show-ref
    symbolic-ref var write-tree""".split()
)


class _Refused(Exception):
    pass


def _option_refusal(args: list[str]) -> str:
    globals_, verb, _rest = _split_globals(args)
    # Where the verb's own options begin: -c and -u mean this only after it.
    after_verb = len(globals_) + 1 if verb else len(args)
    previous = ""
    for index, arg in enumerate(args):
        if arg == "--":
            break
        own = index >= after_verb
        if previous not in ("-m", "--message") and (
            arg in _PROGRAM_OPTIONS
            or arg.startswith(_PROGRAM_OPTION_PREFIXES)
            or (own and verb == "clone" and arg.startswith(("-u", "-c", "--config")))
            or (own and verb == "rebase" and arg.startswith("-x"))
        ):
            return f"the git option {arg.partition('=')[0]} names a program"
        previous = arg
    return ""


def _is_bare(path: Path) -> bool:
    return (path / "HEAD").is_file() and (path / "objects").is_dir() and (path / "refs").is_dir()


def _pointed_to(file: Path, prefix: str) -> Path:
    line = file.read_text(encoding="utf-8", errors="strict").strip().partition("\n")[0]
    if not line.startswith(prefix):
        raise _Refused("a repository pointer file cannot be read")
    target = Path(line[len(prefix) :].strip())
    return target if target.is_absolute() else file.parent / target


def _git_dir_at(path: Path) -> Path | None:
    """The git dir of the repository rooted exactly at ``path``."""
    dot = path / ".git"
    if dot.is_dir():
        return dot
    if dot.is_file():
        return _pointed_to(dot, "gitdir:")
    return path if _is_bare(path) else None


def _with_common(git_dir: Path) -> list[Path]:
    common = git_dir / "commondir"
    return [git_dir, _pointed_to(common, "")] if common.is_file() else [git_dir]


def _discover(start: Path, named: str | None) -> tuple[Path | None, list[Path]]:
    """(worktree root, git dirs to judge) for git run at ``start``.

    Git walks past a candidate that is not a repository. Rather than repeat its
    whole test, every candidate is judged and the walk stops only at one that is
    certainly a repository.
    """
    if named is not None:
        return start, _with_common(start / named)
    candidates: list[Path] = []
    for path in (start, *start.parents):
        git_dir = _git_dir_at(path)
        if git_dir is None:
            continue
        dirs = _with_common(git_dir)
        candidates += dirs
        if _certainly_a_repository(git_dir, dirs[-1]):
            return (None if git_dir == path else path), candidates
    return None, candidates


def _certainly_a_repository(git_dir: Path, common: Path) -> bool:
    head = git_dir / "HEAD"
    if not head.is_file() or head.stat().st_size > _MAX_BYTES:
        return False
    text = head.read_text(encoding="utf-8", errors="replace").strip()
    return bool(_HEAD.fullmatch(text)) and (common / "objects").is_dir() and (
        common / "refs"
    ).is_dir()


def _nested_git_dirs(root: Path) -> list[Path]:
    """Git dirs of every repository below ``root``'s own."""
    found: list[Path] = []
    seen = 0

    def unreadable(error: OSError) -> None:
        raise error

    for current, dirs, files in os.walk(root, onerror=unreadable):
        seen += 1
        if seen > _MAX_DIRS:
            raise _Refused("the checkout is too large to look for nested repositories")
        here = Path(current)
        dot = [name for name in (*dirs, *files) if name.lower() == ".git"]
        if here != root and dot:
            git_dir = _git_dir_at(here)
            if git_dir is None or root not in git_dir.resolve().parents:
                raise _Refused("a nested repository points outside the checkout")
            found.extend(_with_common(git_dir))
        dirs[:] = [name for name in dirs if name not in dot]
    return found


def _config_files(git_dir: Path):
    yield git_dir / "config"
    yield git_dir / "config.worktree"

    def unreadable(error: OSError) -> None:
        if not isinstance(error, FileNotFoundError):
            raise error

    for nested in ("modules", "worktrees"):
        for current, _dirs, files in os.walk(git_dir / nested, onerror=unreadable):
            for name in files:
                if name in ("config", "config.worktree"):
                    yield Path(current) / name


def _inside(root: Path | None, git_dir: Path, value: str) -> bool:
    if root is None:
        return False
    target = (git_dir / value).resolve()
    return target == root or root in target.parents


def _benign(section: str, subsection: str | None, var: str, value: str) -> bool:
    plain = value.strip().lower()
    if section in _PRESENTATION:
        return True
    if subsection is None:
        if (section, var) in _ONLY_BOOLEAN:
            return plain in _BOOLEAN
        if (section, var) in _ONLY_FALSE:
            return plain in _FALSE
        return var in _PLAIN.get(section, frozenset())
    if var not in _NAMED.get(section, frozenset()):
        return False
    if var in ("url", "pushurl"):
        return not (value.startswith("-") or _REMOTE_HELPER.match(value.strip()))
    return True


#: Variables whose value is a path, a program or a URL, so that two readings of
#: its inner whitespace can name two different things.
_REACH_VARS = frozenset({"url", "pushurl", "worktree"})


def _disputed(verbatim: list, collapsed: list) -> list:
    """Entries whose meaning depends on the git release's reading of whitespace.

    Older git turns each inner gap character into one space, newer git keeps the
    gap. A value that names a path, program or URL must mean the same under both,
    or the gate and the git that runs could disagree on where it points."""
    if len(verbatim) != len(collapsed):
        # The two parses disagree on structure, in either direction: trust neither.
        raise _Refused("repository configuration is read differently by different git releases")
    out = []
    for first, second in zip(verbatim, collapsed, strict=True):
        if first[:3] != second[:3]:
            raise _Refused("repository configuration is read differently by different git releases")
        if first[3] != second[3] and first[2] in _REACH_VARS:
            out.append(first)
    return out


def _judge(git_dirs: list[Path], root: Path | None) -> None:
    for git_dir in git_dirs:
        for file in _config_files(git_dir):
            if not os.path.lexists(file):
                continue
            if not file.is_file() or file.stat().st_size > _MAX_BYTES:
                raise _Refused("a repository configuration file cannot be read")
            text = file.read_text(encoding="utf-8", errors="strict")
            entries = list(parse_config(text, collapse_whitespace=False))
            for section, subsection, var, _ in _disputed(
                entries, list(parse_config(text, collapse_whitespace=True))
            ):
                shown = f"{section}.*.{var}" if subsection is not None else f"{section}.{var}"
                raise _Refused(
                    f"repository configuration sets {shown} to a value that git releases "
                    "read differently"
                )
            for section, subsection, var, value in entries:
                if (section, subsection, var) == ("core", None, "worktree"):
                    # A submodule's own configuration points back at its tree.
                    if _inside(root, file.parent, value):
                        continue
                elif _benign(section, subsection, var, value):
                    continue
                shown = f"{section}.*.{var}" if subsection is not None else f"{section}.{var}"
                raise _Refused(
                    f"repository configuration sets {shown}, which is not known to be inert"
                )


def checkout_refusal(argv: Sequence[str], cwd: str | os.PathLike[str] | None) -> str:
    """'' when git may run as ``argv`` in ``cwd``, else why it may not. Names
    keys and options, never values."""
    args = [str(a) for a in argv[1:]]
    refusal = _option_refusal(args)
    if refusal:
        return refusal
    globals_, verb, rest = _split_globals(args)
    if verb is None or (verb == "config" and _CONFIG_READS & set(rest)):
        return ""
    start = Path(cwd) if cwd else Path.cwd()
    named: str | None = None
    for index, option in enumerate(globals_):
        following = globals_[index + 1] if index + 1 < len(globals_) else ""
        if option == "-C":
            start = start / following
        elif option == "--git-dir":
            named = following
        elif option.startswith("--git-dir="):
            named = option.partition("=")[2]
    try:
        start = start.resolve()
        if verb not in _NO_CHECKOUT_VERBS:
            root, git_dirs = _discover(start, named)
            if root is not None and verb not in _NO_NESTED_VERBS:
                git_dirs = git_dirs + _nested_git_dirs(root)
            _judge(git_dirs, root)
        if verb in _TRANSPORT_VERBS:
            for operand in rest:
                if operand.startswith("-"):
                    continue
                path = start / operand.removeprefix("file://")
                if not os.path.isdir(path):  # a name, a refspec or a URL
                    continue
                path = path.resolve()
                git_dir = _git_dir_at(path)
                if git_dir is not None:
                    _judge(_with_common(git_dir), None if git_dir == path else path)
    except _Refused as exc:
        return str(exc)
    except (OSError, ValueError):
        return "a repository configuration file cannot be read"
    return ""


def verb_refusal(verb_args: Sequence[str], cwd: str | os.PathLike[str] | None) -> str:
    """``checkout_refusal`` for a verb that has NOT been built into a command line: the
    program slot is not read, so the caller builds no program argv at all. '' when git
    could be started for ``verb_args`` in ``cwd``, else why not. Nothing is started."""
    return checkout_refusal(["", *verb_args], cwd)


def pinned_env(env: Mapping[str, str], argv: Sequence[str]) -> dict[str, str]:
    """``env`` with the gate's command-scope git pins appended where absent."""
    out = dict(env)
    _globals, verb, rest = _split_globals([str(a) for a in argv[1:]])
    if verb is None or (verb == "config" and _CONFIG_READS & set(rest)):
        return out
    count = int(out.get("GIT_CONFIG_COUNT", "0") or 0)
    present = {out.get(f"GIT_CONFIG_KEY_{i}", "").lower() for i in range(count)}
    for key, value in _PINNED:
        if key.lower() in present:
            continue
        out[f"GIT_CONFIG_KEY_{count}"] = key
        out[f"GIT_CONFIG_VALUE_{count}"] = value if value is not None else _null_hooks_path()
        count += 1
    out["GIT_CONFIG_COUNT"] = str(count)
    return out
