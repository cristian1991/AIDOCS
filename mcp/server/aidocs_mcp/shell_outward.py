"""Outward-action detector for the bash policy (operator 2026-11-14).

An OUTWARD command is one whose effect leaves this machine: a remote shell
or copy, a network send (an upload or a non-GET method), a git publish, a
registry publish, a deploy. ``bash_policy`` asks the operator for every such
segment, one shot, whatever ``bash.default`` says, so flipping the default to
``allow`` can never let one run silently.

Static: no network, no policy reads, no file CONTENT read. The one I/O is
an existence probe for curl / wget default config files (below), routed
through the injectable ``_probe_*`` functions. Segments come from the
bash policy's own splitter (``normalize_command_segments``) and tokens from
its own tokenizer (``_segment_tokens``); wrappers (``env``, ``timeout``,
``xargs``, ``sudo`` ...) are peeled by the shared ``shell_wrapper_peel``
grammar. A shell ``-c`` body is graded by recursing through that same
splitter; inline code for another language (python -c, node -e, pwsh
-Command ...) is graded by its string literals as shell commands plus a
short list of native network-send APIs.

Read-only network use (a GET download, git fetch / pull / clone, ``ssh -V``)
is deliberately NOT outward. A body or upload makes a request a send whatever
its method says.

Indirection the line names but does not show -- ``curl -K/--config``,
``wget --config`` / ``-e``, a config-home variable (``CURL_HOME``,
``WGETRC`` ...) set for the command, ``git -c alias.*`` -- asks, because it
can supply a method, a body or a push.

The IMPLICIT default config is proven, not trusted. A plain curl / wget is a
read only when the line disables the default config (curl: ``-q`` /
``--disable`` as the FIRST argument; wget: ``--no-config`` or
``--config=/dev/null``) or no default config file exists on the evaluating
host (existence check of every documented location; a failed check counts as
"may exist"). Git cannot let an alias shadow a builtin, so only a NON-builtin
subcommand can be an alias. These three are UNPROVEN READS
(``UNPROVEN_READ_RULES``): weaker than a real outward hit (a real hit wins
when both apply), but graded like one by the policy -- whatever would
otherwise allow them turns into the ask, and a refusal stays a refusal.

The probe sees the server's environment and a filesystem snapshot, so an
EARLIER statement of the same command that changes the effective config --
assigns / exports / unsets a config variable, writes a config file, or
writes to a target that cannot be resolved (``config_tainting``) -- makes
curl / wget / git in later statements unproven (``changed_config_client``);
inside a loop every statement counts as later. The stable no-config forms
(curl ``-q`` first, wget ``--no-config`` / ``--config=/dev/null``) stay proof.
"""

from __future__ import annotations

import os
import re
import shutil
from collections.abc import Callable, Mapping
from urllib.parse import urlsplit

_MAX_DEPTH = 4
_REASON_MAX = 100

UNANALYSABLE_RULE = "outward.inline_unanalysable"
UNPROVEN_READ_RULES = frozenset(
    {"outward.curl_default_config", "outward.wget_default_config", "outward.git_unknown"},
)


# ── default-config existence probe (injectable for tests) ─────────────


def _probe_env() -> Mapping[str, str]:
    return os.environ


def _probe_exists(path: str) -> bool:
    return os.path.exists(path)


def _probe_which(name: str) -> str | None:
    return shutil.which(name)


def _probe_windows() -> bool:
    return os.name == "nt"


def _config_paths(tool: str) -> list[str]:
    """Every default config location ``tool`` documents, for this host/env."""
    env = _probe_env()
    win = _probe_windows()

    def under(base: str | None, *names: str) -> list[str]:
        return [base.rstrip("/\\") + "/" + n for n in names] if base else []

    paths: list[str] = []
    if tool == "curl":
        rc = (".curlrc", "_curlrc") if win else (".curlrc",)
        paths += under(env.get("CURL_HOME"), *rc)
        paths += under(env.get("XDG_CONFIG_HOME"), "curlrc")
        paths += under(env.get("HOME"), *rc)
        if win:
            paths += under(env.get("APPDATA"), *rc)
            paths += under(env.get("USERPROFILE"), *rc)
    else:
        paths += [env.get("SYSTEM_WGETRC") or "", env.get("WGETRC") or ""]
        rc = (".wgetrc", "_wgetrc") if win else (".wgetrc",)
        paths += under(env.get("HOME"), *rc)
        if win:
            paths += under(env.get("USERPROFILE"), *rc)
        else:
            paths += ["/etc/wgetrc", "/usr/local/etc/wgetrc"]
    exe = _probe_which(tool)
    if exe:
        exe_dir = exe.replace("\\", "/").rsplit("/", 1)[0]
        paths += under(exe_dir, "_curlrc", ".curlrc") if tool == "curl" else under(exe_dir, "wgetrc", ".wgetrc")
    return [p for p in paths if p]


def _default_config_present(tool: str) -> bool:
    """True when a default config file may exist (a failed probe counts)."""
    try:
        return any(_probe_exists(p) for p in _config_paths(tool))
    except Exception:  # noqa: BLE001 - unproven means "may exist"
        return True

Hit = tuple[str, str]  # (one-line reason, matched_rule)

_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_DEPLOY_SCRIPT_RE = re.compile(r"^(?:deploy|publish)[\w.-]*\.(?:sh|bash|ps1|py|js|mjs|ts)$")
_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "busybox"})
_PYTHONS = frozenset({"python", "python3", "py", "pythonw"})
_PWSH = frozenset({"pwsh", "powershell"})

_NATIVE_SEND_RE = re.compile(
    r"\b(?:requests|httpx|axios)\.(?:post|put|patch|delete)\b"
    r"|\burlopen\s*\([^)]*\bdata\s*="
    r"|\bmethod\s*[=:]\s*['\"]?(?:post|put|patch|delete)\b"
    r"|\b(?:smtplib|ftplib|paramiko|telnetlib)\b"
    r"|\bsocket\.create_connection\b|\.connect\s*\(\s*\("
    r"|\bnet\.(?:connect|createconnection)\s*\(|\bhttps?\.request\s*\("
    r"|\b(?:invoke-webrequest|invoke-restmethod|iwr|irm)\b[^;|]*-(?:method\s+(?:post|put|patch|delete)|body|infile)\b"
    r"|\b(?:enter-pssession|new-pssession|send-mailmessage)\b"
    r"|\binvoke-command\b[^;|]*-computername\b|\bpublish-(?:module|script|psresource)\b",
    re.IGNORECASE,
)
_UNANALYSABLE_RE = re.compile(
    # A METHOD `.exec(` / `.compile(` (child_process.exec with a literal the
    # literal scan grades, re.compile) is analysable; bare exec/compile and
    # eval / __import__ / Function(...) run code built at run time.
    r"(?<!\.)\b(?:exec|compile)\s*\(|\b(?:eval|__import__|Function)\s*\(|base64|\bb64decode\b|fromcharcode"
    r"|\batob\s*\(|frombase64string|\biex\b|invoke-expression|\bimportlib\b",
    re.IGNORECASE,
)
# Environment variables that relocate an HTTP client's config file.
_CONFIG_ENV: dict[str, tuple[str, ...]] = {
    "curl": ("CURL_HOME", "XDG_CONFIG_HOME", "HOME"),
    "wget": ("WGETRC", "SYSTEM_WGETRC", "HOME"),
    "git": ("HOME", "XDG_CONFIG_HOME", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
            "GIT_CONFIG", "GIT_CONFIG_COUNT", "GIT_DIR"),
}
_LITERAL_RE = re.compile(r"""(['"])((?:\\.|(?!\1).)*)\1""", re.DOTALL)
_BRACKET_RE = re.compile(r"\[([^\[\]]*)\]")


def _short(reason: str) -> str:
    reason = " ".join(reason.split())
    return reason if len(reason) <= _REASON_MAX else reason[: _REASON_MAX - 3] + "..."


def _base(token: str) -> str:
    t = token.strip().strip("\"'").replace("\\", "/").rsplit("/", 1)[-1].lower()
    return t[:-4] if t.endswith(".exe") else t


def _options(
    args: list[str], value_short: str = "", value_long: frozenset[str] = frozenset()
) -> tuple[list[str], set[str], dict[str, str]]:
    """``(positionals, flags, values)`` for a getopt-style argv.

    ``flags`` holds every short option letter and long option name seen;
    ``values`` maps an option that took a value to that value."""
    positionals: list[str] = []
    flags: set[str] = set()
    values: dict[str, str] = {}
    i = 0
    while i < len(args):
        tok = args[i]
        i += 1
        if tok == "--":
            positionals.extend(args[i:])
            break
        if tok.startswith("--"):
            name, eq, val = tok.partition("=")
            flags.add(name)
            if eq:
                values[name] = val
            elif name in value_long and i < len(args):
                values[name] = args[i]
                i += 1
            continue
        if tok.startswith("-") and len(tok) > 1:
            for k, ch in enumerate(tok[1:], 2):
                flags.add(ch)
                if ch in value_short:
                    if k < len(tok):
                        values[ch] = tok[k:]
                    elif i < len(args):
                        values[ch] = args[i]
                        i += 1
                    break
            continue
        positionals.append(tok)
    return positionals, flags, values


def _remote_host(arg: str) -> str | None:
    """The host of a remote copy operand (``user@host:path``, ``scheme://``)."""
    if re.match(r"^[A-Za-z]:(?:[\\/]|$)", arg):
        return None  # a Windows drive path
    m = re.match(r"^(?:scp|sftp|rsync|ssh)://(?:([^@/]+)@)?([^/:]+)", arg, re.IGNORECASE)
    if m:
        return f"{m.group(1)}@{m.group(2)}" if m.group(1) else m.group(2)
    m = re.match(r"^((?:[^@/\s:]+@)?[A-Za-z0-9_.\-\[\]]+)::?", arg)
    return m.group(1) if m else None


def _url_host(url: str | None) -> str:
    if not url:
        return ""
    try:
        host = urlsplit(url if "://" in url else "http://" + url).hostname
    except ValueError:
        host = None
    return host or url


def _hit(text: str, rule: str) -> Hit:
    return _short(f"outward: {text}"), f"outward.{rule}"


# ── per-program classifiers: (base, args, depth) -> Hit | None ─────────


def _ssh(b: str, args: list[str], _d: int) -> Hit | None:
    pos, flags, _values = _options(args, "bcDEeFIiJLlmOopQRSWw")
    if flags & {"V", "G", "Q"} or not pos:
        return None
    return _hit(f"ssh to {pos[0]}", "ssh")


_RSYNC_VALUE_LONG = frozenset(
    {"--exclude", "--include", "--filter", "--rsh", "--rsync-path", "--exclude-from",
     "--include-from", "--files-from", "--temp-dir", "--log-file", "--password-file",
     "--chmod", "--chown", "--compare-dest", "--link-dest", "--copy-dest",
     "--backup-dir", "--suffix", "--port", "--timeout", "--bwlimit", "--partial-dir"},
)


def _copy(b: str, args: list[str], _d: int) -> Hit | None:
    value_short = {"scp": "cFiJloPSXD", "rsync": "efTBM"}.get(b, "")
    pos, _flags, _values = _options(args, value_short, _RSYNC_VALUE_LONG)
    remotes = [(idx, _remote_host(p)) for idx, p in enumerate(pos)]
    remotes = [(idx, host) for idx, host in remotes if host]
    if not remotes:
        return None
    idx, host = remotes[-1]
    direction = "to" if idx == len(pos) - 1 else "from"
    return _hit(f"{b} {direction} {host}", b)


def _sftp(b: str, args: list[str], _d: int) -> Hit | None:
    pos, _flags, _values = _options(args, "BbcDFiJloPRSs")
    if not pos:
        return None
    return _hit(f"sftp to {_remote_host(pos[0]) or pos[0]}", "sftp")


def _telnet(b: str, args: list[str], _d: int) -> Hit | None:
    pos, _flags, _values = _options(args, "blenkSX")
    return _hit(f"telnet to {pos[0]}", "telnet") if pos else None


def _netcat(b: str, args: list[str], _d: int) -> Hit | None:
    pos, flags, _values = _options(
        args, "bceiImMOpPqsTVwxX", frozenset({"--sh-exec", "--exec", "--proxy", "--source"}),
    )
    if flags & {"l", "--listen"} or not pos:
        return None
    return _hit(f"{b} to {pos[0]}", "netcat")


def _socat(b: str, args: list[str], _d: int) -> Hit | None:
    for arg in args:
        m = re.match(
            r"^(tcp[46]?|udp[46]?|openssl|ssl|sctp|socks4a?|socks5|proxy|udp-sendto|udp-datagram)"
            r"(?:-connect)?:([^:,]+)",
            arg,
            re.IGNORECASE,
        )
        if m:
            return _hit(f"socat to {m.group(2)}", "socat")
    return None


_CURL_VALUE_SHORT = "AbcCdDeEFHKmoPQrtTuUwxXyYz"
_CURL_VALUE_LONG = frozenset(
    {"--request", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode",
     "--json", "--form", "--form-string", "--upload-file", "--output", "--header", "--user",
     "--url", "--proxy", "--user-agent", "--referer", "--cookie", "--cookie-jar", "--config",
     "--max-time", "--connect-timeout", "--write-out", "--retry", "--range", "--cacert",
     "--cert", "--key", "--resolve", "--dump-header", "--oauth2-bearer"},
)


def _send_hit(b: str, method: str, body: bool, default_verb: str, host: str) -> Hit | None:
    """The outward hit for an HTTP client, or None for a proven read.

    A body / upload makes a request a SEND whatever the method says
    (`curl -X GET -d x` still carries data out), so the body is checked
    regardless of the method; only a read method with no body is a read."""
    to = f" to {host}" if host else ""
    if method and method not in _READ_METHODS:
        return _hit(f"{b} {method}{to}", b)
    if method:
        return _hit(f"{b} {method} with body{to}", b) if body else None
    return _hit(f"{b} {default_verb}{to}", b) if body else None


def _curl(b: str, args: list[str], _d: int) -> Hit | None:
    pos, flags, values = _options(args, _CURL_VALUE_SHORT, _CURL_VALUE_LONG)
    # A config file can supply the method, a body or an upload: unproven
    # indirection asks. (The implicit ~/.curlrc is a documented residual.)
    if flags & {"K", "--config"}:
        return _hit(f"curl with config file {values.get('K') or values.get('--config') or '?'}",
                    "curl_config")
    method = (values.get("X") or values.get("--request") or "").upper()
    upload = "T" in flags or "--upload-file" in flags
    form = bool(flags & {"F", "--form", "--form-string", "--json"})
    data = "d" in flags or any(f.startswith("--data") for f in flags)
    get = bool(flags & {"G", "--get"})  # -G turns -d data into a query string
    body = upload or form or (data and not get)
    host = _url_host(values.get("--url") or (pos[0] if pos else None))
    hit = _send_hit(b, method, body, "PUT" if upload else "POST", host)
    if hit is not None or args[:1] in (["-q"], ["--disable"]):
        return hit  # -q / --disable FIRST: curl skips its default config
    if _default_config_present("curl"):
        return _hit("curl with default config present", "curl_default_config")
    return None


def _wget(b: str, args: list[str], _d: int) -> Hit | None:
    pos, flags, values = _options(
        args, "aABeiIlOoPQRtTUwXD",
        frozenset({"--post-data", "--post-file", "--method", "--body-data", "--body-file",
                   "--output-document", "--header", "--user-agent", "--config", "--execute"}),
    )
    # --config / -e (a wgetrc command) can supply post_data, method ...:
    # unproven indirection asks. (The implicit ~/.wgetrc is a residual.)
    config = values.get("--config")
    no_config = "--no-config" in flags or (config or "").lower() in ("/dev/null", "nul")
    if "--config" in flags and not no_config:
        return _hit(f"wget with config file {config or '?'}", "wget_config")
    if flags & {"e", "--execute"}:
        return _hit(f"wget -e {values.get('e') or values.get('--execute') or '?'}", "wget_config")
    method = values.get("--method", "").upper()
    body = bool(flags & {"--post-data", "--post-file", "--body-data", "--body-file"})
    hit = _send_hit(b, method, body, "POST", _url_host(pos[0] if pos else None))
    if hit is not None or no_config:
        return hit
    if _default_config_present("wget"):
        return _hit("wget with default config present", "wget_default_config")
    return None


_HTTPIE_METHOD_RE = re.compile(r"^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$", re.IGNORECASE)
_HTTPIE_DATA_RE = re.compile(r"^[^=:@\s]+(?::=@|=@|:=|=|@)")


def _httpie(b: str, args: list[str], _d: int) -> Hit | None:
    pos, _flags, _values = _options(
        args, "aAops", frozenset({"--auth", "--auth-type", "--output", "--session", "--print",
                                  "--pretty", "--style", "--proxy", "--timeout", "--cert"}),
    )
    method = ""
    if pos and _HTTPIE_METHOD_RE.match(pos[0]):
        method = pos.pop(0).upper()
    url = pos.pop(0) if pos else None
    has_data = any(_HTTPIE_DATA_RE.match(item) and "==" not in item for item in pos)
    if method:
        if method in _READ_METHODS:
            return None
    elif has_data:
        method = "POST"
    else:
        return None
    return _hit(f"{b} {method} to {_url_host(url)}", "httpie")


def _git(b: str, args: list[str], _d: int) -> Hit | None:
    from .host_destructive_floor import _GIT_GLOBAL_VALUE_OPTS

    i = 0
    while i < len(args):
        if args[i] in _GIT_GLOBAL_VALUE_OPTS:
            value = args[i + 1] if i + 1 < len(args) else ""
            # An alias defined on the command line can expand to push:
            # unproven indirection asks. (A config-file alias is caught by
            # the non-builtin rule below.)
            if args[i] in ("-c", "--config-env") and value.lower().startswith("alias."):
                return _hit(f"git alias via -c {value}", "git_alias")
            i += 2
        elif args[i].startswith("-"):
            i += 1
        else:
            break
    if i >= len(args):
        return None
    sub, rest = args[i].lower(), args[i + 1 :]
    if sub == "push":
        if "--dry-run" in rest or any(re.fullmatch(r"-[a-z]*n[a-z]*", r) for r in rest):
            return None
        return _hit(" ".join(["git push", *rest]), "git_push")
    if sub == "remote" and rest[:1] and rest[0].lower() in ("add", "set-url"):
        return _hit(" ".join(["git remote", *rest]), "git_remote")
    if sub == "send-email":
        return _hit("git send-email", "git_send_email")
    # Git never lets an alias shadow a builtin, so only a NON-builtin
    # subcommand (case-sensitive, as git is) can be an alias -- or an
    # external git-<name> program. Neither is proven (UNPROVEN_READ_RULES):
    # whatever would otherwise allow it turns into the ask.
    if args[i] not in _GIT_BUILTINS:
        return _hit("git alias or unknown subcommand", "git_unknown")
    return None


# Pinned list of git builtin commands (git help -a: main porcelain,
# ancillary, interrogators, interaction, low-level, helpers).
_GIT_BUILTINS = frozenset(
    """
    add am annotate apply archive bisect blame branch bugreport bundle cat-file
    check-attr check-ignore check-mailmap check-ref-format checkout
    checkout-index cherry cherry-pick citool clean clone column commit
    commit-graph commit-tree config count-objects credential
    credential-cache credential-store describe diagnose diff diff-files
    diff-index diff-tree difftool fast-export fast-import fetch fetch-pack
    filter-branch fmt-merge-msg for-each-ref for-each-repo format-patch fsck
    gc get-tar-commit-id grep gui hash-object help hook index-pack init
    instaweb interpret-trailers log ls-files ls-remote ls-tree mailinfo
    mailsplit maintenance merge merge-base merge-file merge-index
    merge-one-file merge-tree mergetool mktag mktree multi-pack-index mv
    name-rev notes pack-objects pack-redundant pack-refs patch-id prune
    prune-packed pull push range-diff read-tree rebase reflog remote repack
    replace request-pull rerere reset restore rev-list rev-parse revert rm
    scalar send-email send-pack shortlog show show-branch show-index show-ref
    sparse-checkout stage stash status stripspace submodule switch
    symbolic-ref tag unpack-file unpack-objects update-index update-ref
    update-server-info var verify-commit verify-pack verify-tag version
    whatchanged worktree write-tree
    """.split(),
)


_PUBLISH_SUBS: dict[str, frozenset[str]] = {
    "npm": frozenset({"publish", "unpublish", "deprecate"}),
    "pnpm": frozenset({"publish"}),
    "yarn": frozenset({"publish", "npm"}),
    "bun": frozenset({"publish"}),
    "cargo": frozenset({"publish", "yank"}),
    "twine": frozenset({"upload"}),
    "uv": frozenset({"publish"}),
    "poetry": frozenset({"publish"}),
    "flit": frozenset({"publish"}),
    "hatch": frozenset({"publish"}),
    "gem": frozenset({"push"}),
    "nuget": frozenset({"push"}),
    "helm": frozenset({"install", "upgrade", "uninstall", "rollback", "push"}),
    "terraform": frozenset({"apply", "destroy", "import"}),
    "tofu": frozenset({"apply", "destroy", "import"}),
    "pulumi": frozenset({"up", "update", "destroy"}),
}


def _publish(b: str, args: list[str], _d: int) -> Hit | None:
    if "--dry-run" in args:
        return None
    pos = [a for a in args if not a.startswith("-")]
    if not pos or pos[0].lower() not in _PUBLISH_SUBS[b]:
        return None
    sub = pos[0].lower()
    if b == "yarn" and sub == "npm":
        if pos[1:2] != ["publish"]:
            return None
        sub = "npm publish"
    rule = "deploy" if b in ("terraform", "tofu", "pulumi", "helm") else "publish"
    return _hit(f"{b} {sub}", rule)


_GH_OUTWARD: dict[str, frozenset[str]] = {
    "release": frozenset({"create", "upload", "delete", "edit"}),
    "pr": frozenset({"create", "merge", "close", "comment", "review", "edit"}),
    "issue": frozenset({"create", "close", "comment", "edit", "delete"}),
    "repo": frozenset({"create", "delete", "edit", "fork", "rename", "archive"}),
    "gist": frozenset({"create", "delete", "edit"}),
    "workflow": frozenset({"run"}),
    "secret": frozenset({"set", "delete"}),
    "variable": frozenset({"set", "delete"}),
}


def _gh(b: str, args: list[str], _d: int) -> Hit | None:
    pos, flags, values = _options(
        args, "XfFHRp", frozenset({"--method", "--field", "--raw-field", "--input", "--repo"}),
    )
    if not pos:
        return None
    obj = pos[0].lower()
    if obj == "api":
        method = (values.get("X") or values.get("--method") or "").upper()
        if method and method not in _READ_METHODS:
            return _hit(f"gh api {method}", "gh")
        if not method and flags & {"f", "F", "--field", "--raw-field", "--input"}:
            return _hit("gh api POST", "gh")
        return None
    verb = pos[1].lower() if len(pos) > 1 else ""
    if verb in _GH_OUTWARD.get(obj, frozenset()):
        return _hit(f"gh {obj} {verb}", "gh")
    return None


def _docker(b: str, args: list[str], _d: int) -> Hit | None:
    pos = [a for a in args if not a.startswith("-")]
    if [p.lower() for p in pos[:2]] == ["image", "push"]:
        pos = pos[1:]
    if pos[:1] and pos[0].lower() == "push":
        ref = pos[1] if len(pos) > 1 else ""
        return _hit(f"{b} push {ref}".rstrip(), "publish")
    if pos[:1] and pos[0].lower() in ("build", "buildx") and "--push" in args:
        return _hit(f"{b} build --push", "publish")
    return None


def _dotnet(b: str, args: list[str], _d: int) -> Hit | None:
    pos = [a.lower() for a in args if not a.startswith("-")]
    return _hit("dotnet nuget push", "publish") if pos[:2] == ["nuget", "push"] else None


_KUBECTL_SUBS = frozenset(
    {"apply", "delete", "create", "replace", "patch", "edit", "scale", "set", "drain", "label",
     "annotate", "taint", "expose", "cordon", "uncordon"},
)


def _kubectl(b: str, args: list[str], _d: int) -> Hit | None:
    pos, _flags, _values = _options(
        args, "nsf", frozenset({"--namespace", "--context", "--kubeconfig", "--server",
                                "--cluster", "--user", "--token", "--filename"}),
    )
    if not pos:
        return None
    sub = pos[0].lower()
    if sub in _KUBECTL_SUBS or (
        sub == "rollout" and len(pos) > 1 and pos[1].lower() in ("restart", "undo", "pause", "resume")
    ):
        return _hit(f"{b} {sub}", "deploy")
    return None


def _deploy_script(path: str) -> Hit | None:
    name = _base(path)
    return _hit(f"deploy script {name}", "deploy") if _DEPLOY_SCRIPT_RE.match(name) else None


def _first_positional(args: list[str], value_short: str = "") -> str | None:
    pos, _flags, _values = _options(args, value_short)
    return pos[0] if pos else None


def _python_payload(args: list[str]) -> tuple[str, object] | None:
    i = 0
    while i < len(args):
        tok = args[i]
        i += 1
        if tok in ("--", "-"):
            return None
        if not tok.startswith("-"):
            return "script", tok
        for k, ch in enumerate(tok[1:], 2):
            if ch in "cm":
                attached = tok[k:]
                val = attached or (args[i] if i < len(args) else "")
                if ch == "c":
                    return "code", val
                return "module", [val, *args[i + (0 if attached else 1) :]]
            if ch in "WX":
                i += 0 if tok[k:] else 1
                break
    return None


def _interpreter_payload(b: str, args: list[str]) -> tuple[str, object] | None:
    """What an interpreter invocation runs: ``(kind, payload)``.

    kinds: ``shell`` (a -c body), ``code`` (inline code of another
    language), ``encoded`` (pwsh -EncodedCommand), ``module`` (python -m
    argv), ``script`` (a script path)."""
    if b in _SHELLS:
        from .shell_wrapper_peel import shell_c_operand

        kind, _sel, body = shell_c_operand(args, bash=(b == "bash"))
        if kind == "body":
            return "shell", args[body]
        if kind == "none":
            script = _first_positional(args, "o")
            return ("script", script) if script else None
        return None
    if b in ("source", "."):
        return ("script", args[0]) if args else None
    if b in _PYTHONS:
        return _python_payload(args)
    if b in ("node", "deno", "bun", "perl", "ruby"):
        for i, tok in enumerate(args):
            if tok in ("-e", "--eval", "-p", "--print", "-E") or (b == "deno" and tok == "eval"):
                return ("code", args[i + 1]) if i + 1 < len(args) else None
            if not tok.startswith("-"):
                return "script", tok
        return None
    if b in _PWSH:
        for i, tok in enumerate(args):
            low = tok.lower().rstrip(":")
            if low in ("-encodedcommand", "-enc", "-e", "-ec", "-en", "-encoded"):
                return "encoded", ""
            if low == "-c" or (len(low) >= 4 and "-command".startswith(low)):
                return "code", " ".join(args[i + 1 :])
            if len(low) >= 3 and "-file".startswith(low):
                return ("script", args[i + 1]) if i + 1 < len(args) else None
        return None
    return None


def _scan_inline_code(b: str, code: str, depth: int) -> Hit | None:
    """Shell commands carried by inline code of another language."""
    candidates: list[str] = [code] if b in _PWSH else []
    candidates += [m.group(2) for m in _LITERAL_RE.finditer(code)]
    for group in _BRACKET_RE.finditer(code):
        words = [m.group(2) for m in _LITERAL_RE.finditer(group.group(1))]
        if len(words) > 1:
            candidates.append(" ".join(words))
    hits = [classify_outward_command(text, depth + 1) for text in candidates]
    if _NATIVE_SEND_RE.search(code):
        hits.append(_hit(f"{b} inline network send", "inline_network"))
    return _strongest(hits)


def _interpreter(b: str, args: list[str], depth: int) -> Hit | None:
    payload = _interpreter_payload(b, args)
    if payload is None:
        return None
    kind, value = payload
    if kind == "shell":
        return classify_outward_command(str(value), depth + 1)
    if kind == "code":
        return _scan_inline_code(b, str(value), depth)
    if kind == "module" and isinstance(value, list) and value and value[0]:
        return _classify_argv(value, depth + 1)
    if kind == "script":
        return _deploy_script(str(value))
    return None


def _eval(b: str, args: list[str], depth: int) -> Hit | None:
    return classify_outward_command(" ".join(args), depth + 1) if args else None


#: Windows tools that query or act on ANOTHER machine with `/S host` (often
#: with /U /P credentials). Fewer asks, change 4: the local forms of several
#: are factory-allowed read-only tools, so the remote form must ask here.
_WIN_REMOTE_S_TOOLS = frozenset(
    {"tasklist", "taskkill", "systeminfo", "getmac", "schtasks", "openfiles", "driverquery"},
)


def _windows_remote(b: str, args: list[str], _d: int) -> Hit | None:
    for arg in args:
        low = arg.lower()
        if b == "wmic":
            if low.lstrip("/-").startswith("node:"):
                return _hit(f"{b} /node: remote query", "windows_remote")
        elif b in ("reg", "sc"):
            if low.startswith(("\\\\", "//")):
                return _hit(f"{b} remote host", "windows_remote")
        elif arg[:1] in ("/", "-") and low.lstrip("/-") == "s":
            return _hit(f"{b} /S remote query", "windows_remote")
    return None


def _bun(b: str, args: list[str], depth: int) -> Hit | None:
    # bun is both a publisher and an interpreter: `bun publish` / `bun -e CODE`.
    return _publish(b, args, depth) or _interpreter(b, args, depth)


_HANDLERS: dict[str, Callable[[str, list[str], int], Hit | None]] = {
    "ssh": _ssh,
    "scp": _copy,
    "rsync": _copy,
    "sftp": _sftp,
    "telnet": _telnet,
    "nc": _netcat,
    "ncat": _netcat,
    "netcat": _netcat,
    "socat": _socat,
    "curl": _curl,
    "wget": _wget,
    "http": _httpie,
    "https": _httpie,
    "xh": _httpie,
    "git": _git,
    "gh": _gh,
    "docker": _docker,
    "podman": _docker,
    "dotnet": _dotnet,
    "kubectl": _kubectl,
    "oc": _kubectl,
    "eval": _eval,
    **dict.fromkeys(_PUBLISH_SUBS, _publish),
    **dict.fromkeys(
        (*_SHELLS, *_PYTHONS, *_PWSH, "source", ".", "node", "deno", "perl", "ruby"),
        _interpreter,
    ),
    "bun": _bun,
    **dict.fromkeys((*_WIN_REMOTE_S_TOOLS, "wmic", "reg", "sc"), _windows_remote),
}


def _classify_argv(argv: list[str], depth: int) -> Hit | None:
    if depth > _MAX_DEPTH or not argv:
        return None
    b = _base(argv[0])
    handler = _HANDLERS.get(b)
    if handler is not None:
        return handler(b, argv[1:], depth)
    return _deploy_script(argv[0])


def _argv_variants(segment: str) -> list[list[str]]:
    from .bash_policy import _segment_tokens

    seg = segment.strip()
    # A subshell's closing `)` stays glued to the last word of its statement.
    if seg.count(")") > seg.count("("):
        seg = seg.rstrip(") \t")
    variants = [_segment_tokens(seg)]
    if "\\" in seg:  # an unquoted Windows path loses its backslashes to shlex
        variants.append(_segment_tokens(seg.replace("\\", "/")))
    out: list[list[str]] = []
    for toks in variants:
        while toks and _ENV_ASSIGN_RE.match(toks[0]):
            toks = toks[1:]
        if toks:
            out.append(toks)
    return out


def classify_outward(segment: str, depth: int = 0) -> Hit | None:
    """``(reason, matched_rule)`` when one shell SEGMENT acts outward."""
    if depth > _MAX_DEPTH:
        return None
    from .shell_wrapper_peel import peel_wrapper_candidates

    clients: set[str] = set()
    hits: list[Hit | None] = []
    for toks in _argv_variants(segment):
        # `command -v|-V NAME...` only LOOKS names up; it runs none of them.
        if toks[:1] == ["command"] and toks[1:2] in (["-v"], ["-V"]):
            continue
        for cand in peel_wrapper_candidates(toks):
            hits.append(_classify_argv(cand, depth))
            if cand:
                clients.add(_base(cand[0]))
    # A config-home variable set for this command points curl / wget at a
    # config file the line does not show: unproven indirection asks.
    for client in sorted(clients & set(_CONFIG_ENV)):
        for name in _CONFIG_ENV[client]:
            if re.search(rf"(?:^|\s){name}=", segment):
                hits.append(_hit(f"{client} config via {name}", f"{client}_config"))
    return _strongest(hits)


def _strongest(hits: list[Hit | None]) -> Hit | None:
    """The first unconditional hit; a default=allow-only hit only as fallback."""
    real = [h for h in hits if h is not None and h[1] not in UNPROVEN_READ_RULES]
    if real:
        return real[0]
    return next((h for h in hits if h is not None), None)


def classify_outward_command(command: str, depth: int = 0) -> Hit | None:
    """``classify_outward`` over every statement of a full command line."""
    if depth > _MAX_DEPTH or not command.strip():
        return None
    from .bash_policy import normalize_command_segments
    from .shell_data_windows import mask_data_windows

    segments, _loop, _iterable = normalize_command_segments(mask_data_windows(command))
    return _strongest([classify_outward(seg, depth) for seg in segments])


def inline_unanalysable(segment: str) -> str | None:
    """The interpreter whose inline code in ``segment`` cannot be analysed.

    Dynamic evaluation, decoding or an encoded PowerShell command hide what
    the code will run; the caller asks for it under ``bash.default=allow``."""
    for toks in _argv_variants(segment):
        b = _base(toks[0])
        if b in _SHELLS:
            continue
        payload = _interpreter_payload(b, toks[1:])
        if payload is None:
            continue
        kind, value = payload
        if kind == "encoded" or (kind == "code" and _UNANALYSABLE_RE.search(str(value))):
            return b
    return None


# ── config changed earlier in the chain ──────────────────────────────────────

_CONFIG_VARS = r"(?:HOME|CURL_HOME|XDG_CONFIG_HOME|WGETRC|SYSTEM_WGETRC|GIT_CONFIG\w*|GIT_DIR)"
_CONFIG_ASSIGN_RE = re.compile(rf"(?:^|[\s;(]){_CONFIG_VARS}=")
_CONFIG_UNSET_RE = re.compile(rf"\bunset\b[^;|&]*\b{_CONFIG_VARS}\b")
_CONFIG_FILE_RE = re.compile(r"curlrc|wgetrc|wget\.ini|gitconfig|\.git/config|git/config", re.IGNORECASE)
_REDIRECT_TARGET_RE = re.compile(r"(?:&>>?|\d*>>?\|?)\s*(?!&)([^\s;&|<>]+)")
_UNRESOLVED_RE = re.compile(r"[$`*?\[]")
_WRITERS = frozenset(
    {"cp", "mv", "install", "ln", "tee", "touch", "dd", "truncate", "sed", "rsync"},
)
_GIT_CONFIG_READS = frozenset(
    {"--get", "--get-all", "--get-regexp", "--list", "-l", "--show-origin", "get", "list"},
)


def config_tainting(segment: str) -> bool:
    """True when ``segment`` may change curl / wget / git config for LATER
    statements: a config variable assigned / exported / unset, a config file
    named anywhere (written by a redirect, cp, an inline interpreter ...), a
    write to a target that cannot be resolved, or a `git config` write."""
    if _CONFIG_ASSIGN_RE.search(segment) or _CONFIG_UNSET_RE.search(segment):
        return True
    if _CONFIG_FILE_RE.search(segment):
        return True
    if any(_UNRESOLVED_RE.search(t) for t in _REDIRECT_TARGET_RE.findall(segment)):
        return True
    for toks in _argv_variants(segment):
        b = _base(toks[0])
        if b in _WRITERS and any(_UNRESOLVED_RE.search(t) for t in toks[1:]):
            return True
        if b == "git" and "config" in toks[1:]:
            rest = toks[toks.index("config") + 1 :]
            if not any(r in _GIT_CONFIG_READS for r in rest):
                return True
    return False


def changed_config_client(segment: str) -> Hit | None:
    """The hit for curl / wget / git run after an earlier config change.

    The stable no-config forms stay proof: curl `-q` / `--disable` as the
    FIRST argument, wget `--no-config` / `--config=/dev/null`."""
    from .shell_wrapper_peel import peel_wrapper_candidates

    for toks in _argv_variants(segment):
        for cand in peel_wrapper_candidates(toks):
            b, args = (_base(cand[0]), cand[1:]) if cand else ("", [])
            if b == "curl" and args[:1] not in (["-q"], ["--disable"]):
                return _hit("curl after config change in chain", "config_changed")
            if b == "wget":
                _pos, flags, values = _options(args, "", frozenset({"--config"}))
                null = (values.get("--config") or "").lower() in ("/dev/null", "nul")
                if "--no-config" not in flags and not null:
                    return _hit("wget after config change in chain", "config_changed")
            if b == "git":
                return _hit("git after config change in chain", "config_changed")
    return None
