"""Canonical intent registry — §IX compliance substrate.

Per aidocs-doctrine §IX:
  *"NLP intent detectors MUST match semantic shape via lemma sets +
   token patterns + proximity rules — NEVER literal strings. The
   operator phrases the same intent in any language they speak; the
   canonical-intent layer normalizes."*

Today (pre-Phoenix migration) the protect/unprotect/override detectors
in `claude_hook.py` use LITERAL tuples of strings (e.g. _PROTECT_VERBS).
That's the doctrine-vs-code gap this module closes.

Shape: each intent is an `IntentSpec` carrying lemma sets + multi-
language gate tokens + proximity rules + observational-prefix
suppressors. `match_intent(prompt, intent_name)` returns a
`MatchResult` carrying:
  - matched: bool
  - confidence: float (0.0..1.0; reserved for future tone-strengthener)
  - granted_paths: set[str]
  - evidence: dict (positions of matches for audit)

Existing literal-tuple detectors continue to run side-by-side until
parity is verified; the migration is additive, not destructive.

Phoenix, 2026-05-08.
"""

from __future__ import annotations

import re

from .destructive_taxonomy import SHELL_LOCKED_COMMAND_FAMILIES

# dataclasses + typing.Iterable imports dropped 2026-05-13 with the
# DNT detector rip (IntentSpec/MatchResult/_extract_paths_near gone).


# ── DNT-specific detector machinery removed 2026-05-13 ──
# IntentSpec, MatchResult, INTENT_REGISTRY (4 specs), match_intent,
# _find_verb_anchors, _find_gate_anchors, _pair_within,
# _extract_paths_near, _PATH_TOKEN_RE, _GATE_TOKENS_DNT,
# _OBSERVATIONAL_EN, lemma_of, _stem, _LEMMA_SUFFIXES,
# detect_protect_grants_v2, detect_unprotect_grants_v2 — all
# deleted. Production DNT signal flows through
# aidocs_nlp.consumers.dnt_detector. The legacy primitives below
# (LEGACY_*, legacy_match_verb_gate_pairs, legacy_extract_paths_near)
# stay alive because detect_protected_edit_overrides_v2 (the
# protected-edit-override grant axis) still uses them — overrides
# include multi-word phrases like "go ahead and" that don't fit
# the spaCy lemma model and the volume there is low enough that
# moving them to the NLP layer is deferred until the dashboard
# Languages page ships.

# ── Shared legacy primitives (moved from claude_hook 2026-05-08) ──
#
# These tuples + helpers were Claude-Code-specific by accident — they
# lived in claude_hook.py because that's where the first grant
# detector landed. Codex / OpenCode CLI couldn't reach them. Per
# aidocs-doctrine §IX (intent detection is multi-language by
# construction), they belong in the canonical-intent registry as
# shared host-agnostic primitives. The literal-tuple legacy path
# stays available alongside the lemma-aware canonical path; once
# parity holds for one release, the legacy retires.

LEGACY_OVERRIDE_VERBS: tuple[str, ...] = (
    "override",
    "bypass",
    "pass",
    "skip",
    "allow",
    "permit",
    "let",
    "go ahead and",
    "you can",
    "you may",
    "ok to",
    "it's ok to",
    "it is ok to",
    "feel free to",
)
LEGACY_GATE_TOKENS: tuple[str, ...] = (
    "do not touch",
    "do-not-touch",
    "do_not_touch",
    "don't touch",
    "dont touch",
    "the touch gate",
    "the protection",
    "the no-touch",
    "the no touch",
)
LEGACY_OBSERVATIONAL_PREFIXES: tuple[str, ...] = (
    "usually ",
    "typically ",
    "normally ",
    "sometimes ",
    "often ",
    "would ",
    "used to ",
    "tend to ",
)
LEGACY_PROTECT_GRANT_PROXIMITY = 80
LEGACY_PROTECT_PATH_PROXIMITY = 200
LEGACY_PATH_TOKEN_RE_STR = r"\b([A-Za-z_\.][\w\-]*(?:[/\\][\w\-]+)*\.[A-Za-z0-9]+)\b"


def legacy_match_verb_gate_pairs(
    text: str,
    verbs: tuple[str, ...],
    gate_tokens: tuple[str, ...],
    observational_prefixes: tuple[str, ...] = LEGACY_OBSERVATIONAL_PREFIXES,
    proximity: int = LEGACY_PROTECT_GRANT_PROXIMITY,
) -> list[tuple[int, int]]:
    """Legacy literal-tuple verb x gate matcher. Same algorithm
    claude_hook used pre-2026-05-08, lifted intact to this shared
    home so all hosts can reach it. Prefer match_intent() for new
    callers — it's lemma-aware and multi-language by construction.
    """
    pairs: list[tuple[int, int]] = []
    text_lower = text.lower()

    verb_positions: list[tuple[int, int]] = []
    for verb in verbs:
        start = 0
        while True:
            idx = text_lower.find(verb, start)
            if idx == -1:
                break
            preceding = text_lower[max(0, idx - 20) : idx]
            if any(preceding.endswith(p) for p in observational_prefixes):
                start = idx + 1
                continue
            verb_positions.append((idx, idx + len(verb)))
            start = idx + 1

    gate_positions: list[tuple[int, int]] = []
    for token in gate_tokens:
        start = 0
        while True:
            idx = text_lower.find(token, start)
            if idx == -1:
                break
            gate_positions.append((idx, idx + len(token)))
            start = idx + 1

    for v_start, v_end in verb_positions:
        for g_start, g_end in gate_positions:
            if abs(g_start - v_end) <= proximity or abs(v_start - g_end) <= proximity:
                pairs.append((v_end, g_end))
    return pairs


def legacy_extract_paths_near(
    text: str,
    anchors: list[tuple[int, int]],
    proximity: int = LEGACY_PROTECT_PATH_PROXIMITY,
) -> set[str]:
    """Legacy path extractor. Find path-like tokens within proximity
    chars of any anchor; comma-continuation chains extend the capture
    so user-written lists like "protect a.js, b.css, c.cshtml" grant
    every entry even when the tail of the list exceeds proximity.
    """
    pattern = re.compile(LEGACY_PATH_TOKEN_RE_STR)
    all_matches = list(pattern.finditer(text))
    accepted: set[int] = set()
    paths: set[str] = set()
    for idx, match in enumerate(all_matches):
        path_start = match.start()
        path_end = match.end()
        if any(
            min(abs(path_start - a_end), abs(path_end - a_start)) <= proximity
            for a_start, a_end in anchors
        ):
            accepted.add(idx)
            paths.add(match.group(1).replace("\\", "/"))
    if accepted:
        comma_gap = re.compile(r"^[\s,]*,[\s,]*$")
        changed = True
        while changed:
            changed = False
            for i in list(accepted):
                if i + 1 < len(all_matches) and (i + 1) not in accepted:
                    gap = text[all_matches[i].end() : all_matches[i + 1].start()]
                    if comma_gap.match(gap):
                        accepted.add(i + 1)
                        paths.add(
                            all_matches[i + 1].group(1).replace("\\", "/"),
                        )
                        changed = True
                if i - 1 >= 0 and (i - 1) not in accepted:
                    gap = text[all_matches[i - 1].end() : all_matches[i].start()]
                    if comma_gap.match(gap):
                        accepted.add(i - 1)
                        paths.add(
                            all_matches[i - 1].group(1).replace("\\", "/"),
                        )
                        changed = True
    return paths


def detect_protected_edit_overrides_v2(
    prompt: str,
    *,
    max_paths: int = 20,
) -> set[str]:
    """Override grants — multi-word + single-word verbs + gate token.
    Uses the legacy primitives (verb list has multi-word phrases like
    'go ahead and' that don't fit the lemma model). Returns granted
    paths or {'*'} for blanket overrides (no path named).

    ``max_paths`` caps how many specific paths a single prompt can
    grant — 20 by default, the historic ``_PROTECT_CAP`` value. Over
    cap: if the blanket marker ``"*"`` is among the extracted paths
    it wins (treated as a sentinel for "grant everything anyway");
    otherwise the result is truncated to the first ``max_paths``
    entries. Cap pushed inline 2026-05-27 — previously lived in the
    claude_hook wrapper that this function now replaces directly.
    """
    if not prompt or not prompt.strip():
        return set()
    pairs = legacy_match_verb_gate_pairs(
        prompt,
        LEGACY_OVERRIDE_VERBS,
        LEGACY_GATE_TOKENS,
    )
    if not pairs:
        return set()
    anchors: list[tuple[int, int]] = []
    for v_end, g_end in pairs:
        anchors.append((v_end - 1, v_end))
        anchors.append((g_end - 1, g_end))
    paths = legacy_extract_paths_near(prompt, anchors)
    if not paths:
        return {"*"}  # blanket override (no path named)
    if len(paths) > max_paths:
        if "*" in paths:
            return {"*"}
        paths = set(list(paths)[:max_paths])
    return paths


# ── Lane-exit grant detection ──────────────────────────────────────
# Phrase-only detection (no verb+token pairing). Multi-language
# surface forms; primary-intent guard blocks buried-text leakage.

LANE_EXIT_PHRASES: tuple[str, ...] = (
    "exit lane",
    "exit the lane",
    "leave lane",
    "leave the lane",
    "clear lane",
    "clear the lane",
    "clear lane scope",
    "drop lane",
    "drop the lane",
    "unstick lane",
    "unstick the lane",
    "salir del lane",
    "salir de la lane",
    "limpiar lane",
    "quitter la voie",
    "quitter le lane",
    "uscire dal lane",
    "ieși din lane",
    "iesi din lane",
)


def detect_lane_exit_v2(
    prompt: str,
    *,
    is_worker_caller: bool = False,
    primary_intent_head_chars: int = 120,
    primary_intent_max_total: int = 200,
) -> bool:
    """Phoenix 2026-05-08: moved from claude_hook (host-agnostic).
    Three guards: worker fence, autowake fence, primary-intent rule
    (phrase must appear in first head_chars or whole prompt
    <=max_total — buried text in long prompts can't leak).
    """
    if not prompt or not prompt.strip():
        return False
    if is_worker_caller:
        return False
    text = prompt.strip()
    if "<<autonomous-loop" in text.lower():
        return False
    if len(text) <= primary_intent_max_total:
        haystack = text.lower()
    else:
        haystack = text[:primary_intent_head_chars].lower()
    for phrase in LANE_EXIT_PHRASES:
        if re.search(rf"\b{re.escape(phrase)}\b", haystack):
            return True
    return False


# ── Sticky-grant markers ───────────────────────────────────────────
# Substring-match against lowercased prompt. Multi-language surface
# forms; presence upgrades per-turn user-intent grants to sticky.

STICKY_GRANT_MARKERS: tuple[str, ...] = (
    # English
    "sticky",
    "always allow",
    "always enable",
    "keep allowing",
    "keep allowed",
    "across turns",
    "persist the grant",
    "persistent grant",
    "persistent allow",
    "for the whole session",
    "for this whole session",
    # Spanish
    "permitir siempre",
    "siempre permitir",
    "para toda la sesión",
    "para toda la sesion",
    # French
    "toujours autoriser",
    "autoriser toujours",
    "pour toute la session",
    # Italian
    "sempre permetti",
    "sempre consenti",
    # Romanian
    "permite mereu",
    "mereu permite",
)


def detect_sticky_grant_flag_v2(prompt: str) -> bool:
    """True when prompt contains any sticky-grant marker.
    Phoenix 2026-05-08: moved from claude_hook (host-agnostic).
    """
    text = (prompt or "").strip().lower()
    if not text:
        return False
    return any(marker in text for marker in STICKY_GRANT_MARKERS)


STICKY_REVOKE_MARKERS: tuple[str, ...] = (
    "revoke sticky",
    "clear sticky",
    "drop sticky",
    "remove sticky",
    "stop sticky",
    "revoke all grants",
    "clear all grants",
    "revocar sticky",
    "limpiar sticky",
    "revoquer sticky",
    "revoca sticky",
    "revocă sticky",
    "revoca sticky",
)


def detect_sticky_revoke_grant_v2(prompt: str) -> bool:
    """True when prompt contains any sticky-revoke marker."""
    text = (prompt or "").strip().lower()
    if not text:
        return False
    return any(marker in text for marker in STICKY_REVOKE_MARKERS)


# ── Scoped revoke detection (backlog #15 phase 4) ──────────────────
# Scope-aware revoke: "revoke bash grant" → {"bash"}. Empty set means
# either no revoke intent OR a wholesale revoke (the WHOLESALE path
# is handled separately by detect_sticky_revoke_grant_v2 — wholesale
# clears all sticky grants; scoped clears just the named tool(s)).
SCOPED_REVOKE_VERBS: tuple[str, ...] = (
    "revoke ",
    "stop allowing ",
    "stop granting ",
    "drop sticky ",
    "unstick ",
    "remove sticky ",
    "cancel grant for ",
    "cancel sticky for ",
)


def detect_scoped_revoke_tools_v2(prompt: str) -> set[str]:
    """Parse a prompt for scoped sticky revocations.

    Looks for verb + tool-token pairs inside a 40-char proximity
    window. Returns lowercased tool names the prompt asks to
    revoke. Only matches tools from USER_INTENT_TOOL_TOKEN_PATTERNS
    so arbitrary words don't count as tool names.

    Phoenix 2026-05-27: moved from claude_hook (host-agnostic). The
    legacy function used a class field on ClaudeHookHandler; the
    canonical version uses USER_INTENT_TOOL_TOKEN_PATTERNS which
    carries the same content.
    """
    text = (prompt or "").strip().lower()
    if not text:
        return set()
    tools: set[str] = set()
    for verb in SCOPED_REVOKE_VERBS:
        start = 0
        while True:
            idx = text.find(verb, start)
            if idx == -1:
                break
            verb_end = idx + len(verb)
            window = text[verb_end : verb_end + 40]
            for pattern, tool in USER_INTENT_TOOL_TOKEN_PATTERNS.items():
                if re.search(pattern, window):
                    tools.add(tool)
            start = idx + 1
    return tools


# ── Config grant detection ─────────────────────────────────────────
# Per-turn config grant map extracted from the prompt. config_set
# refuses writes whose key isn't granted. Phoenix 2026-05-08: moved
# from claude_hook (host-agnostic). Multi-language verbs added.

CONFIG_KEY_PATTERN = r"[a-z][a-z0-9_]*(?:\.[a-z0-9_]+)+"

# One element of a list-valued setting: a quoted span (may contain spaces) or
# a bare run. Deliberately NOT (\S+) — see the list-mutation patterns below.
_LIST_ELEMENT = r'(?:"[^"]+"|\'[^\']+\'|[^\s,]+)'

CONFIG_GRANT_PATTERNS: tuple[tuple[str, str], ...] = (
    # English
    (rf"\bturn\s+on\s+(?:the\s+)?({CONFIG_KEY_PATTERN})\b", "on"),
    (rf"\benable\s+(?:the\s+)?({CONFIG_KEY_PATTERN})\b", "on"),
    (rf"\bturn\s+off\s+(?:the\s+)?({CONFIG_KEY_PATTERN})\b", "off"),
    (rf"\bdisable\s+(?:the\s+)?({CONFIG_KEY_PATTERN})\b", "off"),
    (rf"\b(?:flip|toggle)\s+(?:the\s+)?({CONFIG_KEY_PATTERN})\b", "toggle"),
    (rf"\bset\s+({CONFIG_KEY_PATTERN})\s+to\s+(\S+)", "capture"),
    (rf"\bset\s+({CONFIG_KEY_PATTERN})\s*=\s*(\S+)", "capture"),
    # ── LIST MUTATION (design decision 2026-08-21) ─────────────────────
    # "set X to Y" CANNOT express a list: the capture group is (\S+), one
    # whitespace-delimited token. MEASURED the same day, four refusals in a
    # row on security.protected_patterns:
    #   "set <key> to add .gitleaks.toml and ..."  -> granted 'add'
    #   'set <key> to ["tokens.json", "keys.json"]' -> granted '["tokens.json'
    # and the refusal then instructed the caller to PASS that mangled value.
    # On a list-valued security setting that is not a no-op: it would have
    # replaced the whole protected-pattern list with one broken string,
    # silently unprotecting tokens.json / keys.json / auth.json / secrets.json.
    #
    # So these grant an OPERATION, never a value. config_set resolves the
    # sentinel against the CURRENT list exactly as it already resolves
    # "__toggle__" against the current bool (§VI extend-don't-fork). The
    # operator names ONE element; every other entry is carried over by the
    # resolver and can never be dropped by a truncated payload.
    (
        rf"\badd\s+(?P<elem>{_LIST_ELEMENT})\s+to\s+(?:the\s+)?(?P<key>{CONFIG_KEY_PATTERN})\b",
        "list_add",
    ),
    (
        rf"\bremove\s+(?P<elem>{_LIST_ELEMENT})\s+from\s+(?:the\s+)?(?P<key>{CONFIG_KEY_PATTERN})\b",
        "list_remove",
    ),
    # Whole-list capture, so an explicit JSON array survives intact.
    # MUST stay AFTER the (\S+) capture above: later patterns overwrite
    # earlier ones for the same key, so this one wins when both match.
    (rf"\bset\s+({CONFIG_KEY_PATTERN})\s+to\s+(\[[^\]]*\])", "capture"),
    # Spanish
    (rf"\bactivar\s+({CONFIG_KEY_PATTERN})\b", "on"),
    (rf"\bdesactivar\s+({CONFIG_KEY_PATTERN})\b", "off"),
    (rf"\bestablecer\s+({CONFIG_KEY_PATTERN})\s+a\s+(\S+)", "capture"),
    # French
    (rf"\bactiver\s+({CONFIG_KEY_PATTERN})\b", "on"),
    (rf"\bdésactiver\s+({CONFIG_KEY_PATTERN})\b", "off"),
    (rf"\bdesactiver\s+({CONFIG_KEY_PATTERN})\b", "off"),
    # Romanian
    (rf"\bactivează\s+({CONFIG_KEY_PATTERN})\b", "on"),
    (rf"\bactiveaza\s+({CONFIG_KEY_PATTERN})\b", "on"),
    (rf"\bdezactivează\s+({CONFIG_KEY_PATTERN})\b", "off"),
    (rf"\bdezactiveaza\s+({CONFIG_KEY_PATTERN})\b", "off"),
)


def parse_list_element(raw: str) -> str:
    """Coerce a captured list element. NOT ``parse_config_value``, for two
    reasons measured 2026-08-21:

    * ``parse_config_value`` does ``strip(",.;:")``, which strips from BOTH
      ends — so ".gitleaks.toml" arrived as "gitleaks.toml" and would have
      been persisted into ``security.protected_patterns`` as a pattern that
      never matches the file it was meant to protect. Leading dots are part
      of the name (``.env``, ``.gitleaks.toml``); only TRAILING sentence
      punctuation is noise.
    * It also coerces "on"/"no"/"1" to True/False/int. A list of filename
      patterns must stay strings — an element named "off" is a filename,
      not a boolean.

    Returns a string, always.
    """
    s = raw.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'":
        return s[1:-1]
    trimmed = s.rstrip(",;:").rstrip(".")
    return trimmed or s


def parse_config_value(raw: str) -> object:
    """Coerce a captured token into a JSON-compatible scalar.
    Phoenix 2026-05-08: moved from claude_hook (pure transform).
    """
    import json as _json

    s = raw.strip().strip(",.;:").strip("\"'`")
    low = s.lower()
    if low in ("true", "yes", "on", "sí", "si", "oui", "ja", "da"):
        return True
    if low in ("false", "no", "off", "non", "nein", "nu"):
        return False
    if low in ("null", "none", "nada", "rien", "nichts"):
        return None
    if re.fullmatch(r"-?\d+", s):
        try:
            return int(s)
        except ValueError:
            pass
    if re.fullmatch(r"-?\d+\.\d+", s):
        try:
            return float(s)
        except ValueError:
            pass
    if s.startswith(("[", "{")):
        try:
            return _json.loads(s)
        except Exception:
            pass
    return s


# ── User-intent tool grants ────────────────────────────────────────
# Detection pieces for "the operator authorized raw tool X this turn".
# Phoenix 2026-05-08: moved from claude_hook (host-agnostic part).
# Used by the hook's _grant_user_intent_tools which couples this
# detection with the sticky-grant judge + SQL writes (host-related).

USER_INTENT_DIRECT_PHRASES: dict[str, tuple[str, ...]] = {
    "grep": ("grep for", "search the files for", "find in files", "rg "),
    "read": (
        "read the file",
        "read file",
        "cat the",
        "show me the file",
        "open the file",
    ),
    "glob": ("find files named", "list the files", "ls "),
    "edit": ("sed ", "edit the file"),
    "write": (
        "write to the file",
        "save to file",
        "save to the file",
    ),
    "bash": (
        "run `",
        "execute `",
        "run the script",
        "run the command",
    ),
}

USER_INTENT_OBSERVATIONAL_PREFIXES: tuple[str, ...] = (
    "usually ",
    "typically ",
    "normally ",
    "sometimes ",
    "often ",
    "occasionally ",
    "would ",
    "used to ",
    "tend to ",
)

USER_INTENT_GRANT_VERB_PHRASES: tuple[str, ...] = (
    "i allow",
    "allow the use",
    "allow the raw",
    "allow raw",
    "allow you to use",
    "allow you to run",
    "you can use",
    "you may use",
    "you're allowed to",
    "you are allowed to",
    "feel free to use",
    "go ahead and use",
    "go ahead and run",
    "it's ok to use",
    "it is ok to use",
    "i authorize",
    "permission to use",
    "permission to run",
    "enable ",
    "whitelist ",
    "unblock ",
    "access granted",
    "granted access",
    "approved to",
    "approved for",
    "approval to",
    "greenlight",
    "green light",
    "go grant",
    "grant access",
    "i grant",
    "you're cleared to",
    "you are cleared to",
    "cleared to use",
    "cleared to run",
    "ok use",
    "ok run",
    "yes use",
    "yes run",
    "proceed with",
    "proceed to",
)

USER_INTENT_TOOL_TOKEN_PATTERNS: dict[str, str] = {
    r"\bgrep\b": "grep",
    r"\bglob\b": "glob",
    r"\bbash\b": "bash",
    r"\bshell\b": "bash",
    r"\bread\b": "read",
    r"\bedit\b": "edit",
    r"\bwrite\b": "write",
}

USER_INTENT_GRANT_PROXIMITY = 60

USER_INTENT_ENUM_TOKENS: frozenset[str] = frozenset(
    {
        "grep",
        "rg",
        "find",
        "glob",
        "ls",
        "cat",
        "sed",
        "bash",
        "read",
        "write",
        "edit",
        "update",
        "powershell",
        "pwsh",
        "cmd",
    },
)

USER_INTENT_IMPERATIVE_TOOLS: tuple[str, ...] = (
    "grep",
    "rg",
    "find",
    "glob",
    "ls",
    "cat",
    "sed",
)

USER_INTENT_IMPERATIVE_MAP: dict[str, str] = {
    "grep": "grep",
    "rg": "grep",
    "find": "glob",
    "glob": "glob",
    "ls": "glob",
    "cat": "read",
    "sed": "edit",
}


# ── Bash subcommand grants ─────────────────────────────────────────
# Per-turn grants for individual bash binaries (psql, pg_dump, etc.)
# beyond the coarse raw-tool grants. Phoenix 2026-05-08: moved from
# claude_hook (host-agnostic). Multi-language verbs added.

BASH_SUBCMD_GRANT_VERBS: tuple[str, ...] = (
    "allow ",
    "you can use ",
    "go ahead and run ",
    "go ahead and use ",
    "let me use ",
    "let me run ",
    "permit ",
    "enable ",
    "ok use ",
    "ok run ",
    # Spanish
    "permitir ",
    "puedes usar ",
    # French
    "autoriser ",
    "tu peux utiliser ",
    # Italian
    "permetti ",
    "puoi usare ",
    # Romanian
    "permite ",
    "poți folosi ",
    "poti folosi ",
)
# Compatibility name for grant-detector callers; the authoritative set lives
# in destructive_taxonomy and is shared by the policy floor.
BASH_SUBCMD_GRANT_DENYLIST = SHELL_LOCKED_COMMAND_FAMILIES


BASH_SUBCMD_GRANT_CAP: int = 10

BASH_SUBCMD_TRAILING_PATTERN = r"\b([a-z][a-z0-9_\-]*)\s+(?:is\s+)?allowed\b"
BASH_SUBCMD_TOKEN_PATTERN = r"\b([a-z][a-z0-9_\-]{1,})\b"

_BASH_SUBCMD_FILLER_TOKENS: frozenset[str] = frozenset(
    {
        "for",
        "to",
        "this",
        "the",
        "turn",
        "time",
        "session",
        "please",
        "also",
        "and",
        "or",
        "now",
        "as",
        "needed",
        "tool",
        "tools",
        "command",
        "commands",
    },
)


def detect_bash_subcommand_grants_v2(prompt: str) -> set[str]:
    """Per-turn bash subcommand grants from prompt.
    Phoenix 2026-05-08: moved from claude_hook (host-agnostic).
    Two forms: '<verb> <token>...' and '<token> allowed'.
    """
    if not prompt:
        return set()
    text = prompt.strip().lower()
    if not text:
        return set()
    granted: set[str] = set()
    # Form 1: verb-leading.
    for verb in BASH_SUBCMD_GRANT_VERBS:
        start = 0
        while True:
            idx = text.find(verb, start)
            if idx == -1:
                break
            tail = text[idx + len(verb) : idx + len(verb) + 80]
            for m in re.finditer(BASH_SUBCMD_TOKEN_PATTERN, tail):
                token = m.group(1)
                if token in _BASH_SUBCMD_FILLER_TOKENS:
                    continue
                if token in BASH_SUBCMD_GRANT_DENYLIST:
                    continue
                granted.add(token)
                if len(granted) >= BASH_SUBCMD_GRANT_CAP:
                    return granted
            start = idx + 1
    # Form 2: trailing "allowed".
    for m in re.finditer(BASH_SUBCMD_TRAILING_PATTERN, text):
        token = m.group(1)
        if token in BASH_SUBCMD_GRANT_DENYLIST:
            continue
        granted.add(token)
        if len(granted) >= BASH_SUBCMD_GRANT_CAP:
            break
    return granted


# ── Confirmation response detection (yes/no/cancel for ask-state) ──

CONFIRM_YES_PHRASES: tuple[str, ...] = (
    # English
    "yes",
    "y",
    "yep",
    "yeah",
    "yup",
    "go ahead",
    "proceed",
    "do it",
    "confirm",
    "approve",
    "approved",
    "authorize",
    "authorized",
    "allow it",
    "allow that",
    "ok do it",
    "sure",
    "sure thing",
    # Spanish
    "sí",
    "si",
    "claro",
    "adelante",
    "hazlo",
    # French
    "oui",
    "vas-y",
    "fais-le",
    # Italian
    "sì",
    "si",
    "vai",
    "fallo",
    # German
    "ja",
    "mach",
    "weiter",
    # Romanian
    "da",
    "fă-o",
    "fa-o",
    "continuă",
)

CONFIRM_NO_PHRASES: tuple[str, ...] = (
    # English
    "no",
    "n",
    "nope",
    "cancel",
    "abort",
    "stop",
    "nevermind",
    "never mind",
    "don't",
    "do not",
    "dont do it",
    "do not do it",
    "deny",
    "reject",
    "denied",
    "rejected",
    "hold on",
    "wait",
    # Spanish
    "no lo hagas",
    "cancelar",
    "espera",
    # French
    "non",
    "annule",
    "attends",
    # Italian
    "no",
    "annulla",
    "aspetta",
    # German
    "nein",
    "abbrechen",
    "warte",
    # Romanian
    "nu",
    "anulează",
    "anuleaza",
    "așteaptă",
    "asteapta",
)


def _word_boundary_contains(text: str, phrase: str) -> bool:
    """Word-boundary substring check. Multi-word phrases fall back
    to substring (operator typing 'go ahead' probably means it).
    """
    if " " in phrase:
        return phrase in text
    return bool(re.search(rf"\b{re.escape(phrase)}\b", text))


def detect_confirmation_response_v2(prompt: str) -> str | None:
    """Parse prompt for confirm yes/no. Returns 'yes', 'no', None.
    No-phrases win over yes-phrases when both present.
    """
    if not prompt:
        return None
    text = prompt.strip().lower()
    if not text:
        return None
    for no in CONFIRM_NO_PHRASES:
        if _word_boundary_contains(text, no):
            return "no"
    for yes in CONFIRM_YES_PHRASES:
        if _word_boundary_contains(text, yes):
            return "yes"
    return None


def detect_user_intent_tools_v2(prompt: str) -> set[str]:
    """Pure NLP detection — returns set of tool keys the operator
    authorized this turn. Phoenix 2026-05-08: extracted from
    claude_hook._grant_user_intent_tools so the SQL-write side stays
    in the hook (host-related) and pure detection lives here.

    Three independent matchers union their results:
      1. Direct intent phrases ("grep for", "cat the", etc.) — single
         phrase suffices, observational prefix suppresses.
      2. Bare-imperative first-word ("grep CreateEdit", "rg foo") —
         tool token as first word + something after.
      3. Verb-near-token co-occurrence ("allow grep", "you can use
         bash") — verb within 60 chars of tool token.

    Token-dump enumerations ("grep glob bash read") are filtered out:
    those are tool lists, not invocations.
    """
    if not prompt:
        return set()
    text = prompt.strip().lower()
    if not text:
        return set()

    # Token-dump guard.
    leading_words = re.findall(r"[a-zA-Z][\w\-]*", text)
    leading_tool_run = 0
    for word in leading_words:
        if word.lower() in USER_INTENT_ENUM_TOKENS:
            leading_tool_run += 1
        else:
            break
    is_token_dump = leading_tool_run >= 3 and leading_tool_run == len(leading_words)

    granted: set[str] = set()

    if not is_token_dump:
        # 1. Direct intent phrases.
        for tool, phrases in USER_INTENT_DIRECT_PHRASES.items():
            for phrase in phrases:
                idx = text.find(phrase)
                if idx == -1:
                    continue
                preceding = text[max(0, idx - 20) : idx]
                if any(preceding.endswith(prefix) for prefix in USER_INTENT_OBSERVATIONAL_PREFIXES):
                    continue
                granted.add(tool)
                break

        # 2. Bare-imperative first-word.
        first_word_match = re.match(r"^\s*([a-z]+)\s+\S+", text)
        if first_word_match:
            first_word = first_word_match.group(1)
            if first_word in USER_INTENT_IMPERATIVE_TOOLS:
                tool_key = USER_INTENT_IMPERATIVE_MAP.get(first_word)
                if tool_key:
                    granted.add(tool_key)

    # 3. Verb-near-token co-occurrence (always runs, even on
    # token-dump-leading prompts — explicit grants override the dump
    # heuristic).
    verb_positions: list[int] = []
    for verb in USER_INTENT_GRANT_VERB_PHRASES:
        start = 0
        while True:
            idx = text.find(verb, start)
            if idx == -1:
                break
            verb_positions.append(idx + len(verb))
            start = idx + 1

    if verb_positions:
        for pattern, tool in USER_INTENT_TOOL_TOKEN_PATTERNS.items():
            for match in re.finditer(pattern, text):
                token_start = match.start()
                if any(
                    0 <= token_start - verb_end <= USER_INTENT_GRANT_PROXIMITY
                    for verb_end in verb_positions
                ):
                    granted.add(tool)
                    break

    return granted


def _bash_program_grant_key(key: str, element: str) -> str | None:
    """bash.allow.<program> / bash.deny.<program> for "add <program> to
    bash.allow|bash.deny", or None when the key is another list or the
    element is not a plain program name."""
    if key not in ("bash.allow", "bash.deny"):
        return None
    from .config_schema import is_valid_bash_program

    program = element.strip().lower()
    return f"{key}.{program}" if is_valid_bash_program(program) else None


def detect_config_grants_v2(prompt: str) -> dict[str, object]:
    """Per-turn config grant map. Empty dict on no match (common case)."""
    if not prompt:
        return {}
    text = prompt.strip()
    if not text:
        return {}
    lower = text.lower()
    grants: dict[str, object] = {}
    for pattern, spec in CONFIG_GRANT_PATTERNS:
        for m in re.finditer(pattern, lower):
            # The list-mutation patterns read "add <elem> to <key>", so the
            # key is NOT group 1 there — they name it explicitly.
            key = (m.groupdict().get("key") or m.group(1) or "").strip()
            if not key:
                continue
            if spec == "on":
                grants[key] = True
            elif spec == "off":
                grants[key] = False
            elif spec == "toggle":
                grants[key] = "__toggle__"
            elif spec == "capture":
                raw_value = m.group(2)
                grants[key] = parse_config_value(raw_value)
            elif spec in ("list_add", "list_remove"):
                # Slice the ORIGINAL text, not `lower`. A list element is a
                # VALUE, and the entries of security.protected_patterns are
                # fnmatched case-insensitively but STORED verbatim — granting
                # a lowercased 'appsettings.*.json' for an operator who typed
                # 'AppSettings.*.json' would persist a value they never wrote.
                start, end = m.span("elem")
                program_key = (
                    _bash_program_grant_key(key, parse_list_element(text[start:end]))
                    if spec == "list_add"
                    else None
                )
                if program_key:
                    # "add vulture to bash.allow" names ONE program: the grant
                    # covers exactly bash.allow.vulture = ["*"], the key the
                    # Shell Policy table stores, and nothing wider.
                    grants[program_key] = ["*"]
                    continue
                grants[key] = {
                    "__list_op__": "add" if spec == "list_add" else "remove",
                    "element": parse_list_element(text[start:end]),
                }
    return grants


# ── Provenance floor (WAR P Task 2, 2026-07-18) ────────────────────
# Intent/grant detectors evaluate ONLY operator-authored prompt text.
# Observed FPs that motivated the floor (both minted a low-confidence
# intent from text the operator never typed):
#   * 'add bash.allowlist' read from task-notification noise;
#   * 'enable security.emit_decision_trace' read from conductor-reply /
#     system text.
# Fail direction is DROP (§IX drop-on-doubt): text whose provenance
# cannot be proven operator-authored mints NOTHING. A dropped grant is
# an operator retype; a phantom grant is an ungoverned privilege.

# XML-ish block tags the harness/conductor injects into UPS text.
NON_OPERATOR_BLOCK_TAGS: tuple[str, ...] = (
    "system-reminder",
    "task-notification",
    "tool_result",
    "tool-result",
    "conductor-reply",
    "output-file",
    "cross-session-message",
    "pasted_content",
)

# Plain markers that mean the WHOLE prompt is harness-authored (same
# closed list update_intent_hook._AUTOMATED_PROMPT_MARKERS keys on).
NON_OPERATOR_PROMPT_MARKERS: tuple[str, ...] = (
    "[SYSTEM NOTIFICATION - NOT USER INPUT]",
    "This is an automated",
    "Stop hook feedback",
)

# #1186: the harness FRAMES a cross-session delivery with lines OUTSIDE the
# <cross-session-message> tag. Cutting the tag alone left them as operator
# text, and the deferred-tool detector surfaced ai_msg / ai_session from
# "session ... message". Cut exactly those lines, ANCHORED: the head line on
# its own, and the tail paragraph from its opening words to the next blank
# line. The operator's own sentences in the same turn survive, and the words
# appearing mid-sentence in operator text are not touched.
_PEER_DELIVERY_FRAMING: tuple[re.Pattern[str], ...] = (
    re.compile(r"^[ \t]*Another Claude session sent a message:[ \t]*$", re.M),
    re.compile(r"^[ \t]*This came from another Claude session\b.*?(?=\n[ \t]*\n|\Z)", re.M | re.S),
)


# #1186 follow-up (r0b2 BLOCK 562aad00-ba2 on 8cc4ab9fe): COUNTING tags cannot
# find a block's end. One UNCLOSED wrapper plus one closer forged in its body
# balances any count, and the body's tail read as the operator's. So the two
# wrappers whose BODIES are untrusted get boundaries the body cannot forge:
#
#   * pasted_content -- the harness puts the same random id on the opener and
#     the closer. A paste closes ONLY on a closer carrying its opener's exact
#     id; a closer with no id or another id is body text. An opener without an
#     id, or with no matching closer, makes everything from it to EOF
#     non-operator.
#   * cross-session-message -- carries no id, so text cannot prove where it
#     ends. A prompt holding ANY peer marker (opener, closer, or the harness
#     framing head line) is non-operator AS A WHOLE: it mints no grant and
#     decides no escalation. In Claude Code a peer delivery arrives as its own
#     turn, so the operator loses nothing real: their words go in their turn.
#
# The other block tags (system-reminder, tool_result, task-notification,
# conductor-reply, output-file) keep _cut_tag_blocks: the forged-closer shape
# needs an UNCLOSED real wrapper, and the harness emits those closed; a forged
# closer inside a closed one is caught by the closer-count rule.
_PEER_MARKER_RE = re.compile(
    r"</?cross-session-message\b|^[ \t]*Another Claude session sent a message:",
    re.I | re.M,
)
_PASTE_OPEN_RE = re.compile(r"<pasted_content\b(?P<attrs>[^>]*)>", re.I)
_PASTE_ID_RE = re.compile(r"\bid\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s>]+))", re.I)
_UNTRUSTED_BODY_TAGS: frozenset[str] = frozenset({"cross-session-message", "pasted_content"})


def _paste_id(attrs: str) -> str:
    m = _PASTE_ID_RE.search(attrs or "")
    return next((g for g in m.groups() if g), "") if m else ""


def _cut_pastes(text: str) -> str:
    """Cut every pasted_content block by its id-matched closer; fail closed to EOF."""
    out: list[str] = []
    pos = 0
    while True:
        m = _PASTE_OPEN_RE.search(text, pos)
        if m is None:
            out.append(text[pos:])
            return "".join(out)
        out.append(text[pos : m.start()] + " ")
        pid = _paste_id(m.group("attrs"))
        if not pid:
            return "".join(out)  # no id to match: non-operator to EOF
        closer = re.compile(
            r"</pasted_content\s+id\s*=\s*(?:\""
            + re.escape(pid)
            + r"\"|'"
            + re.escape(pid)
            + r"'|"
            + re.escape(pid)
            + r")\s*>",
            re.I,
        ).search(text, m.end())
        if closer is None:
            return "".join(out)  # never closed by its own id: non-operator to EOF
        pos = closer.end()


def _cut_tag_blocks(text: str, tag: str) -> str | None:
    """Cut every ``<tag>`` block, failing CLOSED on a forged boundary (#1186).

    A wrapper's body is untrusted and may hold a literal closing tag, so the
    first closer is not the end of the block. Cut from the FIRST opener to the
    LAST closer (text between two blocks is dropped: the safe direction); an
    opener after the last closer is unclosed and its tail is the tag's. More
    closers than openers, or a closer before any opener, means a boundary was
    forged: None = nothing in this prompt is operator text.
    """
    opens = list(re.finditer(rf"<{tag}\b[^>]*>", text, flags=re.I))
    closes = list(re.finditer(rf"</{tag}\b[^>]*>", text, flags=re.I))
    if not opens and not closes:
        return text
    if len(closes) > len(opens) or (closes and closes[0].start() < opens[0].start()):
        return None
    head = text[: opens[0].start()]
    if not closes or closes[-1].start() < opens[-1].start():
        return head + " "
    return head + " " + text[closes[-1].end() :]


def strip_non_operator_text(prompt: str) -> str:
    """Return only the operator-authored portion of a UPS prompt.

    * A prompt carrying a whole-prompt automation marker is entirely
      harness-authored — returns "" (mint nothing).
    * Tagged injection blocks (``<task-notification>…</task-notification>``,
      ``<system-reminder>…``, conductor-reply / tool-result wrappers) are
      cut out; an unclosed opening tag removes everything to EOF (the
      tail's provenance is the tag's).
    * A prompt holding ANY peer delivery marker is non-operator as a whole
      (returns ""); a paste is cut only at its own id-matched closer. See
      _PEER_MARKER_RE / _cut_pastes for why.
    """
    if not prompt:
        return ""
    for marker in NON_OPERATOR_PROMPT_MARKERS:
        if marker in prompt:
            return ""
    if _PEER_MARKER_RE.search(prompt):
        return ""
    text = _cut_pastes(prompt)
    for tag in NON_OPERATOR_BLOCK_TAGS:
        if tag in _UNTRUSTED_BODY_TAGS:
            continue
        cut = _cut_tag_blocks(text, tag)
        if cut is None:
            return ""  # a forged boundary: nothing in this prompt is operator text
        text = cut
    for framing in _PEER_DELIVERY_FRAMING:
        text = framing.sub(" ", text)
    return text


def has_peer_envelope(prompt: str) -> bool:
    """True when the prompt LOOKS like a cross-session (peer) delivery.

    Text-shape only -- it attests nothing about origin (the UPS input carries
    no origin field and the transcript is not read; operator 2026-10-21). The
    SAME marker set that makes strip_non_operator_text treat the whole prompt
    as non-operator, so the grant floor and the preflight's quarantine can
    never disagree about which prompts are peer-looking.
    """
    return bool(prompt) and bool(_PEER_MARKER_RE.search(prompt))


# ── Research-delegation intent shape (#459, WAR P Task 1) ──────────
# Doctrine §IX: detectors match semantic SHAPE — lemma sets + token
# patterns + proximity — never literal strings. The operator's
# delegation voice ("task a fable to investigate X", "spawn an agent to
# research Y", "have a worker explore Z", "fable-it",
# "trimite un agent să investigheze X") activates the SAME per-turn
# agent-research override the literal AGENT_RESEARCH_OVERRIDE_PHRASES
# table always minted. ONE flag, ONE plumbing (override_phrase_present);
# this shape only widens the recognized grammar for THAT TURN.
#
# Doctrine §IX negatives DROP (fail-SAFE, drop-on-doubt):
#   * interrogative — "should we task a fable to investigate?"
#   * past/reported — "yesterday i tasked a fable to investigate"
#   * conditional   — "if we tasked a fable…"
#   * quoted speech — the shape inside quotes is someone else's voice.
# A dropped shape mints NOTHING; an accept is never inferred from a
# removed deny.

RESEARCH_DELEGATION_PROXIMITY = 60

# Delegation verbs in BASE/imperative form ONLY — past forms (tasked /
# sent / spawned / dispatched / had) are deliberately absent so the §IX
# past-tense DROP holds by construction. Romanian imperatives included
# (§IX multi-language by shape, not translation tables).
_RESEARCH_DELEGATION_VERB_RE = re.compile(
    r"\b(task|send|spawn|dispatch|have|put"
    r"|trimite|trimiteți|trimiteti|pune)\b",
)

_RESEARCH_DELEGATION_AGENT_RE = re.compile(
    r"\b(fables?|agents?|workers?|sub-?agents?|experts?|lanes?"
    r"|agentul|agenți|agenti|lucrător|lucrator)\b",
)

# Research-verb stems: en (investigate/research/explore/analyze/map/
# audit/trace) + ro (investigheze/cerceteze/exploreze/analizeze/
# auditeze). Stems, not literals — inflections match.
_RESEARCH_DELEGATION_RESEARCH_RE = re.compile(
    r"\b(investig\w*|research\w*|explor\w*|analy[sz]\w*|analiz\w*"
    r"|map|maps|mapping|audit\w*|trac(?:e|es|ing)|cercet\w*)\b",
)

# The Emperor's shorthand: "fable-it" / "fable it" == delegate this to a
# fable. Canonical voice (backlog #461); subject to the same §IX guards.
_FABLE_IT_RE = re.compile(r"\bfable[- ]it\b")

_DELEGATION_INTERROGATIVE_LEADS: frozenset[str] = frozenset(
    {
        "should",
        "shall",
        "could",
        "can",
        "would",
        "will",
        "may",
        "might",
        "do",
        "does",
        "did",
        "is",
        "are",
        "was",
        "were",
        "what",
        "why",
        "how",
        "when",
        "where",
        "who",
        "whether",
        # Romanian
        "oare",
        "ar",
        "putem",
        "poate",
    },
)

_DELEGATION_CONDITIONAL_RE = re.compile(
    r"\b(if|unless|suppose|supposing|imagine|hypothetically"
    r"|in case|would|could|might|were to"
    r"|dacă|daca)\b",
)

# Past/reported markers anywhere in the sentence DROP it — they place
# the delegation event in the past or in someone else's mouth.
_DELEGATION_PAST_MARKER_RE = re.compile(
    r"\b(yesterday|earlier|previously|already|back then"
    r"|last\s+(?:week|night|time|month|year)"
    r"|said|says|wrote|quoted"
    r"|ieri|am trimis|a trimis)\b",
)

_QUOTED_SPAN_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r'"[^"\n]{1,400}"'),
    re.compile(r"“[^”\n]{1,400}”"),
    # Single quotes only when they are real quote delimiters (not
    # apostrophes inside words: don't / doesn't never open a span).
    re.compile(r"(?<![\w])'[^'\n]{1,400}'(?![\w])"),
)


def _quoted_spans(text: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for pattern in _QUOTED_SPAN_RES:
        spans.extend(m.span() for m in pattern.finditer(text))
    return spans


def _in_span(idx: int, spans: list[tuple[int, int]]) -> bool:
    return any(a <= idx < b for a, b in spans)


def detect_research_delegation_v2(prompt: str) -> bool:
    """Lemma/shape detector for the research-delegation intent (#459).

    Shape: DELEGATION-VERB → AGENT-NOUN (≤ proximity) → RESEARCH-VERB
    (≤ proximity), evaluated per sentence, with §IX negatives dropped
    BEFORE any positive can fire. Returns True when the operator's
    current prompt delegates research for this turn.
    """
    if not prompt or not prompt.strip():
        return False
    text = prompt.lower()
    spans = _quoted_spans(text)
    for sent_m in re.finditer(r"[^.!?\n]+[.!?]?", text):
        sentence = sent_m.group(0)
        offset = sent_m.start()
        stripped = sentence.strip()
        if not stripped:
            continue
        # §IX interrogative: a question is not a grant.
        if stripped.endswith("?"):
            continue
        lead = re.match(r"[a-zăâîșț']+", stripped)
        if lead and lead.group(0) in _DELEGATION_INTERROGATIVE_LEADS:
            continue
        # §IX past/reported: anywhere in the sentence.
        if _DELEGATION_PAST_MARKER_RE.search(sentence):
            continue
        for vm in _RESEARCH_DELEGATION_VERB_RE.finditer(sentence):
            if _in_span(offset + vm.start(), spans):
                continue  # §IX quoted speech
            if _DELEGATION_CONDITIONAL_RE.search(sentence[: vm.start()]):
                continue  # §IX conditional
            window = sentence[vm.end() : vm.end() + RESEARCH_DELEGATION_PROXIMITY]
            nm = _RESEARCH_DELEGATION_AGENT_RE.search(window)
            if nm is None:
                continue
            window2 = window[nm.end() : nm.end() + RESEARCH_DELEGATION_PROXIMITY]
            if _RESEARCH_DELEGATION_RESEARCH_RE.search(window2):
                return True
        for fm in _FABLE_IT_RE.finditer(sentence):
            if _in_span(offset + fm.start(), spans):
                continue
            if _DELEGATION_CONDITIONAL_RE.search(sentence[: fm.start()]):
                continue
            return True
    return False


# ── Lawbook seal intent (plan lawbook-seal-door) ───────────────────
# The operator's present-tense word to seal ONE named lawbook row from its
# canonical scroll: "seal aidocs-doctrine from the scroll". Same §IX guards,
# same guard OBJECTS as the delegation shape above (interrogative leads,
# conditional, past/reported, quoted speech) plus the resolver's polarity
# floor — one grammar of refusal, not a second detector. The verb is the BARE
# stem only, so "sealed"/"sealing" (reported) never match by construction.
# The id must be written literally: a grant never names a lawbook by guess.

LAWBOOK_SEAL_PROXIMITY = 40
_LAWBOOK_SEAL_VERB_RE = re.compile(r"\b(seal|pecetluiește|pecetluieste)\b")


def detect_lawbook_seal_grants_v2(prompt: str) -> set[str]:
    """Lawbook ids the operator's CURRENT prompt directs to be sealed.

    Operator-authored text only (provenance floor). Per sentence: a question,
    a conditional, a past/reported marker, a negated verb or a verb inside
    quotes DROPS. Returns an empty set on any doubt or error.
    """
    try:
        from .skill_store import LAWBOOK_SKILL_IDS
    except Exception:
        return set()
    text = strip_non_operator_text(prompt or "").lower()
    if not text.strip():
        return set()
    try:
        from .operator_intent_resolver import _negated_words
    except Exception:
        return set()
    spans = _quoted_spans(text)
    granted: set[str] = set()
    for sent_m in re.finditer(r"[^.!?\n]+[.!?]?", text):
        sentence = sent_m.group(0)
        offset = sent_m.start()
        stripped = sentence.strip()
        if not stripped or stripped.endswith("?"):
            continue
        lead = re.match(r"[a-zăâîșț']+", stripped)
        if lead and lead.group(0) in _DELEGATION_INTERROGATIVE_LEADS:
            continue
        if _DELEGATION_PAST_MARKER_RE.search(sentence):
            continue
        for vm in _LAWBOOK_SEAL_VERB_RE.finditer(sentence):
            if _in_span(offset + vm.start(), spans):
                continue
            head = sentence[: vm.end()]
            if _DELEGATION_CONDITIONAL_RE.search(sentence[: vm.start()]):
                continue
            if vm.group(1) in _negated_words(head):
                continue
            window = sentence[vm.end() : vm.end() + LAWBOOK_SEAL_PROXIMITY]
            for sid in LAWBOOK_SKILL_IDS:
                idx = window.find(sid)
                if idx != -1 and not _in_span(offset + vm.end() + idx, spans):
                    granted.add(sid)
    return granted


# ── User-intent ACTION grants (bleed B, 2026-09-24) ───────────────────
# The operator's present-tense word to perform ONE named control-plane act:
# "delete session doomed", "create session s-new". Emits canonical action
# tuples {tool, mode, target} for session_query_gate.user_intent_actions,
# which local ai_session(create|delete) consumes single-use. Same guard
# objects as the lawbook seal shape: provenance floor, question / leading
# interrogative, past/reported, conditional, negation, quoted speech -- one
# grammar of refusal. The verb is the BARE form only, so "deleted" /
# "creating" (reported) never match. The target is the id written literally
# after the noun; a sentence that names no id mints nothing.

_SESSION_ACTION_VERBS: dict[str, str] = {
    "delete": "delete",
    "remove": "delete",
    "destroy": "delete",
    "erase": "delete",
    "șterge": "delete",
    "sterge": "delete",
    "create": "create",
    "make": "create",
    "creează": "create",
    "creeaza": "create",
}

_SESSION_ACTION_RE = re.compile(
    r"\b(?P<verb>" + "|".join(sorted(_SESSION_ACTION_VERBS, key=len, reverse=True)) + r")\b"
    r"(?:\s+(?:a|an|the|new|o|nouă|noua))*"
    r"\s+(?:session|sesiune|sesiunea)\b"
    r"(?:\s+(?:named|called|with\s+id|id|cu\s+id(?:ul)?))?"
    r"(?:\s*[:=]\s*|\s+)"
    r"[`'\"“]?(?P<sid>[A-Za-z0-9][A-Za-z0-9._-]{0,127})",
    re.IGNORECASE,
)

# Words that follow "session" in prose without naming one ("create a new
# session for the auth work"). An id that is one of these is no id.
_SESSION_ACTION_NON_IDS: frozenset[str] = frozenset(
    {
        "for",
        "to",
        "with",
        "that",
        "which",
        "and",
        "or",
        "about",
        "on",
        "in",
        "of",
        "the",
        "a",
        "an",
        "this",
        "it",
        "now",
        "please",
        "named",
        "called",
        "id",
        "so",
        "then",
        "as",
        "from",
        "into",
        "when",
        "if",
        "but",
        "pentru",
        "si",
        "și",
        "cu",
        "de",
    }
)

# Words that, appearing AFTER an action, negate or cancel it. Apostrophes
# are removed before matching, so "don't" arrives as "dont".
_ACTION_CANCEL_WORDS: frozenset[str] = frozenset(
    {
        "no",
        "not",
        "dont",
        "never",
        "cancel",
        "cancelled",
        "canceled",
        "nevermind",
        "wait",
        "stop",
        "abort",
        "undo",
        "belay",
        "scratch",
        "ignore",
        "forget",
        "actually",
        "instead",
        "hold",
        "wont",
        "shouldnt",
        "nu",
        "anulează",
        "anuleaza",
        "stai",
    }
)
_ACTION_CANCEL_PHRASES: tuple[str, ...] = ("never mind", "do not", "hold on", "on second thought")


def _reverses_action(tail: str) -> bool:
    low = (tail or "").lower().replace("'", "").replace("’", "")
    if any(p in low for p in _ACTION_CANCEL_PHRASES):
        return True
    words = "".join(c if (c.isalnum() or c.isspace()) else " " for c in low).split()
    return any(w in _ACTION_CANCEL_WORDS for w in words)


# A sentence ends at a terminator followed by whitespace or end of text, so
# a dotted id ("v1.2") is not cut in half.
_ACTION_SENTENCE_RE = re.compile(r"(?:[^.!?\n]|[.!?](?=\S))+[.!?]?")


def detect_user_intent_actions_v2(prompt: str) -> list[dict[str, str]]:
    """Canonical session action tuples the operator's CURRENT prompt directs.

    Operator-authored text only (provenance floor applied here as well as at
    the UPS seam). Per sentence: a question, a leading interrogative, a
    past/reported marker, a conditional before the verb, a negated verb, or
    a verb inside quotes DROPS. Returns [] on any doubt or error.
    """
    text = strip_non_operator_text(prompt or "")
    if not text.strip():
        return []
    try:
        from .operator_intent_resolver import _negated_words
    except Exception:
        return []
    spans = _quoted_spans(text)
    found: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for sent_m in _ACTION_SENTENCE_RE.finditer(text):
        sentence = sent_m.group(0)
        offset = sent_m.start()
        stripped = sentence.strip()
        if not stripped or stripped.endswith("?"):
            continue
        lowered = sentence.lower()
        lead = re.match(r"[a-zăâîșț']+", stripped.lower())
        if lead and lead.group(0) in _DELEGATION_INTERROGATIVE_LEADS:
            continue
        if _DELEGATION_PAST_MARKER_RE.search(lowered):
            continue
        for am in _SESSION_ACTION_RE.finditer(sentence):
            if _in_span(offset + am.start(), spans):
                continue
            if _DELEGATION_CONDITIONAL_RE.search(lowered[: am.start()]):
                continue
            verb = am.group("verb").lower()
            if verb in _negated_words(lowered[: am.end("verb")]):
                continue
            # TRAILING CANCELLATION (r0b2 blocker 4): "delete session X --
            # no, don't do that" / "..., but actually don't" / "X. never
            # mind". Any negation or cancellation word AFTER the act, in this
            # sentence or anywhere later in the prompt, reverses it. Drop on
            # doubt: a dropped grant costs a retype, a phantom one deletes.
            if _reverses_action(text[offset + am.end() :]):
                continue
            sid = am.group("sid").rstrip(".")
            if not sid or sid.lower() in _SESSION_ACTION_NON_IDS:
                continue
            key = (_SESSION_ACTION_VERBS[verb], sid)
            if key in seen:
                continue
            seen.add(key)
            found.append({"tool": "ai_session", "mode": key[0], "target": sid})
        for am in _ANCHOR_ACTION_RE.finditer(sentence):
            act = _anchor_act(am, sentence, offset, text, lowered, spans)
            if act is None:
                continue
            key = (act["mode"], act["target"])
            if key in seen:
                continue
            seen.add(key)
            found.append(act)
    return found


# ── User-intent MOVE grants (#1166, operator 2026-10-18) ──────────────
# "ai project and ai session are user-intent tools because they change agent
# permissions/scope". The operator's present-tense word to move THIS
# conversation: "connect project B", "switch to project D:/work/b", "connect
# session phoenix", "connect to project X, session ww". Emits grants for
# binding_intent_store, consumed single-use by ai_project(connect) and by an
# ai_session(connect) that would leave the session the conversation is in.
#
# A SESSION IS NAMED INSIDE A PROJECT (operator: "connect to project X,
# session ww should have the info necessary"). Session ids repeat across
# projects -- A and B can both hold a "b" -- so a session grant always carries
# its project: the one named in the same clause ("project X, session ww"), or
# none, which the minting seam fills with the project the conversation is
# governed by when the operator speaks ("connect session b" = THIS project's
# b). A grant for X's ww can never move the agent to A's ww.
#
# The clause reading itself -- lemma-aware verbs, project scope, session
# allow / ANY / exclusion polarity -- lives in move_intent_parser (operator
# 2026-10-19: "lemma smart, not dumb please"). This seam owns the SENTENCE
# floors, shared with the session ACTION grants above: provenance, question,
# interrogative lead, past / reported, conditional, quoted speech -> drop.


def _without_quoted(sentence: str, spans: list[tuple[int, int]], offset: int) -> str:
    """The sentence with quoted speech blanked (positions kept): a quoted
    instruction is somebody else's words, not the operator's."""
    chars = list(sentence)
    for start, end in spans:
        for k in range(max(start - offset, 0), min(end - offset, len(chars))):
            chars[k] = " "
    return "".join(chars)


def detect_binding_intents(prompt: str, *, nlp_root: object = None) -> list[dict[str, str]]:
    """The moves the operator's CURRENT prompt directs (move_intent_parser's
    grants), sentence by sentence. ``nlp_root`` (a project root) lets the
    parser lemmatize through aidocs_nlp; without it a stem heuristic decides.
    Returns [] on any doubt or error: a dropped grant costs a retype, a
    phantom one moves the agent."""
    try:
        from pathlib import Path

        from .move_intent_parser import parse_move_intents

        text = strip_non_operator_text(prompt or "")
        if not text.strip():
            return []
        root = Path(str(nlp_root)) if nlp_root else None
        spans = _quoted_spans(text)
        found: list[dict[str, str]] = []
        for sent_m in _ACTION_SENTENCE_RE.finditer(text):
            sentence = sent_m.group(0)
            stripped = sentence.strip()
            if not stripped or stripped.endswith("?"):
                continue
            lowered = sentence.lower()
            lead = re.match(r"[a-zăâîșț']+", stripped.lower())
            if lead and lead.group(0) in _DELEGATION_INTERROGATIVE_LEADS:
                continue
            if _DELEGATION_PAST_MARKER_RE.search(lowered):
                continue
            if _DELEGATION_CONDITIONAL_RE.search(lowered):
                continue
            clean = _without_quoted(sentence, spans, sent_m.start())
            for grant in parse_move_intents(clean, nlp_root=root):
                if grant not in found:
                    found.append(grant)
        return found
    except Exception:  # noqa: BLE001 -- doubt mints nothing
        return []


# ── #1187: anchor acts (operator = dashboard) ─────────────────────────
# "unpin the anchors on OrderService.place_order", "downgrade anchors of
# src/orders/service.py to semantic_guess", "delete anchor 42". One act per
# match, bound to its exact target and (for downgrade / unpin) tier: the
# grant is {tool: ai_memory, mode: "anchor_<op>" or "anchor_<op>:<tier>"},
# exactly what ai_memory(mode="anchor_apply") consumes locally
# (memory_anchor_door.grant_mode). Same refusal grammar as the session acts.

_ANCHOR_ACTION_VERBS: dict[str, str] = {
    "pin": "pin",
    "unpin": "unpin",
    "downgrade": "downgrade",
    "demote": "downgrade",
    "lower": "downgrade",
    "delete": "delete",
    "remove": "delete",
    "drop": "delete",
    "șterge": "delete",
    "sterge": "delete",
}

_ANCHOR_TIER_WORDS = r"operator[_ ]pinned|exact[_ ]symbol|file[_ ]anchor|semantic[_ ]guess"

_ANCHOR_ACTION_RE = re.compile(
    r"\b(?P<verb>" + "|".join(sorted(_ANCHOR_ACTION_VERBS, key=len, reverse=True)) + r")\b"
    r"(?:\s+(?:the|all|every|its|toate))*"
    r"\s+(?:anchors?|ancor(?:a|ă|e|ele|ei|ii)?)\b"
    r"(?:\s+(?:on|for|of|at|from|pe|de\s+pe|lui))?"
    r"\s+[`'\"“]?(?P<target>[^\s`'\"”]{1,256})[`'\"”]?"
    r"(?:\s+(?:to|la|in|în)\s+(?P<tier>" + _ANCHOR_TIER_WORDS + r"))?",
    re.IGNORECASE,
)


def _anchor_act(
    am: re.Match, sentence: str, offset: int, text: str, lowered: str, spans
) -> dict[str, str] | None:
    if _in_span(offset + am.start(), spans):
        return None
    if _DELEGATION_CONDITIONAL_RE.search(lowered[: am.start()]):
        return None
    try:
        from .operator_intent_resolver import _negated_words
    except Exception:
        return None
    verb = am.group("verb").lower()
    if verb in _negated_words(lowered[: am.end("verb")]):
        return None
    if _reverses_action(text[offset + am.end() :]):
        return None
    target = am.group("target").rstrip(".,;:!")
    if not target or target.lower() in _SESSION_ACTION_NON_IDS:
        return None
    op = _ANCHOR_ACTION_VERBS[verb]
    tier = (am.group("tier") or "").lower().replace(" ", "_")
    if op == "downgrade" and not tier:
        return None  # a downgrade names its tier, or it is not an act
    if op in ("pin", "delete") and tier:
        return None  # "pin X to semantic_guess" is not one of the four acts
    mode = f"anchor_{op}:{tier}" if tier else f"anchor_{op}"
    return {"tool": "ai_memory", "mode": mode, "target": target}
