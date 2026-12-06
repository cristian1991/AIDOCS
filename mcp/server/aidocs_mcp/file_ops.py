"""Line-based file operations with strong guardrails.

Three operations:
    get_lines  - Read specific lines from any file (fast, no index needed)
    edit_lines - Replace a line range with new content, with optional content verification
    batch_edit - Apply multiple edits atomically across one or more files

All operations are line-based (1-indexed) and file-type agnostic.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path, PurePath

try:
    import tomllib  # Python 3.11+
except ImportError:
    try:
        import tomli as tomllib  # type: ignore[no-redef]
    except ImportError:
        tomllib = None  # type: ignore[assignment]

from .branch_transition_barrier import governed_project_mutation
from .config import get_setting

# Windows: the daemon runs console-less (pythonw). Without this flag every
# subprocess spawn allocates a NEW visible console window (#333 Phase 2).
_WIN_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
from .config_schema import (
    ConfigEditMode,
)


# Mojibake = double-encoded UTF-8 (text decoded with the wrong codec, e.g.
# UTF-8 bytes read as cp1252/Latin-1). It lands when an agent round-trips a
# file through a non-UTF-8 layer: '—' → 'â€"', ''' → 'â€™', '⚠️' → 'âš ï¸',
# 'é' → 'Ã©'. These multi-char signatures are essentially never legitimate
# in source, so refusing a write that contains them stops corruption at the
# edit boundary (2026-06-11, operator). Language-agnostic — runs on EVERY
# file type, unlike the per-language syntax checks.
_MOJIBAKE_SIGNATURES: tuple[str, ...] = (
    "â€",  # â€™ â€œ â€ â€" â€" â€¦ — smart quotes / dashes / ellipsis
    "â‚¬",  # € double-encoded
    "Ã¢â‚¬",  # alternate encoding of the above
    "Ã©", "Ã¨", "Ã ", "Ã¢", "Ã´", "Ã»", "Ã§", "Ã®", "Ã¯", "Ã«", "Ã¼", "Ã±",
    "Â\xa0",  # mojibake non-breaking space
    "Â°", "Â©", "Â®", "Â£", "Â§", "Â±",  # symbols with a stray Â
    "ðŸ",  # mangled emoji (ðŸ˜€ …)
    "âš",  # mangled ⚠/symbol emoji (âš ï¸)
    "â„",  # mangled ℹ/™ symbols
    "ï¸",  # mangled variation selector (U+FE0F)
    "�",  # U+FFFD replacement char — a prior decode already failed
)

# #1010 -- the literal head of the definition above; its presence identifies
# the signature-definition file regardless of which copy (venv or checkout).
_MOJIBAKE_DEFINITION_MARKER = "_MOJIBAKE_SIGNATURES: tuple[str, ...] = ("


def _detect_mojibake(text: str, path: str) -> str | None:
    """Return an error naming the first mojibake signature, or None if clean.

    Refusal, not auto-repair: silently rewriting bytes in a security
    codebase could corrupt legitimate content. The writer re-emits clean
    UTF-8 once told exactly what tripped.
    """
    # Self-exemption: THIS module DEFINES the signatures, so the detector's own
    # file is the one place these byte sequences are legitimate. Path fast-path:
    # the exact file on disk that is running.
    try:
        if Path(path).resolve() == Path(__file__).resolve():
            return None
    except (OSError, ValueError):
        pass
    # #1010 -- the daemon runs the INSTALLED artefact (venv site-packages), so
    # __file__ is the venv copy while edits target the CHECKOUT copy: the paths
    # never match and every edit to the checkout file_ops.py was refused on its
    # own doc comment. Recognise the definition file by CONTENT as well -- but
    # ONLY together with a path guard: basename file_ops.py directly under a
    # directory named aidocs_mcp (the checkout copy and the venv copy both
    # qualify, nothing else does). Content alone was a hole: any file merely
    # quoting the marker line (a comment, a test) skipped the whole screen.
    # Exempt files skip both the signature loop and the #830 round-trip check.
    if _MOJIBAKE_DEFINITION_MARKER in text and _is_mojibake_definition_path(path):
        return None
    for sig in _MOJIBAKE_SIGNATURES:
        idx = text.find(sig)
        if idx != -1:
            line = text.count("\n", 0, idx) + 1
            snippet = text[max(0, idx - 20):idx + 20].replace("\n", "\\n")
            return (
                f"Mojibake (double-encoded UTF-8) in {path} at line {line}: "
                f"found {sig!r} in '…{snippet}…'. The file was likely decoded "
                f"with the wrong codec somewhere. Re-emit the content as clean "
                f"UTF-8 (e.g. '—' not 'â€\"', ''' not 'â€™')."
            )
    # #830 -- THE LIST ABOVE IS AN ALLOWLIST OF WESTERN EUROPEAN LOWERCASE.
    #
    # It enumerates the mojibake of e-acute, e-grave, a-grave, a-circumflex,
    # o-circumflex, u-circumflex, c-cedilla, i-circumflex, i-diaeresis,
    # e-diaeresis, u-diaeresis, n-tilde -- and nothing else. So i-circumflex
    # and a-circumflex are REFUSED while a-breve (U+0103) and capital E-grave
    # (U+00C8) pass SILENTLY: no entry begins with the U+00C4 lead byte, and
    # only the LOWERCASE Latin-1 forms are listed. Every Latin Extended-A
    # diacritic (Romanian, Polish, Czech, Hungarian, Turkish) is invisible BY
    # CONSTRUCTION, while French is protected.
    #
    # MEASURED 2026-08-18 on shipped product text (DentalClinic-WebApp), where
    # two locale files were corrupted and only one alphabet tripped the guard.
    # The reporter's summary of why that pairing is the dangerous one: "it
    # fails silently for a-breve / E-grave and only trips the validator for
    # i-circumflex / a-circumflex".
    #
    # THE COMPLETE TEST ALREADY EXISTED 40 LINES BELOW, inside fix_mojibake:
    # encode cp1252, decode utf-8, and treat a clean round-trip that CHANGES
    # the text as proof. It needs no per-language list and is already trusted
    # enough to REPAIR with -- while the detector beside it used a partial
    # enumeration to REFUSE with. One question, two implementations, one of
    # them incomplete: the shape this codebase keeps paying for (#800 had its
    # two copies 130 lines apart inside a single function).
    #
    # PER LINE, not per file, and that is deliberate: encode("cp1252") raises
    # on the first character cp1252 cannot hold, so ONE emoji or CJK glyph
    # anywhere in a file would otherwise disable the whole check for that file
    # -- re-creating the same silent-for-some-alphabets hole one level up.
    for _n, _raw in enumerate(text.split("\n"), 1):
        _repaired = _round_trip_repair(_raw)
        if _repaired is None:
            continue
        return (
            f"Mojibake (double-encoded UTF-8) in {path} at line {_n}: "
            f"{_raw.strip()[:60]!r} decodes as {_repaired.strip()[:60]!r}. "
            f"UTF-8 bytes were read through cp1252 somewhere. Re-emit the "
            f"content as clean UTF-8 and verify BY CODEPOINT -- a Windows "
            f"console is cp1252 and renders both forms plausibly (#830)."
        )
    return None


def _is_mojibake_definition_path(path: str) -> bool:
    """True only for .../aidocs_mcp/file_ops.py (either separator style)."""
    try:
        p = PurePath(str(path).replace("\\", "/"))
    except (TypeError, ValueError):
        return False
    return p.name == "file_ops.py" and p.parent.name == "aidocs_mcp"


def _round_trip_repair(line: str) -> str | None:
    """The repaired text if `line` is double-encoded UTF-8, else None.

    Language-agnostic by construction: it asks whether these characters, read
    back as cp1252 bytes, form VALID UTF-8 that says something DIFFERENT.
    Legitimate text fails one of those two tests --
      * pure ASCII round-trips to itself (no change -> None);
      * a real e-acute encodes to one byte 0xE9, which is not valid standalone
        UTF-8, so the decode raises -> None;
      * emoji and CJK are not cp1252-encodable at all, so the encode raises
        -> None.
    Only genuinely double-encoded text both survives the round-trip AND
    changes, which is why this needs no alphabet list to keep up to date.
    """
    if line.isascii():
        return None
    try:
        repaired = line.encode("cp1252", errors="strict").decode("utf-8", errors="strict")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return None
    return repaired if repaired != line else None


def fix_mojibake(text: str) -> str:
    """Repair double-encoded UTF-8 (the exact corruption _detect_mojibake flags)
    by reversing it: re-encode as cp1252, decode as UTF-8. SAFE for TEXT content
    (skills, docs) and embedded there — deliberately NOT wired into the general
    edit gate, which REFUSES rather than repairs (a silent byte-rewrite could
    corrupt security code). Guaranteed non-destructive: it repairs only when the
    round-trip removes ALL mojibake signatures without a failed decode; clean
    text and mixed content that can't round-trip cleanly pass through untouched,
    so it can only ever REMOVE mojibake, never introduce it.
    """
    if not text or not any(sig in text for sig in _MOJIBAKE_SIGNATURES):
        return text
    try:
        repaired = text.encode("cp1252", errors="strict").decode("utf-8", errors="strict")
    except (UnicodeEncodeError, UnicodeDecodeError):
        return text  # mixed/partial: the clean unicode isn't cp1252-encodable
    if "�" not in repaired and _detect_mojibake(repaired, "") is None:
        return repaired
    return text


# ── Safety limits ──

MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB
# Documented general ceiling for get_lines. #481 (War KK): raised from the
# old silent ~200 cap; requests up to this are honored, larger requests are
# clamped WITH an in-band "showing N of M" budget sentinel (no-silent-caps
# law) carried via result["requested"] + result["truncated"].
MAX_LINE_COUNT = 600
# Raised ceiling for known single-symbol spans (ai_get_lines symbol= /
# whole-symbol reads): one symbol should be readable in one call even when
# it is a 1,300-line function (EE's outer_gate_transport dispatch war).
MAX_SYMBOL_SPAN_LINE_COUNT = 2000
BATCH_CONFIRM_THRESHOLD = 10  # Batches above this require large_batch_confirm=True

# Files that should never be edited by agents
SENSITIVE_PATTERNS = (".env", "credentials", "secrets", ".key", ".pem", ".pfx")

# AIDOCS gate-state paths. Writes here disarm the managed-mode gate itself
# (red-team 2026-04-17 finding P0). Protected regardless of dev_mode; the
# only escape hatch is an explicit config_edit_mode="explicit_user_permitted"
# elevation token, which requires the human operator's intent.
GATE_CONFIG_PREFIXES = (
    ".memory/config/",
    ".memory/.aidocs/",
)

# Read-side denylist: paths the managed-read tools refuse even for reads.
# - `.git/**` → minor recon surface (remote URL, refs). Use `git_ops` or
#   dedicated tools if you actually need git metadata.
# - gate-config paths → reads would echo the managed-mode state; the human
#   should use `mode_get` or the dashboard instead.
READ_DENYLIST_PREFIXES = (
    ".git/",
    ".memory/config/",  # managed-mode state — use mode_get, not raw read
)

# System/OS directories that are never valid project roots
BLOCKED_ROOTS = {
    "c:/windows",
    "c:/program files",
    "c:/program files (x86)",
    "c:/programdata",
    "c:/users/public",
    "/usr",
    "/bin",
    "/sbin",
    "/etc",
    "/var",
    "/boot",
    "/sys",
    "/proc",
    "/lib",
    "/lib64",
    "/opt",
    "/root",
}


def _is_blocked_system_dir(lower_str: str) -> bool:
    """True when a (lowercased, forward-slash) path is a system directory that is
    NEVER a valid project root.

    Carve-out (Empire 2026-06-20, WebMCP M-tier fix): a registered TENANT project root
    lives under the designated gate-root workspace at
    .../gate-root/tenants/<org>/projects/<project> — UNDER /opt, which the broad /opt
    block would otherwise reject, killing M-tier editing from WebMCP. That tree is the
    operator's editable workspace, not a system dir. The carve-out is /opt-SCOPED and
    requires both an <org> AND a <project> segment, so: a spoofed /etc/gate-root/...
    stays blocked, the tenants/<org>/projects PARENT dirs stay blocked, and crucially
    the marker-bearing custody tree (/opt/aidocs/custody/...) + gate internals stay
    blocked — markers / containment / the project registry CANNOT distinguish those
    from tenant projects (all are deep git repos under /opt; record_project registers
    everything touched), so only the path ROLE can. Pure string logic; unit-tested in
    test_file_ops_tenant_allowlist.py.
    """
    import re

    norm = (lower_str or "").rstrip("/") or "/"
    # A registered tenant project is the operator's EDITABLE workspace, exempt from
    # the broad /opt block. TWO layouts are recognized: the org-scoped
    #   .../gate-root/tenants/<org>/projects/<project>   (per-org isolated), and
    #   .../gate-root/projects/<project>                 (the flat layout the WebMCP
    # project_register_from_github_url handler ACTUALLY writes: projects_base =
    # Path(home)/"projects"; #253 2026-07-07). Both REQUIRE a <project> segment
    # directly under a gate-root projects dir, so gate-root itself, the tenants/
    # <org>/projects PARENT dirs, the custody tree (/opt/aidocs/custody/...), and
    # bare gate internals stay blocked. The whole check is /opt-scoped below, so a
    # spoofed /etc/gate-root/projects/... stays blocked.
    is_tenant = bool(
        re.search(r"/gate-root/tenants/[^/]+/projects/[^/]+", norm)
        or re.search(r"/gate-root/projects/[^/]+", norm)
    )
    for blocked in BLOCKED_ROOTS:
        if norm == blocked or norm.startswith(blocked + "/"):
            if blocked == "/opt" and is_tenant:
                return False
            return True
    return False


# The MCP server's own source — agents cannot edit the tool they're running on.
# (kept for back-compat; extended below to cover the WHOLE AIDOCS source repo)
_SELF_DIR: str = str(Path(__file__).resolve().parent).replace("\\", "/").lower()

# Non-RUNTIME trees inside the AIDOCS source repo: tests, docs, and scratch.
# Writes here can never alter the running gate, so the whole-repo self-edit
# fence (dev-build-only) does not apply to them. Covered for BOTH bindings
# (outer …/AIDOCS root and the mcp/ subdir). Lowercase, '/'-normalized.
_SELF_EDIT_NON_RUNTIME_PREFIXES: tuple[str, ...] = (
    "mcp/tests/",
    "tests/",
    "mcp/docs/",
    "docs/",
    "scratch/",
)


def _is_aidocs_source_repo(project_root: Path) -> bool:
    """True when project_root IS the AIDOCS source repo (not just a
    project that uses AIDOCS). Detection: presence of the Python package
    subdir, recognized whether the project is bound at the OUTER root
    (…/AIDOCS → mcp/server/aidocs_mcp) OR at the mcp/ subdir
    (…/AIDOCS/mcp → server/aidocs_mcp). The package, .venv, and pyproject
    all live in mcp/, so a dev binding there is natural and must not lose
    self-edit authority (2026-06-13). On a released install dev_mode_authorized
    is False regardless, so widening detection cannot relax a release.
    Same predicate the dashboard uses to surface dev.* settings.
    """
    try:
        return (
            (project_root / "mcp" / "server" / "aidocs_mcp").is_dir()
            or (project_root / "server" / "aidocs_mcp").is_dir()
        )
    except OSError:
        return False


# Markers that indicate a directory is a valid project root
PROJECT_MARKERS = (
    ".git",
    ".MEMORY",
    "CLAUDE.md",
    "AGENTS.md",
    "package.json",
    "pyproject.toml",
    "Cargo.toml",
    "go.mod",
    "pom.xml",
    ".csproj",
    ".sln",
)


def _validate_project_root(project_root: Path, *, write: bool = False) -> None:
    """Ensure project_root is a legitimate project directory, not a system path.

    Args:
        write: If True, also block self-editing of the MCP server directory.
               Reads are always allowed on the MCP server (agents need to inspect code).

    """
    # Doctrine 2026-05-29 (Empire triage, clean-VPS Gate 2b): detect
    # Windows-style absolute paths (drive letter or UNC root) BEFORE
    # the Path.resolve() step. On POSIX, Path("C:/Windows").resolve()
    # joins against cwd to produce "/<cwd>/C:/Windows" — the resulting
    # lower_str then starts with "/home/..." and never matches any
    # entry in BLOCKED_ROOTS, so the function falls through to the
    # is_dir() check and raises "Project root does not exist" instead
    # of the doctrinally-correct "Refusing to operate on system
    # directory". test_system_directory_blocked_for_{read,edit,batch}
    # pins this contract on every platform.
    # Fix: classify any drive-letter-prefixed or UNC-prefixed input as
    # a system-directory access attempt up front; lowercase + forward-
    # slash normalize for BLOCKED_ROOTS membership; raise the system-
    # directory error regardless of whether the prefix happens to be
    # in the allowlist (Windows-absolute paths have no legitimate role
    # as a project root on a POSIX VPS).
    # POSIX-only gate — on Windows, drive-letter and UNC inputs are
    # legitimate absolute paths and the regular is_dir() + BLOCKED_ROOTS
    # checks below handle them. The gate fires on POSIX where pathlib
    # silently joins them under cwd.
    if os.name == "posix":
        _raw_root_str = str(project_root)
        _is_windows_absolute = (
            len(_raw_root_str) >= 2 and _raw_root_str[1] == ":" and _raw_root_str[0].isalpha()
        ) or _raw_root_str.startswith("\\\\")
        if _is_windows_absolute:
            raise ValueError(
                f"Refusing to operate on system directory: {project_root}. "
                f"File operations are restricted to project directories.",
            )

    resolved = project_root.resolve()
    lower_str = str(resolved).replace("\\", "/").lower()

    # Block system directories (always, read or write). Tenant project roots under the
    # gate-root workspace are carved out of the /opt block (see _is_blocked_system_dir);
    # custody, gate internals, and bare system roots stay forbidden.
    if _is_blocked_system_dir(lower_str):
        raise ValueError(
            f"Refusing to operate on system directory: {resolved}. "
            f"File operations are restricted to project directories.",
        )

    # Must be an existing directory
    if not resolved.is_dir():
        raise ValueError(f"Project root does not exist: {resolved}")

    # Must have at least one project marker (git, package.json, .csproj, etc.)
    has_marker = any(
        (resolved / marker).exists() or any(resolved.glob(f"**/{marker}"))
        if marker.startswith(".") and not (resolved / marker).exists()
        else False
        for marker in PROJECT_MARKERS[:4]  # Only check fast markers (first 4)
    )
    # Fallback: check if any file with common project extensions exists
    if not has_marker:
        has_marker = any((resolved / marker).exists() for marker in PROJECT_MARKERS)
    if not has_marker:
        raise ValueError(
            f"Directory does not appear to be a project root: {resolved}. "
            f"No project markers found ({', '.join(PROJECT_MARKERS[:5])}, ...).",
        )


def _resolve_path(
    project_root: Path,
    relative_path: str,
    *,
    write: bool = False,
    config_edit_mode: ConfigEditMode | None = None,
    allow_external: bool = False,
) -> Path:
    """Resolve and validate a file path within the project root.

    Args:
        write: If True, also block paths inside the MCP server directory.

    """
    # Reject absolute paths — only relative paths allowed.
    # Doctrine 2026-05-29 (Empire triage, clean-VPS Gate 2b): also
    # reject Windows-style absolute paths (drive letter, UNC root,
    # backslash separator). os.path.isabs() on POSIX does NOT
    # recognize "C:/Windows/System32/config/SAM" as absolute — it
    # falls through and gets joined under project_root, raising the
    # wrong error class. test_absolute_path_blocked pins this on
    # POSIX. The same is_windows_absolute() shape is in
    # _validate_project_root above; both gates share the doctrine
    # that backslash + drive-letter + UNC inputs are illegitimate at
    # any AIDOCS path-accepting entry point.
    # POSIX-only Windows-absolute detection (drive letter + UNC).
    # Plain backslash separators in a relative path (src\\foo.py) are
    # NOT rejected here — the .replace('\\','/') normalize a few lines
    # down + the ".." in split('/') traversal check below together
    # handle them safely. Only inputs that are absolute in WINDOWS
    # semantics get rejected here; on Windows os.path.isabs catches
    # them via the existing branch.
    _is_win_abs = os.name == "posix" and (
        (len(relative_path) >= 2 and relative_path[1] == ":" and relative_path[0].isalpha())
        or relative_path.startswith("\\\\")
    )
    if os.path.isabs(relative_path) or _is_win_abs:
        # Gate-authorized governed-external READ (2026-07-10): ai_read_raw already
        # passed the zoned read gate (sensitive-dir hard-block + content-secret
        # refusal + `..` traversal check), so an absolute external path is
        # authorized. `and not write` is defense-in-depth — writes NEVER get
        # external access, so the project-confinement stays absolute for mutations.
        if allow_external and not write:
            return Path(relative_path).resolve()
        raise ValueError(
            f"Absolute paths are not allowed: {relative_path}. "
            f"Use a path relative to the project root.",
        )

    # Normalize separators
    clean = relative_path.replace("\\", "/").lstrip("/")

    # Security: prevent path traversal
    if ".." in clean.split("/"):
        raise ValueError(f"Path traversal not allowed: {relative_path}")

    abs_path = (project_root / clean).resolve()

    # Security: ensure resolved path is within project root
    try:
        abs_path.relative_to(project_root.resolve())
    except ValueError:
        raise ValueError(f"Path escapes project root: {relative_path}")

    # Security: prevent WRITING to MCP server source unless dev_mode is on (reads always allowed)
    if write:
        abs_lower = str(abs_path).replace("\\", "/").lower()
        if abs_path.name.lower() == "aidocs-plugin.json":
            raise ValueError(
                f"Config files are never editable by agents: {relative_path}. "
                f"Edit manually or via the installer.",
            )
        if abs_path.name.lower() == "aidocs.toml":
            raise ValueError(
                f"aidocs.toml is deprecated: {relative_path}. "
                f"Use the AIDOCS Dashboard to manage settings (SQLite config store).",
            )

        # Web gate: git runs what .git/config and .git/hooks name, as the
        # gate's OS user, so planting them is starting a command (super admin
        # only). Judged on the RESOLVED path, so a link into .git is caught.
        from . import tenant_command_authority as _authority

        _parts = abs_path.relative_to(project_root.resolve()).parts
        if any(p.casefold() == ".git" for p in _parts) and _authority.current_caller_refused():
            raise ValueError(
                f"{_authority.REFUSAL_CODE}: {relative_path} is git metadata. "
                f"{_authority.REFUSAL_REASON}",
            )

        # Gate-config protection: writes to .MEMORY/config/** or .MEMORY/.aidocs/**
        # disarm the managed-mode gate itself. Require explicit elevation token.
        # (red-team 2026-04-17 P0 finding)
        rel_lower = clean.lower()
        if any(rel_lower.startswith(p) for p in GATE_CONFIG_PREFIXES):
            if config_edit_mode != "explicit_user_permitted":
                raise ValueError(
                    f"Protected gate-config path: {relative_path}. "
                    f"Edits to .MEMORY/config/** and .MEMORY/.aidocs/** require "
                    f'explicit elevation (config_edit_mode="explicit_user_permitted"). '
                    f"Use the AIDOCS Dashboard or CLI to change managed-mode state.",
                )

        # Hard-protected DATA tier (2026-06-13): project sqlite DBs, the
        # AIDOCS index, and gate-state JSON — anywhere in the project. These
        # are owned by the tooling and must never be hand-written by an edit
        # tool. sqlite is config_set-only (no override); the rest need the
        # admin-held security.hard_protected authority (agents always denied).
        from .config import GATE_HARD_PROTECTED_PATTERNS
        from .hard_protected_paths import is_hard_protected

        if is_hard_protected(clean, extra_patterns=GATE_HARD_PROTECTED_PATTERNS):
            base_lower = clean.rsplit("/", 1)[-1].lower()
            if ".sqlite3" in base_lower:
                raise ValueError(
                    f"Project sqlite database is config_set-only: {relative_path}. "
                    f"It is never editable by a direct file write — use config_set "
                    f"(the canonical store). No override unlocks this.",
                )
            from .enforcement import hard_protected_edit_authorized

            if not hard_protected_edit_authorized(project_root):
                raise ValueError(
                    f"Hard-protected data file: {relative_path}. Editing the AIDOCS "
                    f"index / gate-state requires the admin-held "
                    f"security.hard_protected authority (role check + escalation).",
                )

        # Self-edit protection: block writes anywhere in the AIDOCS
        # source repo unless dev_mode is on. Design rule 2026-05-03:
        # extended from mcp/server/aidocs_mcp/ only to the WHOLE AIDOCS
        # root (apps/, core/, scripts/, intent_tokens/, gate_messages/,
        # etc.) so the next pentest-conductor cannot break out via an
        # unprotected sibling tree.
        # Exceptions: .MEMORY/* paths have their own gates (GATE_CONFIG_
        # PREFIXES above + DNT sentinel below) so session work flows
        # without dev_mode. Outside the AIDOCS source repo this branch
        # is a no-op (no .MEMORY override needed in user projects).
        rel_lower_self = clean.lower().replace("\\", "/")
        in_aidocs_source = _is_aidocs_source_repo(project_root)
        is_memory_path = rel_lower_self.startswith(".memory/") or rel_lower_self == ".memory"
        # The "whole AIDOCS root" fence fires ONLY for the LIVE install (the tree
        # the RUNNING gate package, _SELF_DIR, executes from). An imported project
        # that merely has the AIDOCS layout (a cloned AIDOCS_PRIVATE, or an ADB
        # builder project on the VPS) is NOT the live install, so it stays
        # editable. The running package itself (_SELF_DIR) is write-locked always.
        try:
            _root_abs = str(Path(project_root).resolve()).replace("\\", "/").lower()
        except (OSError, ValueError):
            _root_abs = ""
        in_live_install = bool(_root_abs) and (
            _SELF_DIR == _root_abs or _SELF_DIR.startswith(_root_abs + "/")
        )
        # Non-runtime carve-out (2026-07-17): tests/, docs/, and scratch/
        # in the AIDOCS source repo are NOT runtime code — the fence exists
        # to stop agents editing the tool they are RUNNING ON, and a worker
        # writing a new test/doc/scratch file cannot alter that runtime.
        # The running package (_SELF_DIR, first two clauses below) and every
        # other source path (apps/, core/, scripts/, ...) stay fail-closed.
        is_non_runtime_path = rel_lower_self.startswith(_SELF_EDIT_NON_RUNTIME_PREFIXES)
        protected_self = (
            abs_lower.startswith(_SELF_DIR + "/")
            or abs_lower == _SELF_DIR
            or (
                in_aidocs_source
                and in_live_install
                and not is_memory_path
                and not is_non_runtime_path
            )
        )
        if protected_self:
            # Self-edit authority is ORDINARY authenticated ADMIN authority
            # (#404 excised the dev-flavour term; #434 fixed the plumbing):
            # editing AIDOCS source is permitted ONLY when project_root IS the
            # canonical AIDOCS source repo AND the caller holds authenticated
            # admin authority (operator token OR an approved host-session
            # binding, resolved through project_authority — fail-closed). A
            # bound admin (conductor or an authorized worker) may edit; an
            # unauthenticated caller cannot. On a non-source install, nobody.
            from .enforcement import dev_mode_authorized

            if not dev_mode_authorized(project_root):
                scope_msg = (
                    "AIDOCS source repo (entire project root)"
                    if in_aidocs_source and not abs_lower.startswith(_SELF_DIR + "/")
                    else "AIDOCS MCP server source"
                )
                raise ValueError(
                    f"AIDOCS self-edit blocked: {relative_path}. Path is in "
                    f"{scope_msg}; editing AIDOCS source requires an authenticated "
                    f"ADMIN operator (dashboard login or an approved host-session "
                    f"binding). Sign in / bind this session, then retry.",
                )

        # DO NOT TOUCH gate — protected files are edit-locked for sub-agents
        # without explicit grant + forced pair-file reads. Conductor can
        # edit freely. Sentinel removal is itself a protected op.
        # Spec: .MEMORY/sessions/2026-04-13-repo-and-dashboard-audit/plans/do-not-touch-gate-spec.md
        # #1316: a leased subagent's write target must still sit inside its
        # leased worktree with no link component (checked on the path as
        # written, before resolution hides a link). The engines re-check
        # immediately before each mutation primitive.
        contained = _containment_refusal(project_root / clean)
        if contained:
            raise ValueError(contained)
        _check_protected_file(abs_path, clean, project_root)

    return abs_path


def _check_sensitive(path: str) -> None:
    """Block edits to sensitive files (credentials, keys, env)."""
    lower = path.lower()
    for pattern in SENSITIVE_PATTERNS:
        if pattern in lower:
            raise ValueError(
                f"Refusing to operate on potentially sensitive file: {path}. "
                f"Matched pattern: {pattern}",
            )


def _ensure_pair_files_read(
    project_root: Path,
    protected_path: str,
    pair_paths: list[str],
    read_tracker: list[str] | set[str] | tuple[str, ...],
) -> None:
    """Refuse an edit to a protected file until every pair file named in
    its sentinel header has been read this turn.

    The `Pair files:` block lists sibling modules that must be understood
    as a group. Skipping them risks half-informed edits that violate an
    invariant held across the pair. The per-turn read tracker
    (`get_turn_read_files`) records every file a caller has opened via
    ai_get_lines; this helper refuses the write when any entry is
    missing.

    `project_root` is accepted for symmetry with the sibling gate helpers
    even though this check is purely against the declared pair paths and
    the turn read set — both already rel-path-normalized.
    """
    if not pair_paths:
        return
    reads = {str(p).replace("\\", "/").strip() for p in read_tracker if p}
    missing = [p for p in pair_paths if p.replace("\\", "/").strip() not in reads]
    if missing:
        raise ValueError(
            f"protected file {protected_path}: pair-file context missing — read its "
            f"header's pair files first ({', '.join(missing)}) via ai_get_lines, then retry.",
        )


def _check_protected_file(abs_path: Path, relative_path: str, project_root: Path) -> None:
    """DO NOT TOUCH gate at the write site (the sentinel is an ATTENTION
    header + a SUBAGENT ban, see dnt_edit_gate).

    * LANE worker (a full headless agent, NOT a subagent): needs a grant
      issued by its CONDUCTOR for this exact path, requested over XAACP (the
      conductor approves or escalates to the operator). The
      conductor-grant mechanism is #1292's bubble-up model and not built yet:
      the hook point dnt_edit_gate.lane_attention_grant() answers False, so a
      lane's edit is refused with the XAACP route named. The declared pair
      files must still be read first (actionable pair-list message first).
    * Claude Code subagent: refused. The MCP server cannot see the host's
      agent_id, so the host hook refuses it at PreToolUse (which fires for MCP
      edit tools too); here a caller whose seat is not POSITIVELY the main
      agent (subagent principal, unresolved principal, failed lookup) is
      refused (fail closed).
    * MAIN agent (resolved main/conductor principal): allowed; audited.

    All of this is dnt_edit_gate.decide -- the SAME predicate the native gate
    and the MCP hook use; only the lane's pair-read duty is added here.

    A target is a sentinel file (current header), or an ABSENT path an
    ai_protect registry row names (registry asked before existence, so a
    re-creation counts); a registered worktree copy maps back to the repo
    path. Sentinel REMOVAL stays a separate refusal (_would_remove_sentinel).

    Called from `_resolve_path(write=True)` AFTER self-edit and gate-config
    checks. Reads are unaffected (only write paths reach this function).
    """
    from . import dnt_edit_gate as _dnt
    from .protected_file import parse_pair_files
    from .protected_file_runtime import get_turn_read_files, is_sub_agent_call

    norm_rel = relative_path.replace("\\", "/")
    target = _dnt.dnt_target(project_root, abs_path, norm_rel)
    if target is None:
        return

    if is_sub_agent_call() and abs_path.is_file():
        # A lane's pair-file context runs before the grant check so a caller
        # missing context gets the actionable pair-list message first.
        try:
            pairs = parse_pair_files(abs_path.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            pairs = []
        _ensure_pair_files_read(project_root, norm_rel, pairs, get_turn_read_files())

    # THE one predicate (shared with the native gate and the MCP hook).
    verdict = _dnt.decide(project_root, abs_path, norm_rel, tool="aidocs_edit", audit_main=True)
    if verdict is not None and not verdict.allowed:
        raise ValueError(verdict.reason)


def _would_remove_sentinel(abs_path: Path, new_content: str) -> bool:
    """Return True iff replacing abs_path with new_content would strip
    the DO NOT TOUCH sentinel from a previously-protected file.

    Used by str_replace / edit_lines / batch edits to detect (and refuse)
    attempts to silently un-protect a file by deleting its header before
    editing the body.
    """
    if not abs_path.is_file():
        return False
    from .protected_file import has_protection_sentinel

    try:
        old = abs_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    was_protected = has_protection_sentinel(old)
    if not was_protected:
        return False
    will_be_protected = has_protection_sentinel(new_content)
    return not will_be_protected


def _strip_razor_comments_and_strings(text: str) -> str:
    """Best-effort scrub of Razor comments, string literals, and inline
    <script>/<style> bodies so brace-counting doesn't false-positive on
    `{` / `}` inside them. Used by _check_razor_syntax. Conservative:
    when in doubt, strip more aggressively (false-negatives in brace-
    balance are preferable to false-positives that refuse legitimate
    edits).

    Strips:
      - @* ... *@ Razor comments
      - <!-- ... --> HTML comments
      - <script ...>...</script> bodies (JS uses {} for blocks/objects)
      - <style ...>...</style> bodies (CSS uses {} for selectors)
      - "..." double-quoted strings (with backslash-escape)
      - '...' single-quoted strings (with backslash-escape)

    The script/style scrub strips ONLY the body (between the open and
    close tags), not the tags themselves — so the surrounding HTML
    structure is preserved.

    Preserves line structure (replaces with spaces) so error line
    numbers from downstream parsers still make sense.
    """
    import re as _re

    chars = list(text)

    def _wipe_range(start: int, end: int) -> None:
        for i in range(start, end):
            if chars[i] != "\n":
                chars[i] = " "

    # Strip in order: comments first (so script/style tags inside
    # comments don't confuse the body scrubber), then script/style
    # bodies, then strings (which still appear inside Razor C# blocks
    # we DO want to brace-count, so do them last on whatever remains).
    rebuild = "".join(chars)
    for pattern, flags in [
        (r"@\*.*?\*@", _re.DOTALL),
        (r"<!--.*?-->", _re.DOTALL),
    ]:
        for m in _re.finditer(pattern, rebuild, flags):
            _wipe_range(m.start(), m.end())
        rebuild = "".join(chars)

    # <style>...</style> bodies are pure CSS — wipe the whole body.
    # CSS has no Razor preprocessing in practice (Razor doesn't expand
    # @ inside <style> the way it does in <script>; CSS @media/@import
    # use @ for their own grammar, which would false-positive any
    # transition detector anyway).
    pattern = (
        r"(<\s*style\b[^>]*>)"
        r"(.*?)"
        r"(<\s*/\s*style\s*>)"
    )
    for m in _re.finditer(pattern, rebuild, _re.DOTALL | _re.IGNORECASE):
        _wipe_range(m.start(2), m.end(2))
    rebuild = "".join(chars)

    # <script>...</script> bodies are mixed Razor + JS. Wipe ONLY the
    # JS-only spans, leave Razor transitions intact so the brace
    # counter still sees them. Common patterns to preserve:
    #   @{ ... }                        — code blocks
    #   @if (...) { ... }               — control flow (and @for, @foreach, @while, @switch)
    #   @Model.X / @ViewBag.X / @JsT(...) / @Html.Raw(...) — expressions
    #   @* ... *@                       — comments (already stripped above)
    # Implementation: find spans of Razor transitions inside each
    # script body via a scanner; everything else inside the body gets
    # wiped. Conservative: only the JS-only parts lose their braces;
    # mixed false-positives degrade to "leave intact" rather than
    # "wipe legit Razor."
    pattern = (
        r"(<\s*script\b[^>]*>)"
        r"(.*?)"
        r"(<\s*/\s*script\s*>)"
    )
    for m in _re.finditer(pattern, rebuild, _re.DOTALL | _re.IGNORECASE):
        body_start, body_end = m.start(2), m.end(2)
        body = rebuild[body_start:body_end]
        # Find Razor transition spans inside the body. Their absolute
        # positions get added to the keep-list; everything else gets
        # wiped.
        keep_ranges: list[tuple[int, int]] = []
        i = 0
        n = len(body)
        while i < n:
            if body[i] == "@":
                if i + 1 < n and body[i + 1] == "{":
                    # @{ ... } — depth-counted block.
                    depth = 1
                    j = i + 2
                    while j < n and depth > 0:
                        if body[j] == "{":
                            depth += 1
                        elif body[j] == "}":
                            depth -= 1
                            if depth == 0:
                                break
                        j += 1
                    keep_ranges.append((i, j + 1))
                    i = j + 1
                    continue
                # @if/@for/@foreach/@while/@switch followed by ( ... ) { ... }
                kw_match = _re.match(
                    r"@(if|for|foreach|while|switch)\b",
                    body[i:],
                )
                if kw_match:
                    end = i + kw_match.end()
                    # Skip to opening paren
                    while end < n and body[end] != "(":
                        end += 1
                    if end < n and body[end] == "(":
                        # Match parens
                        depth = 1
                        end += 1
                        while end < n and depth > 0:
                            if body[end] == "(":
                                depth += 1
                            elif body[end] == ")":
                                depth -= 1
                            end += 1
                        # Skip whitespace, then match { ... }
                        while end < n and body[end].isspace():
                            end += 1
                        if end < n and body[end] == "{":
                            depth = 1
                            end += 1
                            while end < n and depth > 0:
                                if body[end] == "{":
                                    depth += 1
                                elif body[end] == "}":
                                    depth -= 1
                                    if depth == 0:
                                        end += 1
                                        break
                                end += 1
                    keep_ranges.append((i, end))
                    i = end
                    continue
                # @expr or @Html.Raw(...) — single expression, stop at
                # whitespace / quote / non-identifier. Best-effort.
                j = i + 1
                # Eat dotted identifier path
                while j < n and (body[j].isalnum() or body[j] in "._"):
                    j += 1
                # Optional (...) call
                if j < n and body[j] == "(":
                    depth = 1
                    j += 1
                    while j < n and depth > 0:
                        if body[j] == "(":
                            depth += 1
                        elif body[j] == ")":
                            depth -= 1
                        j += 1
                keep_ranges.append((i, j))
                i = j
                continue
            i += 1
        # Wipe everything in body NOT in keep_ranges.
        keep_ranges.sort()
        cursor = 0
        for ks, ke in keep_ranges:
            if ks > cursor:
                _wipe_range(body_start + cursor, body_start + ks)
            cursor = max(cursor, ke)
        if cursor < n:
            _wipe_range(body_start + cursor, body_start + n)
    rebuild = "".join(chars)

    # String + char literals last (after script/style bodies are wiped).
    # A regex can't model C# string forms — verbatim @"..." (where "" is an
    # escaped quote and \ is LITERAL) and raw """...""" (arbitrary quote
    # fence) — so a hand-written scanner owns the string boundaries. Getting
    # this wrong leaks a brace out of a string and corrupts the @{ } block
    # boundary the caller depth-matches on.
    _wipe_csharp_literals_in_place(rebuild, _wipe_range)

    return "".join(chars)


def _csharp_char_literal_end(text: str, i: int, end: int) -> int | None:
    """End of the C# char literal opening at ``text[i] == "'"``, or None.

    A char literal is short (``'x'``, ``'\\''``, ``'\\u0041'``) and never
    spans a line. Anything else is not a char literal — in a Razor file it
    is usually an apostrophe in markup text (``Don't``), and reading it as
    a literal would swallow everything up to the next apostrophe.
    """
    k = i + 1
    limit = min(end, i + 14)
    while k < limit:
        c = text[k]
        if c == "\n":
            return None
        if c == "\\":
            k += 2
            continue
        if c == "'":
            return k + 1
        k += 1
    return None


def _csharp_literal_end(text: str, i: int, end: int, *, comments: bool = True) -> int | None:
    """End index of the C# literal (or comment) starting at ``text[i]``.

    Returns None when no literal starts at ``i``. ONE lexer for every Razor
    layer: the L1 structural walker and the L3 scrubber both use it, so they
    agree on where a string ends. Handles regular ``"..."`` (``\\`` escapes,
    ends at a newline), verbatim ``@"..."`` (``""`` doubles), raw fenced
    strings (3+ quotes), ``'c'`` char literals, and — when ``comments`` —
    ``//`` and ``/* */`` comments.

    Interpolated strings (``$"..."``, ``$@"..."``) follow their quoting rules
    WITHOUT nested-quote holes, deliberately: that is how Razor's own C#
    tokenizer (the default one in the .NET 9 SDK) reads them. In a ``@{ }``
    block ``$"{(x ? "}" : "{")}"`` really does end at the second quote and the
    ``}`` really does close the block — the Razor engine fails to compile it
    (verified with Microsoft.AspNetCore.Razor.Language, 2026-11-14), so this
    lexer must not be smarter than the compiler it stands in for.
    """
    ch = text[i]
    if ch == "/":
        if not comments or i + 1 >= end:
            return None
        if text[i + 1] == "/":
            nl = text.find("\n", i, end)
            return end if nl == -1 else nl
        if text[i + 1] == "*":
            close = text.find("*/", i + 2, end)
            return end if close == -1 else close + 2
        return None
    if ch == "'":
        return _csharp_char_literal_end(text, i, end)
    j = i
    verbatim = False
    if ch == "@":
        verbatim = True
        j += 1
        while j < end and text[j] == "$":
            j += 1
    elif ch == "$":
        while j < end and text[j] == "$":
            j += 1
        if j < end and text[j] == "@":
            verbatim = True
            j += 1
    if j >= end or text[j] != '"':
        return None
    run = 0
    while j + run < end and text[j + run] == '"':
        run += 1
    if run >= 3 and not verbatim:
        close = text.find('"' * run, j + run, end)
        return end if close == -1 else close + run
    if run == 2 and not verbatim:
        return j + 2
    k = j + 1
    while k < end:
        c = text[k]
        if c == "\\" and not verbatim:
            k += 2
            continue
        if c == '"':
            if verbatim and k + 1 < end and text[k + 1] == '"':
                k += 2
                continue
            return k + 1
        if c == "\n" and not verbatim:
            return k
        k += 1
    return end


def _wipe_csharp_literals_in_place(text: str, wipe) -> None:  # type: ignore[no-untyped-def]
    r"""Blank C# string/char-literal spans in ``text`` via ``wipe(start, end)``.

    Literal boundaries come from :func:`_csharp_literal_end` — the same lexer
    the L1 walker uses — so a brace inside a verbatim or raw string never
    leaks out, and L1 and L3 agree on every string boundary. Comments are NOT wiped here:
    this runs over markup too, where ``//`` is a URL, not a comment. ``wipe``
    preserves newlines, so line numbers survive.
    """
    n = len(text)
    i = 0
    while i < n:
        if text[i] in "'\"@$":
            stop = _csharp_literal_end(text, i, n, comments=False)
            if stop is not None:
                wipe(i, stop)
                i = stop
                continue
        i += 1


def _extract_razor_code_blocks(text: str) -> list[tuple[int, str]]:
    """Extract @{ ... } code blocks from Razor source.

    Returns list of (line_number, fragment) tuples. line_number is 1-based
    and points at the line where `@{` opens; fragment is the C# body
    between the matched braces (excluding the @{ and closing }).

    Brace matching is depth-counted on the scrubbed text (comments and
    strings already removed) so braces inside string literals don't
    confuse the walker. If braces don't match, returns the partial list
    captured so far — the brace-balance Layer 1 check will independently
    flag the imbalance.
    """
    scrubbed = _strip_razor_comments_and_strings(text)
    blocks: list[tuple[int, str]] = []
    i = 0
    n = len(scrubbed)
    while i < n - 1:
        if scrubbed[i] == "@" and scrubbed[i + 1] == "@":
            # `@@` is Razor's escaped at sign — `@@{` is markup text.
            i += 2
            continue
        if scrubbed[i] == "@" and scrubbed[i + 1] == "{":
            line = scrubbed.count("\n", 0, i) + 1
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                ch = scrubbed[j]
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            if depth == 0:
                # Use the ORIGINAL text for the fragment (with strings
                # intact) so the C# validator sees real code.
                blocks.append((line, text[i + 2 : j]))
                i = j + 1
                continue
            # Unmatched — Layer 1 will catch the brace imbalance.
            break
        i += 1
    return blocks


_RAZOR_BLOCK_KW_WITH_PAREN = frozenset({"if", "for", "foreach", "while", "switch", "using", "lock"})
_RAZOR_BLOCK_KW_NO_PAREN = frozenset({"do", "try"})
# Directives whose body is C# (class members), not markup.
_RAZOR_CODE_DIRECTIVES = frozenset({"functions", "code"})
# Line directives: everything to end of line is the directive's argument
# (`@model List<Foo>` is a type, not a <Foo> tag; `@attribute [X("a")]`).
_RAZOR_LINE_DIRECTIVES = frozenset(
    {
        "model",
        "inject",
        "page",
        "layout",
        "inherits",
        "namespace",
        "addTagHelper",
        "removeTagHelper",
        "tagHelperPrefix",
        "implements",
        "attribute",
        "typeparam",
        "preservewhitespace",
        "rendermode",
    }
)
_HTML_VOID_ELEMENTS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)
_RAZOR_CONTINUATION_RE = re.compile(r"(else\s+if|else|catch|finally)(?![A-Za-z0-9_])")
_RAZOR_REFUSAL_PREFIX = "Edit would produce invalid Razor — "


class _RazorStructureError(Exception):
    """A structural Razor error found by the L1 walker; ``str()`` is the refusal."""


def _razor_line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


class _RazorWalker:
    """Mode-aware structural walk of Razor source (L1).

    Razor has two modes and the walker tracks both, the way the Razor parser
    does, instead of counting raw braces:

      markup — text, tags and attributes. Braces and quotes are TEXT. Only
               ``@`` transitions matter (``@{``, ``@if (..) {``, ``@(..)``,
               ``@expr``, ``@* *@``); ``@@`` is an escaped at sign and
               ``a@b`` an email. ``<script>``/``<style>`` bodies are raw
               text (JS/CSS braces never count).
      code   — a C# body. Braces count, but only outside C# literals and
               comments (one shared lexer, :func:`_csharp_literal_end`). A
               ``<tag`` at the start of a statement, ``<text>``, ``@:`` and
               ``@<tag`` switch to markup until the element (or line) ends.

    Every error is raised as :class:`_RazorStructureError`.
    """

    def __init__(self, text: str, end: int) -> None:
        self.text = text
        self.end = end
        self.lower = text.lower()

    def fail(self, detail: str) -> None:
        raise _RazorStructureError(_RAZOR_REFUSAL_PREFIX + detail)

    # ── shared pieces ──

    def razor_comment_end(self, i: int) -> int:
        close = self.text.find("*@", i + 2, self.end)
        if close == -1:
            self.fail(f"unclosed @* *@ comment starting at line {_razor_line(self.text, i)}")
        return close + 2

    def balanced(self, i: int, open_ch: str, close_ch: str) -> int | None:
        """``text[i] == open_ch``: index past its C#-matched ``close_ch``, or None."""
        t = self.text
        depth = 0
        k = i
        while k < self.end:
            c = t[k]
            if c in "'\"@$/":
                stop = _csharp_literal_end(t, k, self.end)
                if stop is not None:
                    k = stop
                    continue
            if c == open_ch:
                depth += 1
            elif c == close_ch:
                depth -= 1
                if depth == 0:
                    return k + 1
            k += 1
        return None

    def skip_ws(self, k: int) -> int:
        while k < self.end and self.text[k].isspace():
            k += 1
        return k

    def word_end(self, k: int) -> int:
        while k < self.end and (self.text[k].isalnum() or self.text[k] == "_"):
            k += 1
        return k

    def line_end(self, k: int) -> int:
        nl = self.text.find("\n", k, self.end)
        return self.end if nl == -1 else nl

    # ── code mode ──

    def code_body(self, open_idx: int, unclosed: str, *, region: bool = False) -> int:
        """Walk the C# body whose ``{`` is at ``open_idx``; return its ``}`` index.

        ``region=True`` walks ``text[open_idx:end]`` as an already-open body
        whose end is the region end (no brace of its own).
        """
        t = self.text
        end = self.end
        depth = 1
        k = open_idx if region else open_idx + 1
        stmt = True
        markup_seen = False
        while k < end:
            c = t[k]
            if c.isspace():
                k += 1
                continue
            if c in "'\"$/" or (c == "@" and k + 1 < end and t[k + 1] in '"$'):
                stop = _csharp_literal_end(t, k, end)
                if stop is not None:
                    if c != "/":
                        stmt = False
                    k = stop
                    continue
            if c == "@" and k + 1 < end:
                nxt = t[k + 1]
                if nxt == "*":
                    k = self.razor_comment_end(k)
                    continue
                if nxt == "{":
                    line = _razor_line(t, k)
                    # RZ1010: `@{` while still in code scope. Once markup has
                    # been entered from this body the old walker accepted a
                    # later `@{`; keep that leniency (no new refusals).
                    if not markup_seen:
                        self.fail(
                            f"RZ1010 at line {line}: `@{{` nested inside @if/@for/@foreach/"
                            f"@while/@{{}} body without intervening markup. "
                            f"You're still in code-block scope; drop the `@{{` "
                            f"wrapper."
                        )
                    k = self.code_body(k + 1, f"unclosed @{{ }} block starting at line {line}") + 1
                    stmt = True
                    continue
                if nxt == ":":
                    k = self.markup(k + 2, line_mode=True)
                    markup_seen = True
                    stmt = True
                    continue
                if nxt == "<":
                    k = self.markup_element(k + 1)
                    markup_seen = True
                    stmt = False
                    continue
                k += 1
                stmt = False
                continue
            if c == "{":
                depth += 1
                stmt = True
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return k
                stmt = True
            elif c in ";:":
                stmt = True
            elif c == "<" and stmt and k + 1 < end and (t[k + 1].isalpha() or t[k + 1] in "/!"):
                k = self.markup_element(k)
                markup_seen = True
                stmt = True
                continue
            else:
                stmt = False
            k += 1
        if region:
            return end
        self.fail(unclosed)
        return end

    # ── markup mode ──

    def start_tag(self, k: int) -> tuple[str, int, bool]:
        """``text[k] == "<"`` opens a tag: (lower name, index past ``>``, self-closing)."""
        t = self.text
        end = self.end
        j = k + 1
        while j < end and (t[j].isalnum() or t[j] in "-_:."):
            j += 1
        name = self.lower[k + 1 : j]
        while j < end:
            c = t[j]
            if c == "@":
                j = self.at_sign(j)
                continue
            if c in "\"'":
                j = self.attribute_value(j)
                continue
            if c == ">":
                return name, j + 1, t[j - 1] == "/"
            if c == "<":
                break
            j += 1
        # Not a real tag (`a <b` in text, or unterminated): just the `<`.
        return name, k + 1, True

    def attribute_value(self, j: int) -> int:
        t = self.text
        q = t[j]
        m = j + 1
        while m < self.end:
            c = t[m]
            if c == q:
                return m + 1
            if c == "@":
                m = self.at_sign(m)
                continue
            m += 1
        return j + 1

    def raw_text_end(self, after: int, name: str) -> int | None:
        close = self.lower.find(f"</{name}", after, self.end)
        if close == -1:
            return None
        gt = self.text.find(">", close, self.end)
        return None if gt == -1 else gt + 1

    def markup_element(self, k: int) -> int:
        """Markup entered from code at ``text[k] == "<"``; return where code resumes."""
        t = self.text
        end = self.end
        if t.startswith("<!--", k):
            close = t.find("-->", k + 4, end)
            return self.line_end(k) if close == -1 else close + 3
        if k + 1 < end and t[k + 1] in "!/":
            gt = t.find(">", k, end)
            return self.line_end(k) if gt == -1 else gt + 1
        name, after, self_closing = self.start_tag(k)
        if self_closing or name in _HTML_VOID_ELEMENTS:
            return after
        if name in ("script", "style"):
            body_end = self.raw_text_end(after, name)
            return after if body_end is None else body_end
        try:
            closed = self.markup(after, stop_tag=name)
        except _RazorStructureError:
            closed = None
        if closed is None:
            # No matching end tag: Razor would reject it, but that is not
            # what L1 checks. Resume code at end of line rather than let an
            # unclosed element swallow the body's closing brace.
            return self.line_end(after)
        return closed

    def markup(self, k: int, *, stop_tag: str | None = None, line_mode: bool = False) -> int | None:
        """Walk markup from ``k``.

        Top level: returns the region end. ``stop_tag``: index past the
        matching ``</stop_tag>`` (same-name nesting counted), None if never
        closed. ``line_mode`` (``@:``): index of the end of the line.
        """
        t = self.text
        end = self.end
        depth = 1
        while k < end:
            c = t[k]
            if line_mode and c == "\n":
                return k
            if c == "@":
                k = self.at_sign(k)
                continue
            if c == "<" and k + 1 < end:
                nxt = t[k + 1]
                if nxt == "/":
                    j = k + 2
                    while j < end and (t[j].isalnum() or t[j] in "-_:."):
                        j += 1
                    if stop_tag is not None and self.lower[k + 2 : j] == stop_tag:
                        depth -= 1
                        if depth == 0:
                            gt = t.find(">", j, end)
                            return end if gt == -1 else gt + 1
                    k = j
                    continue
                if nxt.isalpha():
                    name, after, self_closing = self.start_tag(k)
                    if name in ("script", "style") and not self_closing:
                        body_end = self.raw_text_end(after, name)
                        if body_end is not None:
                            k = body_end
                            continue
                    if stop_tag is not None and name == stop_tag and not self_closing:
                        depth += 1
                    k = after
                    continue
            k += 1
        if stop_tag is not None:
            return None
        return end

    def at_sign(self, k: int) -> int:
        """``text[k] == "@"`` in markup: escape, email, or a transition."""
        t = self.text
        if k + 1 < self.end and t[k + 1] == "@":
            return k + 2
        if k > 0 and t[k - 1].isalnum():
            return k + 1
        return self.transition(k)

    # ── transitions (from markup) ──

    def transition(self, k: int) -> int:
        t = self.text
        end = self.end
        if k + 1 >= end:
            return k + 1
        nxt = t[k + 1]
        line = _razor_line(t, k)
        if nxt == "*":
            return self.razor_comment_end(k)
        if nxt == "{":
            return self.code_body(k + 1, f"unclosed @{{ }} block starting at line {line}") + 1
        if nxt == "(":
            close = self.balanced(k + 1, "(", ")")
            if close is None:
                self.fail(f"unclosed @( ) expression starting at line {line}")
                return end
            return close
        if not (nxt.isalpha() or nxt == "_"):
            return k + 1
        j = self.word_end(k + 1)
        word = t[k + 1 : j]
        if word in _RAZOR_BLOCK_KW_WITH_PAREN or word in _RAZOR_BLOCK_KW_NO_PAREN:
            return self.keyword_block(k, word, line)
        if word in _RAZOR_CODE_DIRECTIVES:
            m = self.skip_ws(j)
            if m < end and t[m] == "{":
                unclosed = f"unclosed @{word} {{ }} block starting at line {line}"
                return self.code_body(m, unclosed) + 1
            return j
        if word in _RAZOR_LINE_DIRECTIVES:
            return self.line_end(j)
        if word in ("section", "else", "catch", "finally", "await"):
            # `@section Name { ... }` body is markup and its braces are
            # text to this walker (unchanged behaviour); `@await` is
            # followed by markup-level text the walker does not judge.
            return j
        return self.implicit_expression(j)

    def implicit_expression(self, k: int) -> int:
        """``@a.b(c)[d]?.e`` — past the identifier at ``k``, consume the rest."""
        t = self.text
        end = self.end
        while k < end:
            c = t[k]
            if c in "([":
                close = self.balanced(k, c, ")" if c == "(" else "]")
                if close is None:
                    return k
                k = close
                continue
            nxt_at = k + 1
            if c == "?" and k + 1 < end and t[k + 1] == ".":
                nxt_at = k + 2
            elif c != ".":
                break
            if nxt_at < end and (t[nxt_at].isalpha() or t[nxt_at] == "_"):
                k = self.word_end(nxt_at)
                continue
            break
        return k

    def keyword_block(self, k: int, word: str, line: int) -> int:
        t = self.text
        end = self.end
        j = self.skip_ws(k + 1 + len(word))
        if word in _RAZOR_BLOCK_KW_WITH_PAREN:
            if j < end and t[j] == "(":
                close = self.balanced(j, "(", ")")
                if close is None:
                    self.fail(f"unclosed ( in @{word} ( ) starting at line {line}")
                    return end
                j = self.skip_ws(close)
            elif word == "using":
                return self.line_end(j)
        if j >= end or t[j] != "{":
            return j
        j = self.code_body(j, f"unclosed @{word} {{ }} block starting at line {line}") + 1
        while True:
            m = self.skip_ws(j)
            match = _RAZOR_CONTINUATION_RE.match(t, m, end)
            if match is None:
                break
            kw = match.group(1)
            cont = "else if" if kw.startswith("else") and kw != "else" else kw
            cont_line = _razor_line(t, m)
            m = self.skip_ws(match.end())
            if m < end and t[m] == "(":
                close = self.balanced(m, "(", ")")
                if close is None:
                    self.fail(f"unclosed ( in {cont} ( ) at line {cont_line}")
                    return end
                m = self.skip_ws(close)
            if m >= end or t[m] != "{":
                return m
            j = self.code_body(m, f"unclosed {cont} {{ }} block at line {cont_line}") + 1
        if word == "do":
            m = self.skip_ws(j)
            if t.startswith("while", m):
                m = self.skip_ws(m + 5)
                if m < end and t[m] == "(":
                    close = self.balanced(m, "(", ")")
                    if close is not None:
                        j = close
        return j


def _razor_brace_balance_walk(text: str) -> str | None:
    """Razor-aware brace balance + structural rule check (L1).

    Catches, by walking Razor's two modes (see :class:`_RazorWalker`):
      - unclosed @{ }, @if/@for/@foreach/@while/@switch/@using/@lock,
        @do/@try (+ else/catch/finally), @functions/@code bodies
      - unclosed @* *@ comments and @( ) expressions
      - unclosed ( in an @if/@for/... condition
      - RZ1010 — @{} nested inside a code body with no markup in between

    A brace inside a C# string, char, comment, or inside markup text,
    attributes, ``<script>``/``<style>`` bodies is never counted. A stray
    ``}`` in markup is text (Razor renders it).
    """
    return _walk_razor(text, 0, len(text), in_code_block=False)


def _walk_razor(
    text: str,
    start: int,
    end: int,
    *,
    in_code_block: bool,
) -> str | None:
    """Walk text[start:end]; return the first structural error or None.

    in_code_block=True walks the region as the inside of an already-open
    C# body (an ``@{`` there is RZ1010); False walks it as markup.
    """
    walker = _RazorWalker(text, end)
    try:
        if in_code_block:
            walker.code_body(start, "", region=True)
        else:
            walker.markup(start)
    except _RazorStructureError as exc:
        return str(exc)
    return None


_RAZOR_MARKUP_LINE_RE = re.compile(r"(?m)^[ \t]*<[ \t]*[A-Za-z/!]")
_RAZOR_LITERAL_LINE_RE = re.compile(r"(?m)^[ \t]*@:")
_RAZOR_TEXT_TAG_RE = re.compile(r"<[ \t]*/?[ \t]*text[ \t]*>", re.IGNORECASE)
_RAZOR_TEMPLATE_RE = re.compile(r"@<[A-Za-z]")


def _razor_fragment_has_markup_transition(fragment: str) -> bool:
    """Does this @{ } body transition back into markup? (#811)

    A Razor code block is not pure C#. These are all legal inside one
    and are all rejected by every C# parser:

        @{ if (x) { <p>hi</p> } }     markup element on its own line
        @{ <text>literal</text> }     the Razor <text> escape
        @{ @: literal line }          the Razor @: escape
        @{ Func<T, object> f = @<p>x</p>; }   a templated Razor delegate

    When any of them is present the fragment is mixed Razor, so the C#
    parser is not entitled to a verdict on it and Layer 3 skips it.

    Deliberately anchored to LINE STARTS for the element form. A bare
    `<` is not enough — `a < b` and `List<string>` are ordinary C# and
    must keep being validated. Markup transitions inside a code block
    begin a line in every real-world Razor file; generic type arguments
    and comparisons do not. Erring toward "this is C#" keeps genuine
    syntax errors caught; the narrow miss (markup opened mid-line after
    C# code) degrades to the old behaviour for that one fragment only.
    """
    if _RAZOR_TEXT_TAG_RE.search(fragment):
        return True
    if _RAZOR_LITERAL_LINE_RE.search(fragment):
        return True
    # `@<` is never C# (a C# `@` prefixes an identifier or a string).
    if _RAZOR_TEMPLATE_RE.search(fragment):
        return True
    return bool(_RAZOR_MARKUP_LINE_RE.search(fragment))


def _check_razor_syntax(text: str) -> str | None:
    """Razor (.cshtml) validation. Returns error string or None.

    Three layers:
      L1: Razor-aware brace balance walker (only counts braces inside
          Razor transitions; ignores HTML markup and attributes).
          Catches unclosed @if/@foreach/@switch/@{} blocks.
      L2: whole-file verdict from the Razor-aware backend, reached via
          the extension hint (#811). Today that backend answers
          "razor validate not supported; outline-only" — ok, fail
          open. It is wired anyway so a real Razor verdict starts
          flowing the moment the backend can give one.
      L3: extract @{ ... } code blocks and validate each as a C#
          method body via csharp_edit_validator. Catches missing
          semicolons, bad expressions, etc. inside Razor code blocks.

    L3 IS NOT ALLOWED TO JUDGE MARKUP (#811). A Razor code block may
    legally transition back into markup — ``<p>x</p>``, ``<text>``,
    ``@:`` — and every C# parser rejects all three. Roslyn refusing
    ``@section Styles { <link /> }`` with CS1014 was not Roslyn being
    wrong; it was Roslyn being asked the wrong question, and the
    resulting refusal was whole-file and atomic, so ONE such construct
    made an entire file uneditable through every governed write path.
    Fragments containing a markup transition are therefore SKIPPED
    rather than refused: fail open on what this parser was never
    entitled to decide, keep judging what it was.

    Skipped intentionally:
      - HTML structure (Razor is permissive)
      - tag helpers (.NET-build-time territory)
    """
    # Layer 1 — Razor-aware brace balance.
    l1_err = _razor_brace_balance_walk(text)
    if l1_err is not None:
        return l1_err

    try:
        from .csharp_edit_validator import validate_csharp_content
    except ImportError:
        # tree-sitter-c-sharp is a hard dep per #52; this branch is
        # defensive only. Per #57 we fail closed when the validator
        # itself can't load.
        return (
            "Edit would produce unvalidatable Razor — csharp_edit_validator "
            "import failed; refusing to fail-open per #57."
        )

    # Layer 2 — whole-file verdict from the Razor-aware backend, via the
    # extension hint (#811). Reuses the same bridge the outline path
    # uses; no rival Razor detector. Today this is a documented no-op
    # (ok=True, parser names itself as outline-only), so it costs one
    # cheap round-trip and buys the wiring for the day it isn't.
    whole = validate_csharp_content(text, ext=".cshtml")
    if not whole.get("ok"):
        errs = whole.get("error_nodes") or []
        parser = whole.get("parser") or "unknown parser"
        if errs:
            first = errs[0]
            return (
                f"Edit would produce invalid Razor — {parser} reports "
                f"line {first.get('line', '?')}, col {first.get('column', '?')}: "
                f"{(first.get('text') or '').strip()[:120]}"
            )
        return f"Edit would produce invalid Razor — refused by {parser}"

    # Layer 3 — validate each @{ ... } block as a C# method body.
    blocks = _extract_razor_code_blocks(text)
    if not blocks:
        return None
    for line_num, fragment in blocks:
        # #811: a Razor code block may transition back into markup, and
        # a C# parser is not entitled to judge that. Skip — fail open —
        # rather than refuse the whole file for a construct that was
        # never C# in the first place.
        if _razor_fragment_has_markup_transition(fragment):
            continue
        # Wrap fragment in a synthetic class+method so the C# validator
        # sees a complete compilation unit. Top-of-file scaffolding adds
        # 3 lines; subtract from any error line to map back to .cshtml.
        SCAFFOLD_PREFIX_LINES = 3
        wrapped = (
            f"namespace _AidocsRazorScaffold;\nclass _F {{\n  void _M() {{\n{fragment}\n  }}\n}}\n"
        )
        result = validate_csharp_content(wrapped, ext=".cs")
        if not result.get("ok"):
            errs = result.get("error_nodes") or []
            parser = result.get("parser") or "unknown parser"
            if errs:
                first = errs[0]
                inner_line = first.get("line", 1)
                # Map scaffold line back to .cshtml line.
                cshtml_line = max(
                    line_num,
                    line_num + (int(inner_line) - SCAFFOLD_PREFIX_LINES),
                )
                return (
                    f"Edit would produce invalid Razor — C# error in "
                    f"@{{ }} block at .cshtml line ~{cshtml_line} "
                    f"(judged by {parser}): "
                    f"unexpected `{(first.get('text') or '').strip()[:80]}`"
                )
            return (
                f"Edit would produce invalid Razor — C# error in @{{ }} block "
                f"(judged by {parser})"
            )

    return None


def _check_syntax(abs_path: Path, text: str) -> str | None:
    """Validate an edited file before write. Mojibake screen runs on ALL
    file types (encoding integrity is language-agnostic); the syntax
    screens below are per-language."""
    mojibake_err = _detect_mojibake(text, str(abs_path))
    if mojibake_err:
        return mojibake_err
    suffix = abs_path.suffix.lower()

    if suffix in {".js", ".cjs", ".mjs"}:
        tmp_suffix = suffix if suffix in {".cjs", ".mjs"} else ".js"
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                "w",
                encoding="utf-8",
                suffix=tmp_suffix,
                delete=False,
            ) as handle:
                handle.write(text)
                tmp_path = Path(handle.name)
            # #345: routed through audited_run (ledger row per spawn); kwargs UNCHANGED.
            from .fixed_reader_contracts import trusted_node
            from .shell_egress_service import audited_run
            from .tenant_command_authority import web_gate_originated

            node = trusted_node(web=web_gate_originated())
            if node is None:
                raise FileNotFoundError("node")
            proc = audited_run(
                [node, "--check", str(tmp_path)],
                fingerprint=("file_ops.py", "_check_syntax", "subprocess.run"),
                reason="js-syntax-check",
                run=lambda *a, **kw: subprocess.run(*a, **kw),
                capture_output=True,
                text=True,
                timeout=15,
                creationflags=_WIN_NO_WINDOW,
            )
            if proc.returncode == 0:
                return None
            detail = (proc.stderr or proc.stdout or "").strip()
            # ONLY a genuine parse failure (node prints a SyntaxError) is an
            # invalid-JS verdict. A node CRASH — OOM / killed / empty output,
            # e.g. node v24 failing to reserve its V8 address space inside a
            # constrained request subprocess — is NOT a syntax verdict and must
            # NOT false-block a valid edit. Fall through to the tree-sitter check
            # below instead. (Reproduced via the real /v1/mcp endpoint: a trivially
            # valid `console.log('ok')` .js was refused because node exited
            # non-zero with empty stderr — a crash, not a SyntaxError.)
            if "SyntaxError" in detail:
                return f"Edit would produce invalid JavaScript — {detail}"
            # node could not actually validate — defer to tree-sitter.
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass
        finally:
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except Exception:
                    pass

    # Try tree-sitter next — covers JS/TS/JSON and other supported languages.
    try:
        from .tree_sitter_service import check_syntax as ts_check

        result = ts_check(abs_path, text)
        if result is not None:
            return f"Edit would produce invalid code — {result}"
    except ImportError:
        pass

    if suffix == ".py":
        import ast as _ast

        try:
            _ast.parse(text)
        except SyntaxError as e:
            return f"Edit would produce invalid Python — SyntaxError at line {e.lineno or '?'}: {e.msg or 'unknown'}"

    elif suffix == ".json":
        import json as _json

        try:
            _json.loads(text)
        except _json.JSONDecodeError as e:
            return f"Edit would produce invalid JSON — {e.msg} at line {e.lineno}, col {e.colno}"

    elif suffix == ".toml":
        try:
            import tomllib
        except ImportError:
            try:
                import tomli as tomllib  # type: ignore[no-redef]
            except ImportError:
                return None
        try:
            tomllib.loads(text)
        except Exception as e:
            return f"Edit would produce invalid TOML — {e}"

    elif suffix in (".yaml", ".yml"):
        try:
            import yaml

            yaml.safe_load(text)
        except ImportError:
            return None
        except yaml.YAMLError as e:
            return f"Edit would produce invalid YAML — {e}"

    # HTML is deliberately NOT here: it is not XML (DOCTYPE, void elements,
    # unquoted attributes), so an XML parser refuses valid pages. HTML is
    # error-tolerant by spec and has no strict parse verdict to enforce.
    elif suffix in (".xml", ".csproj", ".resx", ".config"):
        import xml.etree.ElementTree as _ET

        try:
            _ET.fromstring(text)
        except _ET.ParseError as e:
            return f"Edit would produce invalid XML — {e}"

    elif suffix == ".cs":
        # #66 (2026-04-27): C# AST validation via the dedicated
        # csharp_edit_validator (tree-sitter-c-sharp, hard dep per #52).
        # tree_sitter_service.check_syntax intentionally excludes .cs to
        # avoid grammar-version lag rejecting modern-but-valid code, but
        # the dedicated validator's grammar is pinned + tested against
        # C# 11/12 features (file-scoped namespace, primary constructor,
        # collection expression). Wire it in so writers actually catch
        # missing semicolons / mismatched braces / unterminated blocks.
        from .csharp_edit_validator import validate_csharp_content

        # #811: the language hint is explicit here. .cs IS C#, so this
        # path is unchanged in behaviour — a genuinely broken .cs is
        # still refused. The hint exists so the RAZOR branch below can
        # say something different, not so this one can say less.
        result = validate_csharp_content(text, ext=".cs")
        if not result.get("ok"):
            errs = result.get("error_nodes") or []
            parser = result.get("parser") or "unknown parser"
            if errs:
                first = errs[0]
                return (
                    f"Edit would produce invalid C# — line "
                    f"{first.get('line', '?')}, col "
                    f"{first.get('column', '?')} "
                    f"(judged by {parser}): "
                    f"unexpected `{(first.get('text') or '').strip()[:80]}`"
                )
            return f"Edit would produce invalid C# (judged by {parser})"

    elif suffix == ".cshtml":
        # #67 (2026-04-27): Razor validation. Two layers:
        #   L1 — brace balance across the whole file (catches unclosed
        #        @if/@foreach/@switch/@{} blocks and stray }).
        #   L2 — extract @{ ... } code blocks and validate each as C#
        #        via the #52 hardened csharp_edit_validator.
        # Deliberately skip @if(...) / @expr / @model / tag helpers —
        # those need finer parsing; defer until real bugs hit them.
        # HTML structure (unclosed tags etc.) is NOT validated — Razor
        # is permissive about that by design.
        razor_err = _check_razor_syntax(text)
        if razor_err is not None:
            return razor_err

    return None


def _validate_write(
    project_root: Path,
    abs_path: Path,
    *,
    before: str,
    after: str,
) -> str | None:
    """The write-path validation contract: syntax, then the Ruff edit gate.

    ``before`` is the SAME snapshot ``after`` was built from ("" for a create),
    never a second disk read, so the Ruff gate compares exactly what this
    writer changed. Every writer routes through here; ``_check_syntax`` keeps
    its two-argument shape (tests and the switch barrier patch it by name).
    """
    try:
        after.encode("utf-8")
    except UnicodeEncodeError as exc:
        # Unencodable text (e.g. a lone surrogate) used to escape from the
        # syntax checker as an exception; it is a refused write, reported as
        # such before anything is written (r0b2 5237ae63-e75 BR2).
        return f"content is not encodable as UTF-8: {exc}"
    syntax_err = _check_syntax(abs_path, after)
    if syntax_err:
        return syntax_err
    from .ruff_edit_gate import check_edit

    result = check_edit(project_root=project_root, target=abs_path, before=before, after=after)
    if result.refused:
        return result.refusal_message()
    return None


def _split_new_content_lines(new_content: str) -> list[str]:
    """Split replacement text into lines, byte-for-byte (#476b, War T/W).

    ``"foo\\n".split("\\n")`` yields ``["foo", ""]`` — the trailing newline
    became a spurious blank line on every line-mode edit whose content ended
    with ``\\n`` (the natural way agents ship line blocks). One trailing
    newline is the LINE TERMINATOR, not an extra empty line; strip exactly
    one before splitting. Empty string still means "delete the range".
    """
    if new_content == "":
        return []
    body = new_content[:-1] if new_content.endswith("\n") else new_content
    return body.split("\n")


def _read_file_lines(abs_path: Path) -> list[str]:
    """Read a file and return its lines (no trailing newline stripping)."""
    if not abs_path.is_file():
        raise FileNotFoundError(f"File not found: {abs_path}")

    size = abs_path.stat().st_size
    if size > MAX_FILE_SIZE:
        raise ValueError(f"File too large ({size:,} bytes, max {MAX_FILE_SIZE:,}): {abs_path.name}")

    text = abs_path.read_text(encoding="utf-8", errors="replace")
    return text.splitlines()


def _file_ends_with_newline(abs_path: Path) -> bool:
    """Return whether the file currently ends with a newline byte."""
    data = abs_path.read_bytes()
    return data.endswith(b"\n") if data else False


def _detect_eol_style(abs_path: Path) -> str:
    """The line ending a file already uses, read from its raw bytes (#14).

    "\\r\\n" when the file contains a CRLF, the same test the replace writers
    use; otherwise "\\n". A missing or unreadable file is "\\n": .gitattributes
    says eol=lf, so a new file starts LF.
    """
    try:
        return "\r\n" if b"\r\n" in abs_path.read_bytes() else "\n"
    except OSError:
        return "\n"


def _lines_text(abs_path: Path, lines: list[str], *, final_newline: bool) -> str:
    # #14: keep the file's own ending style and write it verbatim (newline="").
    # The default text mode replaced every "\n" with os.linesep, so on Windows
    # an LF file came back CRLF after any line-based edit.
    eol = _detect_eol_style(abs_path)
    text = eol.join(lines)
    if final_newline and lines:
        text += eol
    return text


def _containment_refusal(path: Path) -> str:
    """#1316 check-at-use: '' unless a leased subagent's write placement is
    active and ``path`` -- as it is about to be touched, link components
    included -- leaves the leased worktree. Called immediately before each
    filesystem mutation primitive (mkdir, write, rollback write)."""
    from .write_placement import write_containment_error

    return write_containment_error(path)


def _write_lines(abs_path: Path, lines: list[str], *, final_newline: bool) -> None:
    refusal = _containment_refusal(abs_path)
    if refusal:
        raise ValueError(refusal)
    abs_path.write_text(_lines_text(abs_path, lines, final_newline=final_newline), encoding="utf-8", newline="")


def _rollback_batch(done: list[tuple[str, Path, bytes | None]]) -> tuple[list[str], list[str]]:
    """Restore every already-written batch target to its prior bytes (a target
    that did not exist is removed), newest first, each restore re-checked for
    containment immediately before it runs. Returns (rolled_back, not_rolled_back)."""
    rolled: list[str] = []
    stuck: list[str] = []
    for canonical, abs_path, original in reversed(done):
        if _containment_refusal(abs_path):
            stuck.append(canonical)
            continue
        try:
            if original is None:
                abs_path.unlink(missing_ok=True)
            else:
                abs_path.write_bytes(original)
            rolled.append(canonical)
        except OSError:
            stuck.append(canonical)
    return rolled, stuck


def _apply_batch_writes(writes: list[tuple[str, Path, bytes]]) -> dict[str, object] | None:
    """Write every ``(canonical_path, abs_path, new_bytes)``, in order. Called
    only after EVERY file's final content validated, so a syntax failure can
    no longer leave earlier files written (r0b2 66a50b92-ccb).

    Each file is written IN PLACE, exactly as before (same inode, mode, ACL
    and owner). Deliberately minimal (r0b2 aab6aa79-92b): no temp-file swap.
    If an I/O error stops the batch at file k, files 1..k-1 ARE written and
    the receipt says so (partially_applied); file k may be partly written
    (failed_path). Not atomic against I/O failure or a crash; a staged,
    crash-safe implementation is separate work.

    #1316: each target is re-checked for containment immediately before its
    write. A target refused there stops the batch, and the targets already
    written are rolled back (each restore re-checked too); the receipt names
    what was rolled back and anything that could not be.
    Returns None on success, else that receipt."""
    written: list[str] = []
    done: list[tuple[str, Path, bytes | None]] = []

    def _refused(canonical: str, refusal: str) -> dict[str, object]:
        rolled, stuck = _rollback_batch(done)
        return {
            "stage": "apply",
            "reason": "batch.containment_refused",
            "failed_path": canonical,
            "partially_applied": stuck,
            "rolled_back": rolled,
            "error": refusal
            + (f"; ROLLED BACK: {', '.join(rolled)}" if rolled else "; nothing else was written")
            + (f"; NOT ROLLED BACK: {', '.join(stuck)}" if stuck else ""),
        }

    for canonical, abs_path, data in writes:
        refusal = _containment_refusal(abs_path)
        if refusal:
            return _refused(canonical, refusal)
        try:
            original = abs_path.read_bytes() if abs_path.is_file() else None
            # Re-checked after the rollback snapshot, immediately before the write.
            refusal = _containment_refusal(abs_path)
            if refusal:
                return _refused(canonical, refusal)
            abs_path.write_bytes(data)
        except OSError as exc:
            return {
                "stage": "apply",
                "reason": "batch.write_failed",
                "failed_path": canonical,
                "partially_applied": written,
                "error": f"write failed ({canonical}): {exc}"
                + (f"; ALREADY WRITTEN: {', '.join(written)}" if written else "; nothing else written"),
            }
        written.append(canonical)
        done.append((canonical, abs_path, original))
    return None


def _run_before_write(
    before_write: Callable[[list[str]], object] | None,
    pending: list[tuple[str, Path, bytes]],
    edits: list[dict[str, object]],
    validations: list[dict[str, object]],
    *,
    snapshots: dict[str, bytes | None] | None = None,
) -> dict[str, object] | None:
    """The batch's pre-write step (r0b2 b1880dc0-d97, 021a34d1-d45), after
    every file validated and before the first write:

    1. the hook (the write guard) claims the paths - a raise or falsy result
       refuses the batch;
    2. COMPARE-AND-SWAP: every file's bytes on disk must still equal the bytes
       its edits were computed from (``snapshots``, read before the text). A
       writer that read, then paused while another batch wrote and settled,
       would otherwise overwrite that write with stale bytes. Any mismatch
       refuses (batch.stale_source). The paths are claimed at this point, so
       no other batch can change them between this check and the write.

    Nothing is written on a refusal."""
    if not pending:
        return None
    base = {"success": False, "total": len(edits), "applied": 0, "failed": 0,
            "stage": "write_guard", "commit_state": "none", "results": validations}
    if before_write is not None:
        reason = "batch.write_guard_unavailable"
        try:
            ok, detail = bool(before_write([canonical for canonical, _p, _d in pending])), ""
        except Exception as exc:  # noqa: BLE001 - any hook failure refuses the write
            ok, detail = False, f": {exc}"
            reason = str(getattr(exc, "reason", reason))  # e.g. batch.path_busy
        if not ok:
            return {**base, "reason": reason,
                    "error": f"the write guard could not be recorded{detail}; nothing was written"}
    if snapshots is not None:
        # Equality must be PROVEN (r0b2 d675b06c-598): an unreadable snapshot
        # or an unreadable current file is "unknown", never "unchanged" -
        # None == None would otherwise let stale bytes through.
        unknown: list[str] = []
        stale: list[str] = []
        for canonical, abs_path, _d in pending:
            before, now = snapshots.get(canonical), _snapshot_bytes(abs_path)
            if before is None or now is None:
                unknown.append(canonical)
            elif now != before:
                stale.append(canonical)
        if unknown:
            return {**base, "stage": "stale_source", "reason": "batch.source_unavailable",
                    "stale_paths": unknown,
                    "error": ("could not prove these files are unchanged since this batch read them: "
                              + ", ".join(unknown) + "; nothing was written")}
        if stale:
            return {**base, "stage": "stale_source", "reason": "batch.stale_source",
                    "stale_paths": stale,
                    "error": ("changed on disk after this batch read it: " + ", ".join(stale)
                              + "; nothing was written - re-read and retry")}
    return None


def _snapshot_bytes(abs_path: Path) -> bytes | None:
    try:
        return abs_path.read_bytes()
    except OSError:
        return None


def _batch_write_failure_receipt(
    edits: list[dict[str, object]],
    validations: list[dict[str, object]],
    failure: dict[str, object],
) -> dict[str, object]:
    """The batch result after an I/O failure part-way through the writes
    (r0b2 5237ae63-e75): VALIDATED is not WRITTEN. ``applied`` counts only
    edits whose file was definitely written; every validated edit carries
    ``written``; the file that failed may be partly written (write_bytes can
    truncate before it raises), so the commit state is partial/unknown -
    never "applied: 0" while a file was written.

    A containment refusal (#1316) whose rollback restored every written
    target reports commit_state 'rolled_back': nothing remains applied."""
    if failure.get("reason") == "batch.containment_refused" and not failure.get("partially_applied"):
        return {
            "success": False,
            "total": len(edits),
            "applied": 0,
            "failed": len(edits),
            "commit_state": "rolled_back",
            "rolled_back": list(failure.get("rolled_back") or []),
            "failed_path": str(failure.get("failed_path") or ""),
            "stage": failure.get("stage"),
            "reason": failure.get("reason"),
            "results": [dict(v) for v in validations],
            "error": failure.get("error"),
        }
    written = set(failure.get("partially_applied") or [])
    failed_path = str(failure.get("failed_path") or "")
    results: list[dict[str, object]] = []
    applied = 0
    for index, validation in enumerate(validations):
        entry = dict(validation)
        if validation.get("success"):
            path = str(validation.get("path") or (edits[index].get("path") if index < len(edits) else "") or "")
            entry["written"] = path in written
            applied += 1 if path in written else 0
            if path == failed_path:
                entry["write_failed"] = True
                entry["may_be_modified"] = True
        results.append(entry)
    return {
        "success": False,
        "total": len(edits),
        "applied": applied,
        "failed": len(edits) - applied,
        "commit_state": "partial_unknown",
        "written_paths": sorted(written),
        "failed_path": failed_path,
        "failed_path_may_be_modified": True,
        "stage": failure.get("stage"),
        "reason": failure.get("reason"),
        "partially_applied": sorted(written),
        "results": results,
        "error": failure.get("error"),
    }


def _encode_for_batch(canonical: str, text: str) -> bytes | dict[str, object]:
    """UTF-8 bytes of a batch file's final text, or a structured failure
    (nothing has been written yet when this runs)."""
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError as exc:
        return {
            "success": False, "applied": 0, "failed": 0, "stage": "encode",
            "reason": "batch.encode_failed", "commit_state": "none",
            "error": f"cannot encode {canonical} as UTF-8: {exc}",
        }


def _canonical_relative_path(project_root: Path, abs_path: Path) -> str:
    return abs_path.relative_to(project_root.resolve()).as_posix()


def _render_lines(lines: list[str], *, final_newline: bool) -> str:
    text = "\n".join(lines)
    if final_newline and lines:
        return text + "\n"
    return text


def _flatten_config_paths(value: object, prefix: str) -> set[str]:
    if isinstance(value, dict):
        paths: set[str] = set()
        for key, nested in value.items():
            nested_prefix = f"{prefix}.{key}" if prefix else str(key)
            paths.update(_flatten_config_paths(nested, nested_prefix))
        return paths
    return {prefix} if prefix else set()


def _diff_config_paths(before: object, after: object, prefix: str = "") -> set[str]:
    if isinstance(before, dict) and isinstance(after, dict):
        paths: set[str] = set()
        for key in sorted(set(before) | set(after)):
            next_prefix = f"{prefix}.{key}" if prefix else str(key)
            paths.update(_diff_config_paths(before.get(key), after.get(key), next_prefix))
        return paths
    if isinstance(before, dict) or isinstance(after, dict):
        return _flatten_config_paths(before, prefix) | _flatten_config_paths(after, prefix)
    return {prefix} if before != after and prefix else set()


def _validate_config_edit(
    abs_path: Path,
    *,
    updated_text: str,
    config_edit_mode: ConfigEditMode | None,
) -> None:
    """Deprecated: aidocs.toml edits are blocked at the write boundary.

    Settings now live in the SQLite config store and are managed via the
    dashboard. This function is kept as a no-op for backwards compatibility
    with callers in batch_edit / str_replace paths.
    """
    return


# ── Public API ──


def _suggest_near_miss_path(project_root: Path, clean_rel: str) -> str | None:
    """Given a project-relative path that does NOT exist, look for a unique
    near-miss: the same relative path one directory level down (monorepo
    prefix drop, e.g. 'server/x.py' -> 'mcp/server/x.py'). Returns the
    suggested project-relative path only when EXACTLY one top-level
    directory matches; ambiguous or zero matches return None. Suggestion
    only — callers must still error, never auto-open. (#314 fix 3)"""
    if not clean_rel:
        return None
    candidates: list[str] = []
    try:
        entries = sorted(
            p for p in project_root.iterdir()
            if p.is_dir() and not p.name.startswith(".")
        )
    except OSError:
        return None
    for d in entries:
        try:
            if (d / clean_rel).is_file():
                candidates.append(f"{d.name}/{clean_rel}")
        except OSError:
            continue
    if len(candidates) == 1:
        return candidates[0]
    return None


def get_lines(
    project_root: Path,
    path: str,
    start_line: int = 1,
    count: int = 50,
    *,
    show_line_numbers: bool = True,
    max_count: int | None = None,
) -> dict[str, object]:
    """Read specific lines from any file.

    Args:
        project_root: Project root directory.
        path: Relative path to the file.
        start_line: First line to read (1-indexed). Clamped to valid range.
        count: Number of lines to read. Clamped to the ceiling (see max_count).
        show_line_numbers: If True, prefix each line with `N<TAB>` — everything
            after the FIRST tab is the source line byte-for-byte (#481 fidelity
            pin; the old two-space separator merged into space-indentation).
        max_count: Optional ceiling override for known single-symbol spans;
            clamped to MAX_SYMBOL_SPAN_LINE_COUNT. Default: MAX_LINE_COUNT.

    Returns:
        {
            "path": str,
            "start": int,
            "end": int,
            "total": int,
            "content": str,          # The requested lines (with optional line numbers)
            "lines": [str],          # Raw lines without numbers
            "has_more": bool,        # True if file has more lines after end_line
            "truncated": bool,       # True if count was clamped
            "requested": int,        # Only when truncated: the count asked for
        }

    """
    _validate_project_root(project_root)
    # Read-side denylist: refuse `.git/**` and gate-config paths. Reads here
    # are either recon (git remote URL) or self-inspection of gate state
    # (use `mode_get`/dashboard instead). (red-team 2026-04-17 P2)
    _clean_rel = path.replace("\\", "/").lstrip("/").lower()
    for _prefix in READ_DENYLIST_PREFIXES:
        if _clean_rel.startswith(_prefix):
            raise ValueError(
                f"Protected path (read denylist): {path}. "
                f"Use dedicated tools (ai_git, mode_get, dashboard) instead.",
            )
    abs_path = _resolve_path(project_root, path)
    if not abs_path.is_file():
        # #314(3): near-miss hint. In a monorepo agents often drop the
        # top-level prefix ("server/x.py" for "mcp/server/x.py"). When
        # exactly ONE top-level dir contains the given relative path,
        # SUGGEST it — never auto-open a different file.
        clean_rel = path.replace("\\", "/").lstrip("/")
        hint = _suggest_near_miss_path(project_root, clean_rel)
        if hint:
            raise FileNotFoundError(
                f"File not found: {abs_path}. Did you mean {hint!r}? "
                f"That project path exists — retry with it "
                f"(not auto-opened).",
            )
    all_lines = _read_file_lines(abs_path)
    total = len(all_lines)

    # Clamp inputs
    start = max(1, min(start_line, total))
    requested_count = count
    ceiling = MAX_LINE_COUNT
    if max_count is not None:
        ceiling = max(1, min(int(max_count), MAX_SYMBOL_SPAN_LINE_COUNT))
    count = max(1, min(count, ceiling))
    truncated = count < requested_count

    end = min(start + count - 1, total)

    # Extract lines (convert from 1-indexed to 0-indexed)
    selected = all_lines[start - 1 : end]

    # Hidden-Unicode defense: strip tag-block / bidi / zero-width chars per line
    # and surface the total stripped count so the caller knows something was
    # cleaned. (Pillar "Rules File Backdoor" class, red-team 2026-04-17 P1.)
    from .unicode_safety import strip_hidden_unicode as _strip_hidden

    hidden_total = 0
    cleaned_selected: list[str] = []
    for line in selected:
        cleaned_line, n = _strip_hidden(line)
        hidden_total += n
        cleaned_selected.append(cleaned_line)
    selected = cleaned_selected

    if show_line_numbers:
        # TAB separator (cat -n convention, #481 fidelity pin): the source
        # line is everything after the FIRST tab, byte-for-byte. The old
        # "NNN  line" form was ambiguous — the right-aligned digits + two
        # spaces merged into space-indentation and put tabs mid-prefix, so
        # prefix-stripping lost leading whitespace (GG/EE edit-exactness war).
        width = len(str(end))
        content_lines = [f"{start + i:>{width}}\t{line}" for i, line in enumerate(selected)]
    else:
        content_lines = list(selected)
    content = "\n".join(content_lines)

    result: dict[str, object] = {
        "path": path,
        "start": start,
        "end": end,
        "total": total,
        "content": content,
        "lines": content_lines,
    }
    if end < total:
        result["has_more"] = True
    if truncated:
        result["truncated"] = True
        result["requested"] = requested_count
    if hidden_total:
        result["hidden_unicode_stripped"] = hidden_total
    return result


# ── read_raw constants ──
# Soft cap balances "useful default" against "can't drown context in one call".
# 512KB covers most config/log/data files in one shot; larger files require
# explicit limit_bytes so the caller is forced to think about paging.
_READ_RAW_SOFT_CAP = 512 * 1024
# Hard cap is the maximum bytes the tool will EVER return in one call, even
# when the caller asks for more. 8MB is large enough for a single-page dump
# of most CSVs/logs; beyond this, byte-range pagination is mandatory.
_READ_RAW_HARD_CAP = 8 * 1024 * 1024


def read_raw(
    project_root: Path,
    path: str,
    *,
    allow_external: bool = False,
    offset_bytes: int = 0,
    limit_bytes: int | None = None,
    encoding: str = "utf-8",
) -> dict[str, object]:
    """Read a byte range of any file within the project root as text.

    Intended for non-indexed text files (logs, CSVs, config blobs, .resx,
    .csproj, etc.) that the code index does not parse. For PDFs/Excel/docx
    the Phase 2 structured-parser tools are more appropriate.

    Args:
        project_root: Project root directory.
        path: Relative path to the file.
        offset_bytes: Byte offset to start reading from (0-indexed).
        limit_bytes: Max bytes to return. Defaults to _READ_RAW_SOFT_CAP
            (512KB). Caller requests >_READ_RAW_HARD_CAP (8MB) are clamped.
        encoding: Text encoding. When decoding fails, the tool returns an
            error explaining how to retry (e.g. with encoding='latin-1').

    Returns:
        {
            "path": str,
            "total_size_bytes": int,
            "offset_bytes": int,
            "returned_bytes": int,
            "content": str | None,    # None when encoding fails
            "truncated": bool,        # True if file has more bytes past
                                      # offset_bytes + returned_bytes
            "encoding": str,
            "error": str | None,      # Set when decoding or read failed
        }

    """
    _validate_project_root(project_root)
    abs_path = _resolve_path(project_root, path, allow_external=allow_external)
    if not abs_path.is_file():
        return {
            "path": path,
            "total_size_bytes": 0,
            "offset_bytes": 0,
            "returned_bytes": 0,
            "content": None,
            "truncated": False,
            "encoding": encoding,
            "error": f"Not a file or does not exist: {path}",
        }

    total_size = abs_path.stat().st_size
    start = max(0, int(offset_bytes))
    if start > total_size:
        return {
            "path": path,
            "total_size_bytes": total_size,
            "offset_bytes": start,
            "returned_bytes": 0,
            "content": "",
            "truncated": False,
            "encoding": encoding,
            "error": f"offset_bytes ({start}) exceeds file size ({total_size}).",
        }

    effective_limit = _READ_RAW_SOFT_CAP if limit_bytes is None else int(limit_bytes)
    effective_limit = max(0, min(effective_limit, _READ_RAW_HARD_CAP))
    end = min(start + effective_limit, total_size)

    with abs_path.open("rb") as fh:
        fh.seek(start)
        raw = fh.read(end - start)

    error: str | None = None
    try:
        content: str | None = raw.decode(encoding)
    except UnicodeDecodeError as exc:
        content = None
        error = (
            f"Failed to decode {len(raw)} bytes as {encoding!r}: {exc}. "
            f"Retry with a different encoding (e.g. 'latin-1' for Windows-1252, "
            f"'utf-16' for some Windows logs)."
        )

    return {
        "path": path,
        "total_size_bytes": total_size,
        "offset_bytes": start,
        "returned_bytes": len(raw),
        "content": content,
        "truncated": end < total_size,
        "encoding": encoding,
        "error": error,
    }


def _edit_checkpoint(
    project_root: Path,
    canonical_path: str,
    reason: str,
    provenance: dict | None = None,
) -> dict:
    """Best-effort pre-mutation restore point for a governed edit.

    ADDITIVE and NON-BLOCKING: call this ONLY after every write guard has
    passed and just before the write. It never raises, never refuses the edit,
    and never relaxes a guard — it only records a truthful restore point
    (source/nontrivial) or reports it skipped/unavailable. ``provenance``
    (task/plan/session/lane) is recorded in the checkpoint manifest so the
    restore facade's context filters are truthful. The returned dict is
    attached to the edit result so rollback/checkpoint metadata is visible.
    """
    try:
        from .governed_deletion import checkpoint_for_edit

        return checkpoint_for_edit(
            project_root,
            canonical_path,
            reason=reason,
            provenance=provenance,
        )
    except Exception:
        return {
            "status": "checkpoint_unavailable",
            "checkpointed": False,
            "checkpoint_id": "",
            "mode": "",
        }


@governed_project_mutation("file_ops.create_file")
def create_file(
    project_root: Path,
    path: str,
    content: str,
    *,
    config_edit_mode: ConfigEditMode | None = None,
) -> dict[str, object]:
    """Create a new file with exact content.

    This is intentionally separate from edit_lines so callers can express
    first-write intent directly without insert-mode gymnastics.
    """
    try:
        _validate_project_root(project_root, write=True)
        abs_path = _resolve_path(project_root, path, write=True, config_edit_mode=config_edit_mode)
        _check_sensitive(path)
    except ValueError as exc:
        return {
            "success": False,
            "path": path,
            "created": False,
            "error": str(exc),
        }

    if abs_path.exists():
        return {
            "success": False,
            "path": path,
            "created": False,
            "error": f"File already exists: {path}",
        }

    try:
        _validate_config_edit(
            abs_path,
            updated_text=content,
            config_edit_mode=config_edit_mode,
        )
    except ValueError as exc:
        return {
            "success": False,
            "path": path,
            "created": False,
            "error": str(exc),
        }

    # #66 (2026-04-27): pre-write AST/syntax validation. The other
    # writers (str_replace, edit_lines, batch_edit, anchor_replace)
    # already call _check_syntax on their final text. create_file did
    # not — bypass let broken syntax land on disk. Wire it in here so
    # all five writers share the same fail-closed contract.
    # Ruff edit gate: a create has an EMPTY before, so any finding is new.
    syntax_err = _validate_write(project_root, abs_path, before="", after=content)
    if syntax_err:
        return {
            "success": False,
            "path": path,
            "created": False,
            "error": syntax_err,
        }

    refusal = _containment_refusal(abs_path)
    if refusal:
        return {"success": False, "path": path, "created": False, "error": refusal}
    abs_path.parent.mkdir(parents=True, exist_ok=True)
    refusal = _containment_refusal(abs_path)
    if refusal:
        return {"success": False, "path": path, "created": False, "error": refusal}
    # #14: newline="" writes the content's bytes exactly. The default text mode
    # turned "\n" into os.linesep (CRLF on Windows) and CRLF into "\r\r\n".
    abs_path.write_text(content, encoding="utf-8", newline="")
    canonical_path = _canonical_relative_path(project_root, abs_path)

    # Warn if creating planning docs in root instead of .MEMORY/
    root_planning_warning = None
    if "/" not in canonical_path and canonical_path.lower().endswith(".md"):
        name_lower = canonical_path.lower()
        if name_lower not in {"claude.md", "agents.md", "readme.md", ".gitignore"}:
            root_planning_warning = "Consider placing planning docs in .MEMORY/roadmaps/ or .MEMORY/specs/ instead of project root."

    result: dict[str, object] = {
        "success": True,
        "path": canonical_path,
        "created": True,
        "lines": len(content.splitlines()),
    }
    if root_planning_warning:
        result["warning"] = root_planning_warning
    return result


@governed_project_mutation("file_ops.edit_lines")
def edit_lines(
    project_root: Path,
    path: str,
    start_line: int,
    end_line: int,
    new_content: str,
    *,
    expect: str | None = None,
    dry_run: bool = False,
    mode: str = "auto",
    config_edit_mode: ConfigEditMode | None = None,
    provenance: dict | None = None,
) -> dict[str, object]:
    """Replace a range of lines with new content.

    Safety features:
        - Returns old content so caller can verify what was replaced
        - Optional `expect` parameter: if provided, edit is rejected unless
          the current content of the line range matches exactly
        - `dry_run` mode: returns what would change without writing

    Args:
        project_root: Project root directory.
        path: Relative path to the file.
        start_line: First line to replace (1-indexed, inclusive).
        end_line: Last line to replace (1-indexed, inclusive). Use same as start_line to replace a single line.
                  Use start_line - 1 (i.e., end_line < start_line) to INSERT before start_line without removing any lines.
        new_content: Replacement text. Can be multi-line (split on \\n).
        expect: If provided, the current content of lines start..end must match this exactly (trimmed).
                If it doesn't match, the edit is rejected with a diff.
        dry_run: If True, return what would change without writing the file.
        mode: `auto`, `insert`, or `replace`.

    Returns:
        {
            "success": bool,
            "path": str,
            "start_line": int,
            "end_line": int,
            "old_content": str,      # What was there before (empty for inserts)
            "new_content": str,      # What was written
            "lines_removed": int,
            "lines_added": int,
            "dry_run": bool,
            "error": str | None,     # Set if expect mismatch or other error
        }

    """
    try:
        _validate_project_root(project_root, write=True)
    except ValueError as exc:
        return _edit_error(path, start_line, end_line, str(exc))
    try:
        abs_path = _resolve_path(project_root, path, write=True, config_edit_mode=config_edit_mode)
    except ValueError as exc:
        return _edit_error(path, start_line, end_line, str(exc))
    canonical_path = _canonical_relative_path(project_root, abs_path)
    try:
        _check_sensitive(path)
    except ValueError as exc:
        return _edit_error(path, start_line, end_line, str(exc))
    original_final_newline = _file_ends_with_newline(abs_path)
    all_lines = _read_file_lines(abs_path)
    total = len(all_lines)

    # Validate line range
    if start_line < 1:
        return _edit_error(path, start_line, end_line, "start_line must be >= 1")
    if start_line > total + 1:
        return _edit_error(
            path,
            start_line,
            end_line,
            f"start_line {start_line} exceeds file length ({total} lines)",
        )

    mode_value = mode.strip().lower()
    if mode_value not in {"auto", "insert", "replace"}:
        return _edit_error(path, start_line, end_line, f"Unknown mode: {mode}")

    # Handle insert mode (end_line < start_line means "insert before start_line")
    is_insert = mode_value == "insert" or (mode_value == "auto" and end_line < start_line)
    if mode_value == "replace" and end_line < start_line:
        return _edit_error(
            path,
            start_line,
            end_line,
            "replace mode requires end_line >= start_line",
        )
    if is_insert:
        old_lines: list[str] = []
        insert_at = start_line - 1  # 0-indexed position to insert before
    else:
        # Clamp end_line to file length
        end_line = min(end_line, total)
        old_lines = all_lines[start_line - 1 : end_line]
        insert_at = start_line - 1

    old_content = "\n".join(old_lines)
    new_lines = _split_new_content_lines(new_content)

    # Expect check (safety gate)
    if expect is not None:
        expected_trimmed = expect.strip()
        actual_trimmed = old_content.strip()
        if expected_trimmed != actual_trimmed:
            return {
                "success": False,
                "path": path,
                "start_line": start_line,
                "end_line": end_line,
                "old_content": old_content,
                "new_content": new_content,
                "lines_removed": 0,
                "lines_added": 0,
                "dry_run": dry_run,
                "error": f"Content mismatch — expected:\n{expected_trimmed}\n\nactual:\n{actual_trimmed}",
            }

    if is_insert:
        result_lines = all_lines[:insert_at] + new_lines + all_lines[insert_at:]
    else:
        result_lines = all_lines[: start_line - 1] + new_lines + all_lines[end_line:]

    touches_file_end = (is_insert and insert_at == total) or (not is_insert and end_line >= total)
    final_newline = original_final_newline
    if touches_file_end and new_content.endswith("\n"):
        final_newline = True

    try:
        _validate_config_edit(
            abs_path,
            updated_text=_render_lines(result_lines, final_newline=final_newline),
            config_edit_mode=config_edit_mode,
        )
    except ValueError as exc:
        return _edit_error(path, start_line, end_line, str(exc))

    # Syntax validation — reject edits that break the full final file.
    updated_text = _render_lines(result_lines, final_newline=final_newline)
    # BEFORE = the original lines, rendered with the ORIGINAL final-newline state.
    syntax_err = _validate_write(
        project_root,
        abs_path,
        before=_render_lines(all_lines, final_newline=original_final_newline),
        after=updated_text,
    )
    if syntax_err:
        return _edit_error(path, start_line, end_line, syntax_err)

    if dry_run:
        return {
            "success": True,
            "path": canonical_path,
            "start_line": start_line,
            "end_line": end_line,
            "old_content": old_content,
            "new_content": new_content,
            "lines_removed": len(old_lines),
            "lines_added": len(new_lines),
            "dry_run": True,
        }

    # Record edit history for rollback (diff only, not full file)
    try:
        from .edit_history import EditHistoryStore

        EditHistoryStore().record_edit(
            project_root,
            canonical_path,
            "edit_lines",
            old_content=old_content,
            new_content=new_content,
            start_line=start_line,
            end_line=end_line,
        )
    except Exception:
        pass

    # Pre-mutation restore point (after ALL guards, before the write).
    checkpoint = _edit_checkpoint(project_root, canonical_path, "edit_lines", provenance=provenance)

    # Write back (#1316: containment re-checked immediately before)
    refusal = _containment_refusal(abs_path)
    if refusal:
        return _edit_error(canonical_path, start_line, end_line, refusal)
    _write_lines(abs_path, result_lines, final_newline=final_newline)

    result: dict[str, object] = {
        "success": True,
        "path": canonical_path,
        "start": start_line,
        "end": end_line,
        "removed": len(old_lines),
        "added": len(new_lines),
        "checkpoint": checkpoint,
    }
    return result


# #390: the ONLY fields a line-mode batch edit accepts. Anything else is a
# typo or a wrong-format payload — reject rather than silently coerce.
_ALLOWED_BATCH_EDIT_FIELDS = frozenset(
    {"path", "start_line", "end_line", "new_content", "expect", "mode"}
)


def _validate_batch_edit_fields(edit: object) -> str | None:
    """Return an error string if `edit` is a malformed line-edit payload, else None.

    Guards the silent-deleter failure mode: a misspelled `new_content` (e.g.
    `content`) or an omitted `new_content` must NOT default to "" and delete
    the target range. Unknown fields are rejected; new_content and start_line
    must be present. An intentional delete passes new_content="" explicitly.
    """
    if not isinstance(edit, dict):
        return f"edit must be an object, got {type(edit).__name__}"
    keys = set(edit.keys())
    unknown = keys - _ALLOWED_BATCH_EDIT_FIELDS
    if unknown:
        hint = ""
        if "content" in unknown:
            hint = " — did you mean 'new_content'?"
        elif "edits" in unknown:
            hint = (
                " — the nested {path, edits:[...]} shape is not supported here; "
                "pass flat edits: {path, start_line, end_line, new_content}"
            )
        return (
            f"unknown edit field(s) {sorted(unknown)}{hint}. "
            f"Allowed: {sorted(_ALLOWED_BATCH_EDIT_FIELDS)}"
        )
    if "start_line" not in keys:
        return "missing required field 'start_line'"
    if "new_content" not in keys:
        return (
            "missing required field 'new_content' — to delete a line range, "
            "pass new_content='' explicitly"
        )
    return None


@governed_project_mutation("file_ops.batch_edit")
def batch_edit(
    project_root: Path,
    edits: list[dict[str, object]],
    *,
    dry_run: bool = False,
    atomic: bool = True,
    config_edit_mode: ConfigEditMode | None = None,
    large_batch_confirm: bool = False,
    before_write: Callable[[list[str]], object] | None = None,
) -> dict[str, object]:
    """Apply multiple line edits atomically.

    ``before_write(paths)``, when given, is called once with every file the
    batch will write, after ALL validation and before the first write; if it
    raises or returns a falsy value nothing is written (stage "write_guard").

    If `atomic` is True (default), ALL edits are validated first (including expect checks).
    If any edit would fail, NONE are applied. This prevents partial corruption.

    Each edit in the list has the same fields as edit_lines:
        { "path": str, "start_line": int, "end_line": int, "new_content": str, "expect": str | None, "mode": str | None }

    Args:
        project_root: Project root directory.
        edits: List of edit operations.
        dry_run: If True, validate and return results without writing.
        atomic: If True, all-or-nothing — reject entire batch if any edit fails validation.

    Returns:
        {
            "success": bool,
            "total": int,
            "applied": int,
            "failed": int,
            "results": [EditResult],
            "error": str | None,
        }

    """
    try:
        _validate_project_root(project_root, write=True)
    except ValueError as exc:
        return {
            "success": False,
            "total": len(edits),
            "applied": 0,
            "failed": len(edits),
            "results": [],
            "error": str(exc),
        }

    if len(edits) > BATCH_CONFIRM_THRESHOLD and not large_batch_confirm:
        # Typo in old_str is harmless at 3 occurrences, catastrophic at 300.
        # Explicit confirm forces the caller to acknowledge the blast radius
        # before a misuse wipes 100+ call sites.
        return {
            "success": False,
            "total": len(edits),
            "applied": 0,
            "failed": len(edits),
            "results": [],
            "error": (
                f"Batch of {len(edits)} edits exceeds safety threshold "
                f"({BATCH_CONFIRM_THRESHOLD}). Pass large_batch_confirm=True "
                f"to proceed, or split into smaller batches."
            ),
        }

    if not edits:
        return {
            "success": True,
            "total": 0,
            "applied": 0,
            "failed": 0,
            "results": [],
        }

    # Phase 1: Read all files and validate all edits
    file_cache: dict[str, list[str]] = {}
    file_snapshots: dict[str, bytes | None] = {}  # raw bytes each edit was computed from
    file_paths: dict[str, Path] = {}
    file_final_newlines: dict[str, bool] = {}
    validations: list[dict[str, object]] = []

    for edit in edits:
        path = str(edit.get("path", "")) if isinstance(edit, dict) else ""

        # #390: destructive-edit inputs are strict. A one-word typo
        # (`content` for `new_content`) must NOT drop the value and delete the
        # line while returning ok:true. Reject unknown/misspelled fields and
        # require new_content/start_line to be PRESENT — an intentional delete
        # passes new_content="" explicitly; an omitted field is an error.
        field_err = _validate_batch_edit_fields(edit)
        if field_err is not None:
            validations.append(
                _edit_error(
                    path,
                    int(edit.get("start_line", 0) or 0) if isinstance(edit, dict) else 0,
                    int(edit.get("end_line", 0) or 0) if isinstance(edit, dict) else 0,
                    field_err,
                ),
            )
            continue

        start = int(edit.get("start_line", 0))
        end = int(edit.get("end_line", 0))
        new_content = str(edit.get("new_content", ""))
        expect = edit.get("expect")
        expect_str = str(expect) if expect is not None else None
        mode = str(edit.get("mode", "auto")).strip().lower()

        try:
            abs_path = _resolve_path(
                project_root,
                path,
                write=True,
                config_edit_mode=config_edit_mode,
            )
            _check_sensitive(path)
            if abs_path.name.lower() == "aidocs.toml":
                raise ValueError(
                    "aidocs.toml is deprecated. Use the AIDOCS Dashboard to manage settings.",
                )
            canonical_path = _canonical_relative_path(project_root, abs_path)

            if canonical_path not in file_cache:
                file_snapshots[canonical_path] = _snapshot_bytes(abs_path)  # BEFORE the text read
                file_cache[canonical_path] = _read_file_lines(abs_path)
                file_paths[canonical_path] = abs_path
                file_final_newlines[canonical_path] = _file_ends_with_newline(abs_path)

            all_lines = file_cache[canonical_path]
            total = len(all_lines)

            if start < 1 or start > total + 1:
                validations.append(
                    _edit_error(
                        path,
                        start,
                        end,
                        f"Invalid start_line {start} (file has {total} lines)",
                    ),
                )
                continue

            if mode not in {"auto", "insert", "replace"}:
                validations.append(_edit_error(path, start, end, f"Unknown mode: {mode}"))
                continue
            is_insert = mode == "insert" or (mode == "auto" and end < start)
            if mode == "replace" and end < start:
                validations.append(
                    _edit_error(path, start, end, "replace mode requires end_line >= start_line"),
                )
                continue
            if is_insert:
                old_lines: list[str] = []
            else:
                clamped_end = min(end, total)
                old_lines = all_lines[start - 1 : clamped_end]

            old_content = "\n".join(old_lines)

            # Expect check
            if expect_str is not None:
                if expect_str.strip() != old_content.strip():
                    validations.append(
                        {
                            "success": False,
                            "path": path,
                            "start_line": start,
                            "end_line": end,
                            "old_content": old_content,
                            "new_content": new_content,
                            "lines_removed": 0,
                            "lines_added": 0,
                            "dry_run": dry_run,
                            "error": f"Content mismatch at {path}:{start}-{end}",
                        },
                    )
                    continue

            validations.append(
                {
                    "success": True,
                    "path": canonical_path,
                    "start": start,
                    "end": end,
                    "removed": len(old_lines),
                    "added": len(_split_new_content_lines(new_content)),
                    **(
                        {"dry_run": True, "old_content": old_content, "new_content": new_content}
                        if dry_run
                        else {}
                    ),
                },
            )

        except Exception as exc:
            validations.append(_edit_error(path, start, end, str(exc)))

    # Check if any failed
    failures = [v for v in validations if not v["success"]]

    if atomic and failures:
        return {
            "success": False,
            "total": len(edits),
            "applied": 0,
            "failed": len(failures),
            "results": validations,
            "error": f"{len(failures)} edits bad. atomic = no change.",
        }

    if dry_run:
        return {
            "success": len(failures) == 0,
            "total": len(edits),
            "applied": len(validations) - len(failures),
            "failed": len(failures),
            "results": validations,
        }

    # Phase 2: Apply edits (process files in reverse line order to preserve line numbers)
    # Group edits by file
    edits_by_file: dict[str, list[tuple[int, dict[str, object]]]] = {}
    for i, (edit, validation) in enumerate(zip(edits, validations)):
        if not validation["success"]:
            continue
        canonical_path = str(validation.get("path") or edit.get("path") or "")
        if canonical_path not in edits_by_file:
            edits_by_file[canonical_path] = []
        edits_by_file[canonical_path].append((i, edit))

    # Apply edits per file, processing from bottom to top to preserve line numbers.
    # EVERY file's final content is validated before ANY file is written: a
    # late file's syntax failure used to return applied:0 after the earlier
    # files were already written (r0b2 66a50b92-ccb).
    pending: list[tuple[str, Path, bytes]] = []
    for canonical_path, file_edits in edits_by_file.items():
        abs_path = file_paths[canonical_path]
        all_lines = file_cache[canonical_path]
        total = len(all_lines)
        final_newline = file_final_newlines[canonical_path]

        # Sort by start_line descending (bottom-up)
        file_edits.sort(key=lambda x: -int(x[1].get("start_line", 0)))

        for idx, edit in file_edits:
            start = int(edit.get("start_line", 0))
            end = int(edit.get("end_line", 0))
            new_content = str(edit.get("new_content", ""))
            new_lines = _split_new_content_lines(new_content)
            mode = str(edit.get("mode", "auto")).strip().lower()

            is_insert = mode == "insert" or (mode == "auto" and end < start)
            if is_insert:
                insert_at = start - 1
                all_lines = all_lines[:insert_at] + new_lines + all_lines[insert_at:]
                if insert_at == total and new_content.endswith("\n"):
                    final_newline = True
            else:
                clamped_end = min(end, len(all_lines))
                all_lines = all_lines[: start - 1] + new_lines + all_lines[clamped_end:]
                if end >= total and new_content.endswith("\n"):
                    final_newline = True

        final_text = _render_lines(all_lines, final_newline=final_newline)
        # BEFORE = this file's original Phase-1 snapshot (file_cache is never
        # mutated in place; all_lines above is a rebuilt copy).
        syntax_err = _validate_write(
            project_root,
            abs_path,
            before=_render_lines(
                file_cache[canonical_path],
                final_newline=file_final_newlines[canonical_path],
            ),
            after=final_text,
        )
        if syntax_err:
            return {
                "success": False,
                "total": len(edits),
                "applied": 0,
                "failed": 0,
                "stage": "final_syntax",
                "reason": "batch.syntax_final",
                "results": validations,
                "error": f"Final syntax invalid ({canonical_path}): {syntax_err}",
            }

        data = _encode_for_batch(
            canonical_path, _lines_text(abs_path, all_lines, final_newline=final_newline)
        )
        if isinstance(data, dict):
            return {**data, "total": len(edits), "results": validations}
        pending.append((canonical_path, abs_path, data))
    guard_refusal = _run_before_write(before_write, pending, edits, validations, snapshots=file_snapshots)
    if guard_refusal is not None:
        return guard_refusal
    write_failure = _apply_batch_writes(pending)
    if write_failure is not None:
        return _batch_write_failure_receipt(edits, validations, write_failure)
    applied = len(validations) - len(failures)
    return {
        "success": len(failures) == 0,
        "total": len(edits),
        "applied": applied,
        "failed": len(failures),
        "results": validations,
        **({"error": f"{len(failures)} edit(s) failed."} if failures else {}),
    }


def _edit_error(path: str, start: int, end: int, error: str) -> dict[str, object]:
    """Create a failed edit result."""
    return {
        "success": False,
        "path": path,
        "start_line": start,
        "end_line": end,
        "error": error,
    }


def str_replace_old_chars_cap(project_root: Path | None) -> int:
    """The configured old_string length cap for string-mode replaces
    (`edit.str_replace_max_old_chars`, default 1000; 0 = unlimited).
    Single source of truth — error messages and tool suggestions must
    quote THIS value, never a hardcoded number."""
    try:
        _moc = get_setting(
            "edit.str_replace_max_old_chars",
            project_root=project_root,
            default=1000,
        )
        return int(_moc) if _moc is not None else 1000
    except (TypeError, ValueError):
        return 1000


@governed_project_mutation("file_ops.str_replace")
def str_replace(
    project_root: Path,
    path: str,
    old_str: str,
    new_str: str,
    *,
    replace_all: bool = False,
    config_edit_mode: ConfigEditMode | None = None,
    provenance: dict | None = None,
) -> dict[str, object]:
    """Replace a unique string in a file. For small, targeted edits.

    Args:
        project_root: Project root directory.
        path: Relative path to the file.
        old_str: Exact text to find (must be unique unless replace_all=True).
        new_str: Replacement text.
        replace_all: Replace every occurrence instead of requiring uniqueness.

    Returns:
        { "success": bool, "path": str, "lines_changed": int, "replacements": int, "error": str | None }

    """
    # Design rule 2026-05-01 (bumped to 500 on 2026-05-02): str_replace
    # is capped to discourage shipping large old/new pairs. For bigger
    # edits, agents must use ai_replace(mode="anchor") (anchors-only,
    # no middle content shipped) or ai_replace(mode="symbol") (index-
    # addressed, name + new body only). Less tools with more uses =
    # happier populace.
    max_old_chars = str_replace_old_chars_cap(project_root)
    # 0 = unlimited (no cap on the matched old_str length).
    #
    # #1039 A+ 8: the cap discourages shipping big old/new pairs, but it
    # refused BEFORE looking at the file — so a long block that matches
    # EXACTLY ONCE (the only case where a big old_string is unambiguous)
    # was sent to a line-range workaround mid-edit. The cap is now a
    # uniqueness-conditional: over the cap and UNIQUE in the file -> allowed
    # up to a hard ceiling of 8x the cap; over the cap and ambiguous (or
    # absent, or beyond the ceiling) -> the original refusal.
    _over_cap = max_old_chars > 0 and len(old_str) > max_old_chars
    _hard_ceiling = max_old_chars * 8 if max_old_chars > 0 else 0
    if _over_cap and _hard_ceiling and len(old_str) > _hard_ceiling:
        return {
            "success": False,
            "path": path,
            "lines_changed": 0,
            "replacements": 0,
            "error": (
                f"old_string too long ({len(old_str)} chars, hard limit {_hard_ceiling} = 8x "
                f"edit.str_replace_max_old_chars). Use ai_replace(mode='anchor') for big "
                f"spans or mode='symbol' for whole bodies."
            ),
        }

    try:
        _validate_project_root(project_root, write=True)
    except ValueError as exc:
        return {
            "success": False,
            "path": path,
            "lines_changed": 0,
            "replacements": 0,
            "error": str(exc),
        }
    try:
        abs_path = _resolve_path(project_root, path, write=True, config_edit_mode=config_edit_mode)
    except ValueError as exc:
        return {
            "success": False,
            "path": path,
            "lines_changed": 0,
            "replacements": 0,
            "error": str(exc),
        }
    try:
        _check_sensitive(path)
    except ValueError as exc:
        return {
            "success": False,
            "path": path,
            "lines_changed": 0,
            "replacements": 0,
            "error": str(exc),
        }

    canonical_path = _canonical_relative_path(project_root, abs_path)

    try:
        # PORTABILITY (2026-05-26): Path.read_text(newline=...) only
        # exists in Python 3.13+. Use Path.open(newline="") which is
        # 3.x-compatible and gives identical CRLF-preserving semantics.
        with abs_path.open(encoding="utf-8-sig", newline="") as _f:
            content = _f.read()
    except FileNotFoundError:
        return {
            "success": False,
            "path": path,
            "lines_changed": 0,
            "replacements": 0,
            "error": f"File not found: {path}",
        }

    has_crlf = "\r\n" in content
    if has_crlf:
        content = content.replace("\r\n", "\n")
    old_str = old_str.replace("\r\n", "\n")
    new_str = new_str.replace("\r\n", "\n")

    count = content.count(old_str)

    if _over_cap and count != 1:
        # Over the cap AND not unique: the original refusal — with the
        # measured count, so the caller knows which door is open.
        return {
            "success": False,
            "path": canonical_path,
            "lines_changed": 0,
            "replacements": 0,
            "error": (
                f"old_string too long ({len(old_str)} chars, limit {max_old_chars}); matches "
                f"{count} time(s), cap lifts only for a UNIQUE match. Use "
                f"ai_replace(mode='anchor') for big spans or mode='symbol' for whole bodies."
            ),
        }

    if count == 0:
        # Try whitespace-normalized match to give a helpful hint
        import re as _re

        normalized_pattern = _re.sub(r"\s+", r"\\s+", _re.escape(old_str.strip()))
        ws_match = _re.search(normalized_pattern, content)
        hint = ""
        if ws_match:
            match_line = content[: ws_match.start()].count("\n") + 1
            hint = f" Whitespace-normalized match found at line {match_line} — check indentation or trailing spaces."
        return {
            "success": False,
            "path": canonical_path,
            "error": f"No match found for old_str in {canonical_path}.{hint}",
        }

    if count > 1 and not replace_all:
        # Name WHERE the matches are (operator 2026-07-16): without the line
        # numbers the agent bloats old_str blind — and a blind retry is how a
        # wrong-twin edit lands on the OTHER identical site. Cap the listing
        # so a pathological match count stays readable.
        _match_lines: list[int] = []
        _pos = content.find(old_str)
        while _pos != -1 and len(_match_lines) < 8:
            _match_lines.append(content.count("\n", 0, _pos) + 1)
            _pos = content.find(old_str, _pos + 1)
        _lines_desc = "lines " + ", ".join(str(n) for n in _match_lines)
        if count > len(_match_lines):
            _lines_desc += f", … {count - len(_match_lines)} more"
        return {
            "success": False,
            "path": canonical_path,
            "lines_changed": 0,
            "replacements": 0,
            "match_lines": _match_lines,
            "error": (
                f"Found {count} matches for old_str in {canonical_path} ({_lines_desc}). "
                "Use replace_all=True, add context to make old_str unique, or switch to "
                "mode='anchor' around the intended line."
            ),
        }

    old_lines = content.splitlines()
    # Find first match line for preview
    first_match_line = None
    for i, line in enumerate(old_lines, 1):
        if old_str in line:
            first_match_line = i
            break

    if replace_all:
        new_content = content.replace(old_str, new_str)
        replacements = count
    else:
        new_content = content.replace(old_str, new_str, 1)
        replacements = 1

    # Syntax validation — validate full final file after edit (BEFORE = the
    # content already read above, the snapshot new_content was built from)
    err = _validate_write(project_root, abs_path, before=content, after=new_content)
    if err:
        return {
            "success": False,
            "path": canonical_path,
            "lines_changed": 0,
            "replacements": 0,
            "error": f"Syntax err: {err}",
        }

    new_lines = new_content.splitlines()
    lines_changed = sum(1 for a, b in zip(old_lines, new_lines) if a != b) + abs(
        len(new_lines) - len(old_lines),
    )
    # Sentinel-removal check — refuse silently stripping the DO NOT TOUCH
    # header. Applies to EVERY caller, conductor included. Use
    # ai_protect to remove protection explicitly.
    if _would_remove_sentinel(abs_path, new_content):
        return {
            "success": False,
            "path": canonical_path,
            "lines_changed": 0,
            "replacements": 0,
            "error": (
                f"🛑 SENTINEL REMOVAL DETECTED: {canonical_path}. This "
                f"edit would remove the DO NOT TOUCH header from a "
                f"protected file. Removing the header does not grant "
                f"edit access — it's itself a protected operation. Use "
                f"ai_protect with an explicit user grant if "
                f"the intent is to unprotect, not silently strip."
            ),
        }

    # Record edit history for rollback
    try:
        from .edit_history import EditHistoryStore

        EditHistoryStore().record_edit(
            project_root,
            canonical_path,
            "str_replace",
            old_content=old_str,
            new_content=new_str,
            start_line=first_match_line,
        )
    except Exception:
        pass

    # Pre-mutation restore point (after ALL guards, before the write).
    checkpoint = _edit_checkpoint(
        project_root,
        canonical_path,
        "str_replace",
        provenance=provenance,
    )

    # Restore original line endings if file had CRLF
    if has_crlf:
        new_content = new_content.replace("\n", "\r\n")
    refusal = _containment_refusal(abs_path)
    if refusal:
        return {"success": False, "path": canonical_path, "error": refusal}
    abs_path.write_text(new_content, encoding="utf-8", newline="")

    result: dict[str, object] = {
        "success": True,
        "path": canonical_path,
        "changed": lines_changed,
        "replacements": replacements,
        "checkpoint": checkpoint,
    }
    if first_match_line:
        result["first_match_line"] = first_match_line
    return result


@governed_project_mutation("file_ops.anchor_replace")
def anchor_replace(
    project_root: Path,
    path: str,
    *,
    start_anchor: str,
    replacement: str,
    end_anchor: str,
    allow_partial_anchors: bool = False,
    inclusive: bool = False,
    config_edit_mode: ConfigEditMode | None = None,
    provenance: dict | None = None,
) -> dict[str, object]:
    """Anchor-only span replace (design rule 2026-05-01).

    Both anchors required. The pair must form exactly one unambiguous
    region in the file; the content STRICTLY BETWEEN them (anchors
    themselves preserved) is replaced with `replacement`.

    inclusive=True (#1008): the replaced span runs from the START of
    start_anchor through the END of end_anchor -- both anchors are
    consumed and `replacement` takes their place. Adjacent anchors form
    a valid span; identical or overlapping anchors are refused. The
    default (False) keeps BETWEEN semantics byte-for-byte.

    No `target` argument — the agent does not ship the old middle
    content. The two anchors are the address; the file is the source
    of truth for what lives between them. Bytes shipped: path +
    anchors + new body, independent of the replaced span's size.

    Refuses:
      - empty / missing anchor
      - anchor not found
      - end_anchor never appears after start_anchor
      - more than one (start, end) pairing possible — anchors must be
        chosen specific enough to be unambiguous
      - empty span (start_anchor immediately followed by end_anchor —
        use ai_replace(mode='string') for inserts)
        - partial-line anchors by default — each anchor must start and
          end at a line boundary (before/after is \\n, or file edge).
          Set allow_partial_anchors=True (expert/debug escape only)
          to bypass.
    """
    try:
        _validate_project_root(project_root, write=True)
        abs_path = _resolve_path(project_root, path, write=True, config_edit_mode=config_edit_mode)
        _check_sensitive(path)
        canonical_path = _canonical_relative_path(project_root, abs_path)
    except (ValueError, FileNotFoundError) as exc:
        return {"success": False, "path": path, "error": str(exc)}

    if not start_anchor or not end_anchor:
        return {
            "success": False,
            "path": canonical_path,
            "error": "both start_anchor and end_anchor are required (anchor-only mode)",
        }

    # inclusive (#1008): both anchors are consumed, so they must name two
    # distinct regions. Identical anchors can never form a span.
    if inclusive and start_anchor == end_anchor:
        return {
            "success": False,
            "path": canonical_path,
            "error": (
                "inclusive=True: start_anchor and end_anchor are identical; "
                "they must be two distinct, non-overlapping anchors"
            ),
        }

    # Anchor specificity floor (2026-06-17): the PRIMARY guard is the uniqueness check
    # below (start/end must each match EXACTLY ONCE) — that already rejects a bare token
    # that hits thousands of lines. This is only a light fail-fast so such a token gives
    # an actionable "be specific" message up front. Measured on NON-WHITESPACE content
    # (so leading-indent padding can't fake length): "  );" is 2 meaningful chars and is
    # refused, while a legit short line like ") : null}" (9) or "} else {" (8) passes.
    _MIN_ANCHOR_CHARS = 3
    for _label, _anchor in (("start_anchor", start_anchor), ("end_anchor", end_anchor)):
        if len(_anchor.strip()) < _MIN_ANCHOR_CHARS:
            return {
                "success": False,
                "path": canonical_path,
                "error": (
                    f"{_label} has too little content ({len(_anchor.strip())} non-space "
                    f"chars; minimum {_MIN_ANCHOR_CHARS}). Use a distinctive full line, not a "
                    f"bare token like '  );' or '}}'. (The real guard is uniqueness — the "
                    f"anchor must match exactly once.)"
                ),
            }

    # PORTABILITY (2026-05-26): Path.read_text(newline=...) is 3.13+.
    # Use Path.open(newline="") for 3.12 compat (same CRLF-preserving
    # semantics).
    with abs_path.open(encoding="utf-8-sig", newline="") as _f:
        content = _f.read()
    has_crlf = "\r\n" in content
    if has_crlf:
        content = content.replace("\r\n", "\n")

    # Each anchor must occur EXACTLY ONCE in the file.
    start_count = content.count(start_anchor)
    if start_count == 0:
        return {
            "success": False,
            "path": canonical_path,
            "error": f"start_anchor not found in {canonical_path}",
        }
    if start_count > 1:
        return {
            "success": False,
            "path": canonical_path,
            "error": (
                f"start_anchor occurs {start_count} times in "
                f"{canonical_path}; it must be unique — choose a more "
                f"specific start_anchor that appears exactly once"
            ),
        }
    end_count = content.count(end_anchor)
    if end_count == 0:
        return {
            "success": False,
            "path": canonical_path,
            "error": f"end_anchor not found in {canonical_path}",
        }
    if end_count > 1:
        return {
            "success": False,
            "path": canonical_path,
            "error": (
                f"end_anchor occurs {end_count} times in "
                f"{canonical_path}; it must be unique — choose a more "
                f"specific end_anchor that appears exactly once"
            ),
        }

    s = content.find(start_anchor)
    if inclusive:
        # Overlapping anchors (the sole end_anchor occurrence starts inside
        # start_anchor) cannot be consumed as one span - refuse clearly.
        _e_any = content.find(end_anchor)
        if _e_any < s + len(start_anchor) and _e_any + len(end_anchor) > s:
            return {
                "success": False,
                "path": canonical_path,
                "error": (
                    "inclusive=True: start_anchor and end_anchor overlap; "
                    "choose anchors that do not share text"
                ),
            }
    e = content.find(end_anchor, s + len(start_anchor))
    if e < 0:
        return {
            "success": False,
            "path": canonical_path,
            "error": (f"end_anchor not found after start_anchor in {canonical_path}"),
        }

    # Partial-line anchor guard (2026-05-26): anchors must BOTH start
    # AND end at a line boundary. A "line boundary" means the anchor
    # starts at \\n (or file edge) AND ends at \\n, or the char after
    # it is \\n (or EOF). Refuse by default; allow_partial_anchors is
    # an expert/debug escape only.
    if not allow_partial_anchors:

        def _anchor_at_boundary(
            _c: str,
            _pos: int,
            _a: str,
        ) -> bool:
            after = _pos + len(_a)
            if after >= len(_c):
                return True
            if _a and _a[-1] == "\n":
                return True
            return _c[after] == "\n"

        if not ((s == 0) or (content[s - 1] == "\n")):
            return {
                "success": False,
                "path": canonical_path,
                "error": (
                    "partial-line anchor: start_anchor must start AND end at a "
                    "line boundary (expert/debug escape: allow_partial_anchors=True; "
                    "for inline tweaks use mode='string' instead)."
                ),
            }
        if not _anchor_at_boundary(content, s, start_anchor):
            return {
                "success": False,
                "path": canonical_path,
                "error": (
                    "partial-line anchor: start_anchor must start AND end at a "
                    "line boundary (expert/debug escape: allow_partial_anchors=True; "
                    "for inline tweaks use mode='string' instead)."
                ),
            }
        if not ((e == 0) or (content[e - 1] == "\n")):
            return {
                "success": False,
                "path": canonical_path,
                "error": (
                    "partial-line anchor: end_anchor must start AND end at a "
                    "line boundary (expert/debug escape: allow_partial_anchors=True; "
                    "for inline tweaks use mode='string' instead)."
                ),
            }
        if not _anchor_at_boundary(content, e, end_anchor):
            return {
                "success": False,
                "path": canonical_path,
                "error": (
                    "partial-line anchor: end_anchor must start AND end at a "
                    "line boundary (expert/debug escape: allow_partial_anchors=True; "
                    "for inline tweaks use mode='string' instead)."
                ),
            }

    # inclusive (#1008): consume the anchors themselves. Adjacent anchors
    # are a valid (non-empty) span here, and the BETWEEN-mode foot-gun
    # guards do not apply - the replacement legitimately restates or
    # rewrites the anchor text.
    if inclusive:
        span_left = s
        span_right = e + len(end_anchor)
    else:
        span_left = s + len(start_anchor)
        span_right = e
    if not inclusive and span_left == span_right:
        return {
            "success": False,
            "path": canonical_path,
            "error": ("empty span between anchors — use ai_replace(mode='string') to insert content"),
        }

    # Foot-gun guard (2026-05-03): anchors PERSIST; replacement only
    # fills the content BETWEEN them.
    if not inclusive and replacement.startswith(start_anchor):
        return {
            "success": False,
            "path": canonical_path,
            "error": (
                "replacement starts with start_anchor — would double "
                "the boundary. Anchors persist; replacement fills only "
                "the BETWEEN. Drop the start_anchor from replacement, "
                "or use ai_replace(mode='string') for full-region replace."
            ),
        }
    if not inclusive and replacement.endswith(end_anchor):
        return {
            "success": False,
            "path": canonical_path,
            "error": (
                "replacement ends with end_anchor — would double the "
                "boundary. Anchors persist; replacement fills only the "
                "BETWEEN. Drop the end_anchor from replacement, or "
                "use ai_replace(mode='string') for full-region replace."
            ),
        }

    # Line-frame the replacement (Empire 2026-06-20): in default (line-aligned) mode
    # the replaced span consumed the newline AFTER start_anchor and the one BEFORE
    # end_anchor, so a replacement lacking them gets GLUED onto the anchor lines
    # (`def f():  body` -> "unexpected indent"; or a silently joined comment, which
    # really happened to a deploy-gate guard comment). Restore the framing so the
    # replacement occupies whole lines. Partial-anchor (expert) mode keeps raw
    # concatenation — there the caller owns exact byte placement.
    if allow_partial_anchors:
        framed = replacement
    elif inclusive and replacement == "":
        # Block DELETION: nothing to frame -- injecting a "\n" here left a stray
        # blank line. If the anchors did not carry their own line terminator the
        # span ends just before one; consume it so the deletion removes whole
        # lines (mirrors what anchors WITH a trailing "\n" already achieve).
        framed = ""
        if span_right < len(content) and content[span_right] == "\n":
            span_right += 1
    else:
        # Line-frame so the replacement occupies whole lines, WITHOUT doubling a
        # newline the anchor already carries. Whether a newline exists at the LEFT
        # boundary depends on whether start_anchor included its own trailing "\n"
        # (span_left then sits AFTER it), so test the actual adjacent char — NOT
        # replacement.startswith("\n"), which doubled the newline when the anchor
        # included it (Empire 2026-06-20 regression; test_edit_checkpoint).
        framed = replacement
        # Add a separating newline at a boundary ONLY if there isn't already one on
        # either side of the join: the boundary content (anchor may carry its own
        # trailing/leading "\n" → span sits past it) OR the replacement itself. The
        # prior code tested only replacement.startswith/endswith, which doubled the
        # newline when the ANCHOR carried it (test_edit_checkpoint); testing only the
        # content would double it when the CALLER pre-framed (test ..._not_doubled).
        # File edges count as boundaries (reachable only with inclusive=True,
        # where the span may start at offset 0 or run to EOF).
        left_has_nl = span_left == 0 or content[span_left - 1] == "\n"
        right_has_nl = span_right >= len(content) or content[span_right] == "\n"
        if not (left_has_nl or framed.startswith("\n")):
            framed = "\n" + framed
        if not (right_has_nl or framed.endswith("\n")):
            framed = framed + "\n"
    new_content = content[:span_left] + framed + content[span_right:]

    err = _validate_write(project_root, abs_path, before=content, after=new_content)
    if err:
        return {
            "success": False,
            "path": canonical_path,
            "error": (
                f"Syntax err: {err} "
                + (
                    "(inclusive=True: both anchors were consumed and replaced — "
                    if inclusive
                    else "(anchors persist and replacement fills only the BETWEEN — "
                )
                + "a partial-line anchor or malformed replacement may have "
                "produced invalid syntax)"
            ),
        }

    if _would_remove_sentinel(abs_path, new_content):
        return {
            "success": False,
            "path": canonical_path,
            "error": (
                f"🛑 SENTINEL REMOVAL DETECTED: {canonical_path}. This edit would remove the DO NOT TOUCH header."
            ),
        }

    first_match_line = content[:s].count("\n") + 1
    old_span = content[span_left:span_right]
    try:
        from .edit_history import EditHistoryStore

        EditHistoryStore().record_edit(
            project_root,
            canonical_path,
            "anchor_replace",
            old_content=old_span,
            new_content=replacement,
            start_line=first_match_line,
        )
    except Exception:
        pass

    # Pre-mutation restore point — parity with str_replace. After ALL guards
    # (path/sensitive/anchor uniqueness/boundary/empty-span/foot-gun/syntax/
    # sentinel) and before the CRLF restore + write_text, so a refused edit
    # never creates a checkpoint and a successful edit always has one.
    checkpoint = _edit_checkpoint(
        project_root,
        canonical_path,
        "anchor_replace",
        provenance=provenance,
    )

    if has_crlf:
        new_content = new_content.replace("\n", "\r\n")
    refusal = _containment_refusal(abs_path)
    if refusal:
        return {"success": False, "path": canonical_path, "error": refusal}
    abs_path.write_text(new_content, encoding="utf-8", newline="")
    return {
        "success": True,
        "path": canonical_path,
        "changed": 1,
        "replacements": 1,
        "first_match_line": first_match_line,
        "match_count": 1,
        "old_span": old_span,
        "checkpoint": checkpoint,
    }


@governed_project_mutation("file_ops.batch_str_replace")
def batch_str_replace(
    project_root: Path,
    edits: list[dict[str, object]],
    *,
    atomic: bool = True,
    config_edit_mode: ConfigEditMode | None = None,
    large_batch_confirm: bool = False,
    before_write: Callable[[list[str]], object] | None = None,
) -> dict[str, object]:
    """Apply multiple string-match replacements atomically across files.

    ``before_write``: as for batch_edit - called after all validation, before
    the first write; a raise or falsy result writes nothing.

    Each edit: { "path": str, "old_str": str, "new_str": str, "replace_all": bool? }

    Args:
        project_root: Project root directory.
        edits: List of string-match edit operations.
        atomic: All-or-nothing mode (default True).

    Returns:
        { "success": bool, "total": int, "applied": int, "failed": int, "results": [...], "error": str | None }

    """
    try:
        _validate_project_root(project_root, write=True)
    except ValueError as exc:
        return {
            "success": False,
            "total": len(edits),
            "applied": 0,
            "failed": len(edits),
            "results": [],
            "error": str(exc),
        }

    if len(edits) > BATCH_CONFIRM_THRESHOLD and not large_batch_confirm:
        return {
            "success": False,
            "total": len(edits),
            "applied": 0,
            "failed": len(edits),
            "results": [],
            "error": (
                f"Batch of {len(edits)} edits exceeds safety threshold "
                f"({BATCH_CONFIRM_THRESHOLD}). Pass large_batch_confirm=True "
                f"to proceed, or split into smaller batches."
            ),
        }

    # Phase 1: validate all edits and compute replacements
    file_cache: dict[str, str] = {}
    file_snapshots: dict[str, bytes | None] = {}  # raw bytes each edit was computed from
    file_paths: dict[str, Path] = {}
    file_crlf: dict[str, bool] = {}  # per-file CRLF, restored on write
    # Per-file ORIGINAL snapshot (file_cache is mutated as edits apply): the
    # Ruff edit gate's BEFORE, from the same read the edits were built on.
    file_originals: dict[str, str] = {}
    validations: list[dict[str, object]] = []

    for edit_index, edit in enumerate(edits):
        path = str(edit.get("path") or "")
        if not path:
            validations.append(
                {
                    "success": False,
                    "path": "",
                    "edit_index": edit_index,
                    "error": f"Edit #{edit_index}: path required.",
                },
            )
            continue

        # EOL tolerance: match + apply in LF space so a LF-vs-CRLF
        # mismatch never fails a match (the file's CRLF is restored on
        # write). Other whitespace — spaces / tabs / indentation — is NOT
        # normalized and still matters.
        old_str = str(edit.get("old_str") or edit.get("old_string") or "").replace("\r\n", "\n")
        new_str = str(edit.get("new_str") or edit.get("new_string") or "").replace("\r\n", "\n")
        replace_all = bool(edit.get("replace_all", False))

        try:
            abs_path = _resolve_path(
                project_root,
                path,
                write=True,
                config_edit_mode=config_edit_mode,
            )
            _check_sensitive(path)
            canonical_path = _canonical_relative_path(project_root, abs_path)

            if canonical_path not in file_cache:
                # PORTABILITY (2026-05-26): 3.12-compat read with
                # newline="" — Path.read_text gained `newline` in 3.13.
                file_snapshots[canonical_path] = _snapshot_bytes(abs_path)  # BEFORE the text read
                with abs_path.open(encoding="utf-8-sig", newline="") as _f:
                    raw = _f.read()
                file_crlf[canonical_path] = "\r\n" in raw
                file_cache[canonical_path] = raw.replace("\r\n", "\n")
                file_originals[canonical_path] = file_cache[canonical_path]
                file_paths[canonical_path] = abs_path

            content = file_cache[canonical_path]
            # Empty old_str would collapse every boundary in the file to
            # a match; reject explicitly so the caller sees a clear
            # reason instead of a nonsense N+1 match count.
            if not old_str:
                validations.append(
                    {
                        "success": False,
                        "path": canonical_path,
                        "edit_index": edit_index,
                        "error": f"Edit #{edit_index}: old_str empty.",
                    },
                )
                continue
            count = content.count(old_str)

            if count == 0:
                preview = old_str[:50] + ("..." if len(old_str) > 50 else "")
                validations.append(
                    {
                        "success": False,
                        "path": canonical_path,
                        "edit_index": edit_index,
                        "error": f"Edit #{edit_index}: no match for: {preview}",
                    },
                )
                continue
            if count > 1 and not replace_all:
                preview = old_str[:50] + ("..." if len(old_str) > 50 else "")
                validations.append(
                    {
                        "success": False,
                        "path": canonical_path,
                        "edit_index": edit_index,
                        "error": f"Edit #{edit_index}: {count} matches for: {preview}",
                    },
                )
                continue

            # Apply to cached content so subsequent edits on same file see prior changes
            if replace_all:
                file_cache[canonical_path] = content.replace(old_str, new_str)
            else:
                file_cache[canonical_path] = content.replace(old_str, new_str, 1)

            validations.append({"success": True, "path": canonical_path})

        except (ValueError, FileNotFoundError) as exc:
            validations.append({"success": False, "path": path, "error": str(exc)})

    failures = [v for v in validations if not v["success"]]

    if atomic and failures:
        return {
            "success": False,
            "total": len(edits),
            "applied": 0,
            "failed": len(failures),
            "results": validations,
            "error": f"{len(failures)} edits bad. atomic = no change.",
        }

    # Phase 2: validate EVERY final full-file content, then write them all.
    # Validating and writing file by file wrote earlier files before a later
    # one failed its syntax check, while the result said applied:0.
    # Track whether this is Phase-1 (match failure) or Phase-2 (syntax failure)
    pending: list[tuple[str, Path, bytes]] = []
    for canonical_path, content in file_cache.items():
        abs_path = file_paths[canonical_path]
        syntax_err = _validate_write(
            project_root,
            abs_path,
            before=file_originals[canonical_path],
            after=content,
        )
        if syntax_err:
            return {
                "success": False,
                "total": len(edits),
                "applied": 0,
                "failed": 0,  # Not a per-edit failure — syntax of final content
                "stage": "final_syntax",  # Distinguish from Phase-1 match failures
                "reason": "batch.syntax_final",
                "results": validations,
                "error": f"Final syntax invalid ({canonical_path}): {syntax_err}",
            }
        out_text = content
        if file_crlf.get(canonical_path):
            out_text = content.replace("\n", "\r\n")  # restore file's CRLF
        data = _encode_for_batch(canonical_path, out_text)
        if isinstance(data, dict):
            return {**data, "total": len(edits), "results": validations}
        pending.append((canonical_path, abs_path, data))
    guard_refusal = _run_before_write(before_write, pending, edits, validations, snapshots=file_snapshots)
    if guard_refusal is not None:
        return guard_refusal
    write_failure = _apply_batch_writes(pending)
    if write_failure is not None:
        return _batch_write_failure_receipt(edits, validations, write_failure)

    applied = len(validations) - len(failures)
    return {
        "success": len(failures) == 0,
        "total": len(edits),
        "applied": applied,
        "failed": len(failures),
        "results": validations,
        **({"error": f"{len(failures)} edit(s) failed."} if failures else {}),
    }


@governed_project_mutation("file_ops.extract_block")
def extract_block(
    project_root: Path,
    source_path: str,
    start_line: int,
    end_line: int,
    target_path: str,
    *,
    target_position: str = "append",
    target_line: int | None = None,
    remove_from_source: bool = True,
) -> dict[str, object]:
    """Extract a code block from source and place it in target.

    Args:
        source_path: File to extract from.
        start_line: First line of block (1-indexed, inclusive).
        end_line: Last line of block (inclusive).
        target_path: File to place block in (created if missing).
        target_position: 'append' (end of file), 'prepend' (start), or 'at_line' (use target_line).
        target_line: Insert before this line when target_position='at_line'.
        remove_from_source: If True, remove the block from source after copying.

    """
    try:
        _validate_project_root(project_root, write=True)
    except ValueError as exc:
        return {"success": False, "error": str(exc)}

    try:
        src_abs = _resolve_path(project_root, source_path, write=remove_from_source)
        _check_sensitive(source_path)
    except ValueError as exc:
        return {"success": False, "error": str(exc)}

    try:
        tgt_abs = _resolve_path(project_root, target_path, write=True)
        _check_sensitive(target_path)
    except ValueError as exc:
        return {"success": False, "error": str(exc)}

    src_lines = _read_file_lines(src_abs)
    total = len(src_lines)

    if start_line < 1 or start_line > total:
        return {
            "success": False,
            "error": f"start_line {start_line} out of range (file has {total} lines)",
        }
    if end_line < start_line or end_line > total:
        return {"success": False, "error": f"end_line {end_line} out of range"}

    block = src_lines[start_line - 1 : end_line]

    # Build target content
    if tgt_abs.is_file():
        tgt_lines = _read_file_lines(tgt_abs)
    else:
        tgt_lines = []

    pos = target_position.strip().lower()
    if pos == "append":
        new_tgt_lines = tgt_lines + block
    elif pos == "prepend":
        new_tgt_lines = block + tgt_lines
    elif pos == "at_line" and target_line is not None:
        insert_at = max(0, min(target_line - 1, len(tgt_lines)))
        new_tgt_lines = tgt_lines[:insert_at] + block + tgt_lines[insert_at:]
    else:
        return {"success": False, "error": f"Invalid target_position: {target_position}"}
    # Validate BOTH results BEFORE writing either: SYNTAX/integrity only, via the
    # same _check_syntax every writer uses (it replaced the old ast + bracket
    # counting _check_parse). NO Ruff here, deliberately (r0b1 6dfbdf10-52b):
    # this is an INTERMEDIATE state. The composed surface (ai_extract_block /
    # ai_extract_symbol / ai_refactor_extract) runs import management next, so a
    # target can be F821 here and clean once `import os` is added. Ruff judges
    # the FINAL composed state there (server_code_tools._deslop_final_ruff_gate),
    # and ai_deslop_apply rolls both files back on a refusal.
    new_src_lines = (
        src_lines[: start_line - 1] + src_lines[end_line:] if remove_from_source else src_lines
    )

    def _as_written(lines: list[str], final_newline: bool) -> str:
        text = "\n".join(lines)
        return text + "\n" if final_newline and lines else text

    src_final_nl = _file_ends_with_newline(src_abs) if new_src_lines else True

    src_error = (
        _check_syntax(src_abs, _as_written(new_src_lines, src_final_nl))
        if remove_from_source
        else None
    )
    tgt_error = _check_syntax(tgt_abs, _as_written(new_tgt_lines, True))

    if src_error:
        return {
            "success": False,
            "error": f"Extraction would break the source file: {src_error}",
            "hint": "The block boundary may be wrong — check start_line/end_line include the complete symbol.",
        }
    if tgt_error:
        return {
            "success": False,
            "error": f"Extraction would break the target file: {tgt_error}",
            "hint": "The extracted block may be incomplete or need imports/context in the target.",
        }

    # Write target (#1316: containment re-checked before the mkdir; _write_lines
    # re-checks before each write)
    refusal = _containment_refusal(tgt_abs)
    if refusal:
        return {"success": False, "error": refusal}
    tgt_abs.parent.mkdir(parents=True, exist_ok=True)
    _write_lines(tgt_abs, new_tgt_lines, final_newline=True)

    # Remove from source
    lines_removed = 0
    if remove_from_source:
        _write_lines(src_abs, new_src_lines, final_newline=src_final_nl)
        lines_removed = len(block)

    src_canonical = _canonical_relative_path(project_root, src_abs)
    tgt_canonical = _canonical_relative_path(project_root, tgt_abs)

    return {
        "success": True,
        "source": src_canonical,
        "target": tgt_canonical,
        "extracted": len(block),
        "removed": lines_removed,
        "position": pos,
    }
