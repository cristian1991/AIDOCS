"""Read git configuration files without running git.

Standard library only: ``mcp/scripts/audit_tenant_git_exec.py`` loads this file
by path, and ``gate_git_confinement`` judges checkouts with it before the web
gate starts git in one.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

_ESCAPES = {"n": "\n", "t": "\t", "b": "\b", '"': '"', "\\": "\\"}
_VARIABLE = re.compile(r"[A-Za-z][A-Za-z0-9-]*")
_SECTION = re.compile(r"[A-Za-z0-9.-]+")


def parse_config(
    text: str, *, collapse_whitespace: bool = False
) -> Iterator[tuple[str, str | None, str, str]]:
    """(section, subsection, variable, value) in file order, as git reads them.

    Section and variable are lower-cased; a quoted subsection keeps its case. A
    variable with no ``=`` reads as ``true``. Raises ``ValueError`` where git
    would refuse the file, after yielding everything before that point.

    One thing differs between git RELEASES, not between platforms: the gap
    between the words of an unquoted value, also across a backslash
    continuation. Older git (Ubuntu's 2.43) turns every character of the gap into
    one space; newer git (Git for Windows 2.53) keeps it as written. The default
    is the newer; ``collapse_whitespace=True`` is the older. The two never differ
    in which words a value has, which is all a judgement of a value may use.
    """
    text = text.lstrip("﻿").replace("\r\n", "\n")
    pos, end = 0, len(text)
    section: str | None = None
    subsection: str | None = None
    while pos < end:
        char = text[pos]
        if char.isspace():
            pos += 1
        elif char in "#;":
            pos = _end_of_line(text, pos)
        elif char == "[":
            section, subsection, pos = _header(text, pos + 1)
        else:
            match = _VARIABLE.match(text, pos)
            if section is None or match is None:
                raise ValueError("not a variable")
            pos = match.end()
            while pos < end and text[pos] in " \t":
                pos += 1
            if pos < end and text[pos] == "=":
                value, pos = _value(text, pos + 1, collapse_whitespace)
            elif pos >= end or text[pos] in "\n#;":
                value, pos = "true", _end_of_line(text, pos)
            else:
                raise ValueError("junk after a variable name")
            yield section, subsection, match.group(0).lower(), value


def _end_of_line(text: str, pos: int) -> int:
    found = text.find("\n", pos)
    return len(text) if found < 0 else found


def _header(text: str, pos: int) -> tuple[str, str | None, int]:
    match = _SECTION.match(text, pos)
    if match is None:
        raise ValueError("bad section header")
    name, pos = match.group(0), match.end()
    if text[pos : pos + 1] == "]":
        section, dot, rest = name.lower().partition(".")
        return section, rest if dot else None, pos + 1
    while text[pos : pos + 1] in (" ", "\t"):
        pos += 1
    if text[pos : pos + 1] != '"':
        raise ValueError("bad section header")
    pos += 1
    chars: list[str] = []
    while pos < len(text) and text[pos] not in '"\n':
        if text[pos] == "\\" and pos + 1 < len(text) and text[pos + 1] != "\n":
            pos += 1
        chars.append(text[pos])
        pos += 1
    if text[pos : pos + 2] != '"]':
        raise ValueError("unterminated section header")
    return name.lower(), "".join(chars), pos + 2


def _value(text: str, pos: int, collapse_whitespace: bool = False) -> tuple[str, int]:
    out: list[str] = []
    pending = ""  # unquoted whitespace, kept only if something follows it
    quoted = False
    while pos < len(text) and text[pos] != "\n":
        char = text[pos]
        if not quoted and char in "#;":
            pos = _end_of_line(text, pos)
            break
        if not quoted and char in " \t\r":
            if out:
                pending += char
            pos += 1
            continue
        out.append(" " * len(pending) if collapse_whitespace else pending)
        pending = ""
        if char == '"':
            quoted = not quoted
        elif char == "\\":
            follower = text[pos + 1 : pos + 2]
            pos += 1
            # git reads the end of the file as a newline, so a backslash that is
            # the last character continues the value onto nothing, as it does
            # before a real newline.
            if follower not in ("\n", ""):
                if follower not in _ESCAPES:
                    raise ValueError("bad escape")
                out.append(_ESCAPES[follower])
        else:
            out.append(char)
        pos += 1
    if quoted:
        raise ValueError("unterminated quote")
    return "".join(out), pos
