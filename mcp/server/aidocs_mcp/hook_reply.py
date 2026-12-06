"""The ONE reader of the assistant's final reply on a Stop / SubagentStop hook.

Claude Code sends the reply as ``last_assistant_message`` (hooks reference).
Stop consumers read the reply through :func:`resolve_stop_reply` so the field
name lives in one place. A reader of only ``message`` silently saw an empty
reply on every live turn: all assistant_turn_end audits had message_len=0.

String-only canonical field:
  * ``last_assistant_message`` PRESENT is authoritative -- even when empty. A
    present-but-empty primary never falls back to ``message``.
  * ``message`` is read ONLY when the primary key is ABSENT (legacy payloads).
  * A non-string value in the key that decides is ``malformed``: no text.

Callers: lifecycle_service (assistant_turn_end audit) and receive_lease_stop
(Consul turn key and turn mirror).

Deliberately NOT wired: claude_hook's failure-stewardship excuse lint still
passes ``payload["message"]`` as its report text. Routing it through this
resolver was blocked by Argus: the lexical excuse matcher hard-blocks ordinary
answers that quote, negate or document phrases such as "pre-existing", even
with no failing test. That work is kept on fix/stop-reply-field.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

PRIMARY_FIELD = "last_assistant_message"
LEGACY_FIELD = "message"
FIELD_MALFORMED = "malformed"
FIELD_ABSENT = "absent"


def resolve_stop_reply(payload: Mapping[str, Any] | None) -> tuple[str, str]:
    """Return ``(text, field)``: the reply text and what supplied it --
    'last_assistant_message' | 'message' | 'malformed' | 'absent'."""
    if not isinstance(payload, Mapping):
        return "", FIELD_ABSENT
    for field in (PRIMARY_FIELD, LEGACY_FIELD):
        if field in payload:
            value = payload[field]
            if isinstance(value, str):
                return value, field
            return "", FIELD_MALFORMED
    return "", FIELD_ABSENT
