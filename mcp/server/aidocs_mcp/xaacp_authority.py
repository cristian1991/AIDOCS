"""Cross-surface XAACP authority adapter.

Local/unbound projects keep ``conductor_comms`` SQLite as their authority.
A cloud-bound project must not fork message truth by checkout root, so an
AIDOCS edge forwards the existing ``ai_msg`` contract to the authenticated
MCP gate (``POST /v1/mcp``), which answers it for the project; this module
adds transport, not a second state machine.

The model never supplies transport identity or credentials. ``hostSession`` /
``hostKind`` are read from the current AIDOCS request context and carried in
MCP ``_meta``; the gate composes them with the authenticated principal just as
it does for ``openai/session``. Project/session claims are constraints only.
This adapter first resolves WHICH SESSION from the caller's own managed
binding (never the gate's per-user selection), reads the project the gate has
selected for the caller, and refuses any disagreement before calling
``ai_msg``.
"""
from __future__ import annotations

import contextlib
import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

DEFAULT_GATE_URL = "https://mcp.codenexus.cloud"


def _error(status: str, detail: str, **extra: Any) -> dict:
    return {"ok": False, "status": status, "error": detail, **extra}


def _gate_says_bind_needed(reply: dict | None) -> bool:
    """Does this gate answer mean "this caller holds no gate-side binding"?

    Two structured shapes, and only these (#1121; r0b1 ruling 5554a483-a50):
    the dispatcher's own ``needs_binding``, and the gate's tool-AUTHORIZATION
    refusal ``{status: refused, error: managed_mode_inactive}`` -- which is
    what an unbound caller actually meets, because that layer refuses the
    ``ai_msg`` before the dispatcher runs. Structured fields only, never the
    detail prose; any other refusal (scope, auth, project, transport) is not
    a bind cue. ONLY ``connect_and_attach`` may act on this: an ordinary XAACP
    call and the lifecycle attach never bind (#1095 804329fc).
    """
    status = str((reply or {}).get("status") or "")
    if status == "needs_binding":
        return True
    return status == "refused" and str((reply or {}).get("error") or "") == "managed_mode_inactive"


def _rpc_bytes(rpc: dict) -> bytes:
    """THE one serialization of an outgoing JSON-RPC body (#1074 round 6).

    The native proof signs ``body_sha256`` over the exact bytes on the wire,
    so the signer and the sender must share this function -- never two
    ``json.dumps`` calls that merely look alike."""
    return json.dumps(rpc, ensure_ascii=False).encode("utf-8")


def carry_optional_args(args: dict, payload: dict) -> dict:
    """The gate ai_msg arguments a forward carries only when supplied: a
    fixed argument set DROPS what it does not name, so each optional one is
    listed here (8d84 phase 3: a dropped target_project_id would deliver a
    cross-project send as a same-project one). Mutates and returns ``args``."""
    target_project_id = str(payload.get("target_project_id") or "").strip()
    if target_project_id:
        args["target_project_id"] = target_project_id
    # The send SUBJECT, carried whenever supplied (the gate enforces it).
    subject = str(payload.get("subject") or "")
    if subject:
        args["subject"] = subject
    # The subject list's (and xaacp_read's) page offset, carried whenever set.
    if payload.get("offset"):
        args["offset"] = payload["offset"]
    # An echoed wait_next receipt, carried whenever supplied.
    if str(payload.get("receipt") or "").strip():
        args["receipt"] = str(payload["receipt"])
    if str(payload.get("page_token") or "").strip():
        args["page_token"] = str(payload["page_token"])
    # The self-set nickname: carried for its own mode, even when empty
    # (empty clears).
    if str(payload.get("mode") or "").strip().lower() == "xaacp_nickname":
        args["nickname"] = str(payload.get("nickname") or "")
    # #1318 I14/I15: xaacp_read's page size and echoed layout, whenever set.
    if int(payload.get("page_chars") or 0) > 0:
        args["page_chars"] = int(payload["page_chars"])
    if str(payload.get("page_layout") or "").strip():
        args["page_layout"] = str(payload["page_layout"])
    return args


class RemoteMcpXaacpAuthority:
    """Forward XAACP through the canonical gate-side ``ai_msg`` implementation."""

    def __init__(
        self,
        *,
        base_url: str,
        token: str,
        project_id: str,
        http: Callable[[dict, dict[str, str]], dict] | None = None,
        timeout: float = 30.0,
        native_signer: Any = None,
        renew_credential: Callable[[str], str] | None = None,
        current_bearer: Callable[[], str] | None = None,
    ) -> None:
        from .native_proof import canonical_mcp_url

        # htu is derived from the CONFIGURED gate URL only (coordinator Q1).
        self._url = canonical_mcp_url(str(base_url or DEFAULT_GATE_URL))
        self._token = str(token or "").strip()
        self._project_id = str(project_id or "").strip()
        self._http = http or self._urllib_call
        self._http_injected = http is not None
        self._timeout = float(timeout)
        #: #1074 round 6: this install's per-call proof signer, or None (then
        #: no proof is sent and the gate refuses native claims -- fail closed).
        self._native_signer = native_signer
        #: Given the bearer the gate just refused with a 401, return a
        #: DIFFERENT usable bearer from the one renewal door, or "". None (the
        #: default) never renews: the 401 is the answer. See `_tool_call`.
        self._renew_credential = renew_credential
        #: Operator decision 2026-10-18 ("a token expiring must not affect an
        #: XAACP wait"): the bearer for EACH request (each park slice), read
        #: from the credential store -- see `current_gate_bearer`. "" means
        #: no usable credential: nothing is sent. None (the default) keeps the
        #: bearer captured at construction.
        self._current_bearer = current_bearer

    @property
    def pinned_project_id(self) -> str:
        """The canonical project this authority was RESOLVED for (#1095, r0b2
        68842fc6-547). An owed attach records this, never a re-classification
        made after the attempt."""
        return self._project_id

    def _urllib_call(self, rpc: dict, headers: dict[str, str]) -> dict:
        from .governed_egress import assert_egress_allowed

        host = urllib.parse.urlparse(self._url).hostname or ""
        assert_egress_allowed(self._url, purpose="xaacp_authority", allow_hosts=[host])
        req = urllib.request.Request(
            self._url,
            data=_rpc_bytes(rpc),
            method="POST",
            headers=headers,
        )
        with urllib.request.urlopen(req, timeout=self._timeout) as resp:  # noqa: S310 governed above
            return json.loads(resp.read().decode("utf-8"))

    @staticmethod
    def _result_payload(reply: dict) -> dict:
        if not isinstance(reply, dict):
            return _error("unavailable", "xaacp hub returned a non-object response")
        if isinstance(reply.get("error"), dict):
            err = reply["error"]
            data = err.get("data")
            if isinstance(data, dict):
                return {"ok": False, "status": "refused", "error": str(err.get("message") or "gate refusal"),
                        **data}
            # #1019: A NON-DICT `data` IS THE DETAIL, AND IT USED TO BE THROWN
            # AWAY. `message or data` means that whenever the gate sent BOTH a
            # short code and a sentence, the sentence lost -- so an
            # insufficient_scope refusal reached the operator as the bare word
            # "insufficient_scope" while the gate had actually said WHICH scope
            # ("token lacks xaacp_write scope", built by _oge_scope_edit).
            # Measured 2026-09-04: diagnosing one such refusal took a bundle
            # rebuild and a source trace to learn what the gate had already
            # said. The code stays the `error` (callers match on it); the
            # sentence is carried alongside as `detail` instead of being
            # dropped. Same absence-vs-negative collapse as #997, one layer up.
            detail = str(data).strip() if data not in (None, "") else ""
            message = str(err.get("message") or "").strip()
            # NB `_error`'s second positional IS the `error` field, so the
            # sentence rides beside it under its own name rather than through
            # that slot.
            if message and detail and detail != message:
                return {
                    "ok": False,
                    "status": "refused",
                    "error": message,
                    "detail": detail,
                }
            return _error("refused", message or detail or "gate refusal")
        try:
            text = reply["result"]["content"][0]["text"]
            parsed = json.loads(text)
            return parsed if isinstance(parsed, dict) else _error("unavailable", "xaacp hub returned a non-object tool result")
        except Exception:
            result = reply.get("result")
            return result if isinstance(result, dict) else _error("unavailable", "xaacp hub returned an unreadable tool result")

    def _tool_call(self, name: str, args: dict, meta: dict[str, str]) -> dict:
        """One forwarded tool call, surviving its bearer's expiry (2026-10-18).

        A forwarded wait_next park reuses THIS authority for every slice, and
        the bearer it was built with lives the gate's 3600 s; renewal is due
        only in the last 300 s, at construction. So a park that outlives its
        bearer met a 401 on a later slice -- hourly, measured 2026-10-18.

        ONE renew-and-resend on a 401, and only on a 401: the gate's AUTH
        STAGE answers an unknown/expired/revoked bearer with 401 BEFORE any
        tool runs (``outer_gate_transport._ogt_authenticate``), so the refused
        request claimed nothing and handed nothing out -- resending it, even a
        wait_next, cannot double-deliver. #992 holds: the refusal is filed
        against the bearer it refused, the renewal is the one door's
        (``ensure_gate_credential``, its own claim/window bounds), the refused
        bearer is never presented again, and there is at most ONE resend.
        403 / 429 / 5xx / transport errors are never resent here.
        """
        # r0b2 (2): `presented` is the bearer the request's header CARRIED,
        # pinned inside `_tool_call_once` -- never a later read of
        # `self._token`, which another caller may have moved in between.
        bearer: str | None = None
        if self._current_bearer is not None:
            # THE CURRENT BEARER, NOT THE BUILT-WITH COPY. A park reuses this
            # authority for every slice; the store holds whatever the last
            # renewal (here or in another process) produced.
            try:
                bearer = str(self._current_bearer() or "").strip()
            except Exception:  # noqa: BLE001 -- an unreadable store proves nothing
                bearer = ""
            if not bearer:
                return _error(
                    "unavailable",
                    "this machine holds no usable gate credential for this request "
                    "(refused, absent, or renewal failed); refusing to fork XAACP "
                    "into local SQLite and spending no request. If it keeps "
                    "failing, sign in again from the Dashboard.",
                )
            self._token = bearer
        out, status, presented = self._tool_call_once(name, args, meta, bearer=bearer)
        if status != 401 or self._renew_credential is None:
            return out
        try:
            replacement = str(self._renew_credential(presented) or "").strip()
        except Exception:  # noqa: BLE001 -- a broken renewal leaves the 401 as the answer
            replacement = ""
        if not replacement or replacement == presented:
            return out
        self._token = replacement
        resent, _status, _carried = self._tool_call_once(name, args, meta, bearer=replacement)
        return resent

    def _tool_call_once(
        self, name: str, args: dict, meta: dict[str, str], *, bearer: str | None = None
    ) -> tuple[dict, int, str]:
        """One HTTP exchange: (payload, http_status, carried_bearer).

        ``http_status`` is the HTTP error code, 200 on success, 0 otherwise.
        THE BEARER IS READ ONCE (r0b2 (2)): ``token`` is pinned here and is
        the only value used for the header, the native proof and the filing,
        and it is returned so the caller's renewal question and "different
        bearer" comparison name it too. A concurrent change to
        ``self._token`` can therefore never file a refusal against a bearer
        this request did not carry, nor make the refused bearer look new.
        """
        token = self._token if bearer is None else bearer
        rpc = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": args, "_meta": meta},
        }
        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "User-Agent": "aidocs-xaacp-edge",
        }
        # #1074 round 6: prove THIS install on THIS request -- a signature over
        # the exact bytes sent (``_rpc_bytes``), the configured htu and this
        # bearer. A signing failure sends no proof (the gate then refuses the
        # native claims), never a weaker one.
        if self._native_signer is not None:
            from .native_proof import PROOF_HEADER

            try:
                headers[PROOF_HEADER] = self._native_signer.sign(
                    htu=self._url, body=_rpc_bytes(rpc), bearer=token
                )
            except Exception:  # noqa: BLE001 -- no proof is the honest fallback
                headers.pop(PROOF_HEADER, None)
        # FILE THE AUTHORITY'S VERDICT (#1000/#992). `record_gate_answer` is,
        # by its own docstring, "the single door every cloud-facing caller uses
        # after a live contact" — and XAACP was not using it. The #1000 spec
        # left this as a follow-up and it was never wired.
        #
        # THIS IS NOT OBSERVABILITY. A token the gate REJECTS BEFORE its local
        # expiry left no trace, so `cached_gate_credential` kept calling it
        # usable and passive inbox polling re-presented it on every subsequent
        # tool call. That is precisely the retry shape #992 exists to prevent,
        # and repeated failed requests can get a machine rate-limited at the
        # gate's edge, including the sign-in that would have fixed it.
        # Latching turns an unbounded retry into exactly one.
        #
        # 200 stamps, 401 latches, EVERYTHING ELSE FILES NOTHING — a 403 is an
        # authorization refusal that never poisons the shared credential (the
        # gate answers every bad bearer with 401), and a 429, a 5xx or a
        # timeout says nothing about the credential; latching on one would
        # lock the operator out on the gate's own rate limit. That
        # discrimination lives in record_gate_answer; this call site only
        # reports the status honestly.
        from .operator_token_resolution import record_gate_answer

        try:
            reply = self._http(rpc, headers)
        except urllib.error.HTTPError as exc:
            request_id = ""
            try:
                request_id = str(exc.headers.get("X-Request-Id") or "")
            except Exception:  # noqa: BLE001 -- a missing header must not mask the verdict
                request_id = ""
            with contextlib.suppress(Exception):
                # #1118: name the bearer THIS request presented, so a refusal
                # of a superseded bearer never latches the current one.
                record_gate_answer(
                    status=int(exc.code), request_id=request_id, presented_token=token
                )
            if exc.code == 403:
                # AUTHORIZATION, not credential death. Deliberately claims no
                # more than that: a proxy / WAF at the edge can answer 403
                # before the gate evaluates the bearer at all. Nothing was
                # latched, and signing in again would change nothing.
                return _error(
                    "unavailable",
                    "xaacp hub refused this call (HTTP 403). HTTP 403 is not "
                    "treated as credential invalid; the shared credential was "
                    "not latched.",
                ), 403, token
            if exc.code == 401:
                # NAME THE CAUSE. "HTTP 401" reads as a transport hiccup; this
                # is an authorization verdict. #1118: it is no longer always a
                # latch (a superseded or just-expiring bearer is renewed, not
                # latched), so the message does not claim one.
                return _error(
                    "unavailable",
                    f"xaacp hub refused this machine's gate credential (HTTP "
                    f"{exc.code}). If it was only expiring, AIDOCS renews it on its "
                    f"own; if it keeps failing, sign in again from the Dashboard.",
                ), 401, token
            return _error("unavailable", f"xaacp hub HTTP {exc.code}"), int(exc.code), token
        except (urllib.error.URLError, OSError, TimeoutError, ValueError) as exc:
            return _error("unavailable", f"xaacp hub unreachable: {type(exc).__name__}"), 0, token
        except Exception as exc:  # noqa: BLE001 -- remote authority must fail closed, never fork local
            return _error("unavailable", f"xaacp hub failed: {type(exc).__name__}"), 0, token
        # urlopen raises on every non-2xx, so reaching here IS the 200 answer.
        with contextlib.suppress(Exception):
            record_gate_answer(status=200)
        return self._result_payload(reply), 200, token

    def dispatch(self, project_root: Path, *, stream_op: dict | None = None, **payload: Any) -> dict:
        """Forward one ai_msg call. ``stream_op`` (#1235) is an INTERNAL op from
        in-process code (``conductor_comms._stream_remote_op``); the public
        payload never has it. It travels in _meta (``aidocs/streamOp``), never
        in the tool arguments."""
        from .mcp_server_runtime_helpers import (
            current_calling_agent_id,
            current_calling_host_kind,
            current_calling_host_session_id,
        )
        from .host_identity_wire import (
            META_AIDOCS_HOST_AGENT,
            META_AIDOCS_HOST_KIND,
            META_AIDOCS_HOST_SESSION,
            META_AIDOCS_PROJECT_ID,
            META_AIDOCS_SESSION_ID,
            META_AIDOCS_STREAM_OP,
        )

        if isinstance(payload.get("metadata"), dict) and "_stream_op" in payload["metadata"]:
            return _error(
                "forbidden",
                "metadata key '_stream_op' is an internal XAACP transport op and is "
                "never forwarded from a tool call (#1235)",
            )

        hsid = str(current_calling_host_session_id() or "").strip()
        hkind = str(current_calling_host_kind() or "").strip()
        hagent = str(current_calling_agent_id() or "").strip()
        requested_session = str(payload.get("session_id") or "").strip()
        if not hsid or not hkind or hkind == "unknown":
            return _error("forbidden", "caller has no canonical host identity for XAACP forwarding")
        # SEND BY NICKNAME (operator 2026-11-15): only a send may omit the
        # session; the gate's own dispatcher resolves it from the nickname in
        # its (org) scope. Every other mode names its session explicitly.
        is_send = str(payload.get("mode") or "").strip().lower() == "xaacp_send"
        if not requested_session and not is_send:
            return _error("invalid", "XAACP requires explicit session_id")

        # WHICH SESSION COMES FROM THE CALLER'S MANAGED BINDING (#1001, empire
        # law promoted-cc6c4ac686ee, 2026-09-03): "Managed binding proves WHICH
        # AIDOCS SESSION that caller selected ... no layer is allowed to invent,
        # inherit, heal, or substitute identity from a broader layer."
        #
        # THE DEFECT THIS REPLACES. This adapter asked the gate
        # `ai_session(mode='status')` and compared the answer against the
        # request. That answer is the TOKEN'S per-user selected session -- a
        # broader layer than the caller -- so after a fresh Dashboard login a
        # window bound to 'ubermega' was refused its own session with
        # bound_session_id='redteam' while `ai_session(status)` on the same
        # window said ubermega. Two surfaces, one caller, two answers.
        #
        # The gate's selection is now NEVER consulted here. A binding decides;
        # no binding is an honest refusal naming the missing binding and its
        # remedy, never a substituted selection. The gate side must apply the
        # same rule to its own copy (spec: .MEMORY/sessions/ubermega/
        # SPEC-1001-xaacp-session-from-binding.md).
        from .managed_mode_service import ManagedModeService, resolve_managed_session

        try:
            bound_session = resolve_managed_session(
                ManagedModeService(), project_root, host_session_id=hsid
            )
        except Exception as exc:  # noqa: BLE001 -- an unreadable binding is not a pass
            return _error(
                "forbidden",
                f"caller's managed binding could not be read: {type(exc).__name__}",
                host_session_id=hsid,
            )
        if not bound_session:
            return _error(
                # #1095 step 4: the same actionable status the gate returns.
                "needs_binding",
                "caller has no managed binding for this host session; XAACP "
                "resolves WHICH SESSION from that binding and never from the "
                "gate's per-user selection",
                host_session_id=hsid,
                missing_binding_host_session_id=hsid,
                remedy=f"ai_session(mode='connect', session_id='{requested_session}')",
            )
        if bound_session != requested_session and not is_send:
            return _error(
                "forbidden",
                "XAACP session_id does not match the caller's managed binding",
                bound_session_id=bound_session,
                host_session_id=hsid,
                resolved_via="managed_binding",
            )
        # A SEND may name another session (8d84 phases 1 and 3): the gate's
        # own dispatcher judges that target's authority exactly as the local
        # one does. Every other mode stays the caller's own session (above).

        meta = {
            META_AIDOCS_HOST_SESSION: hsid,
            META_AIDOCS_HOST_KIND: hkind,
            META_AIDOCS_PROJECT_ID: self._project_id,
            # THE CALLER'S SESSION, which is its proven managed binding --
            # never the requested TARGET. This used to send `requested_session`
            # and was only right because the two were forced equal; a send to
            # another session would otherwise tell the gate the caller was
            # bound somewhere it is not.
            META_AIDOCS_SESSION_ID: bound_session,
        }
        # #1007: WHO, one layer finer. A subagent inherits `hsid` from its
        # parent, so without this key the gate could only ever re-derive the
        # conductor and every subagent's directory row collapsed onto its
        # parent's actor. The key is OMITTED, never sent as "", because
        # set_request_host_identity stores blank as absent: an empty string on
        # the wire would be a third spelling of "no subagent" for the gate to
        # get wrong.
        if hagent:
            meta[META_AIDOCS_HOST_AGENT] = hagent
        if stream_op is not None:
            meta[META_AIDOCS_STREAM_OP] = dict(stream_op)

        # NO GATE-SELECTION PREFLIGHT (#1074 round 3, cross-all-agent XAACP).
        # This used to ask the gate `ai_project(status)` and refuse unless the
        # gate's SELECTED project equalled this local project -- "XAACP gate
        # project selection does not match this local project's binding".
        # After #1074 a selection belongs to ONE conversation/surface, so a
        # native caller's surface is unbound and every local conductor was
        # refused; before #1074 it only worked because the USER-WIDE selection
        # happened to match (the build-292 bleed). A single "selected project"
        # is the wrong question for a protocol whose agents live in different
        # projects and sessions.
        #
        # The caller's project identity is its LOCAL canonical project id
        # (META_AIDOCS_PROJECT_ID, #981 -- XAACP authority keys off project
        # IDENTITY). The gate verifies that claim against the principal's own
        # registry and ACL (GateProjectStore.resolve_selection's native branch
        # + current_if_visible / the executor), refusing an unknown or
        # unallowed project -- the one authority, applied gate-side. Cross-
        # project targets keep the 8d84 target authority unchanged.
        args = {
            "mode": payload.get("mode", ""),
            "session_id": requested_session,
            "target_actor_id": payload.get("target_actor_id", ""),
            "message_kind": payload.get("message_kind", ""),
            "body": payload.get("body", ""),
            "message_id": payload.get("message_id", ""),
            "correlation_id": payload.get("correlation_id", ""),
            "in_reply_to": payload.get("reply_to_id", ""),
            "decision": payload.get("decision", ""),
            "timeout_seconds": payload.get("timeout_seconds", 0.0),
            "unread_only": payload.get("unread_only", True),
            "mark_read": payload.get("mark_read", False),
            "limit": payload.get("limit", 50),
            "wake": payload.get("wake", False),
            "metadata": payload.get("metadata"),
            "ttl_seconds": payload.get("ttl_seconds"),
            "reason": payload.get("reason", ""),
        }
        # Every optional argument (cross-project target, subject, offsets,
        # receipt, page token, nickname, xaacp_read's page size and layout)
        # is carried whenever supplied -- one list, carry_optional_args.
        carry_optional_args(args, payload)
        # #1095 step 4 (r0b2 804329fc-66d): NO AUTO-CONNECT, NO AUTO-REGISTER.
        # This used to detect "no binding" in the gate's answer and call the
        # gate's ai_session(connect) itself -- a bind performed as a side effect
        # of an ordinary XAACP call. The gate's answer is now returned verbatim:
        # needs_binding (remedy: an explicit ai_session(connect), which attaches
        # via connect_and_attach) or needs_attach (remedy: an explicit
        # ai_msg(mode='xaacp_attach')). An ordinary call never binds anyone.
        # The protocol probe is a directory read, so it asks about a session
        # the caller may read: the requested one, or its own binding when a
        # nickname send leaves the target session to the gate.
        return self._protocol_call("ai_msg", args, meta, session_id=requested_session or bound_session)

    # ── the gate protocol marker (operator decision; no compat path) ─────

    #: Per gate connection (canonical gate URL) for the real transport; an
    #: injected transport (tests, harnesses) keeps its own per-instance cache.
    _PROTOCOL_VERIFIED: dict[str, int] = {}

    #: Modes that exist only from protocol 2 on.
    _PROTOCOL_MODES = frozenset({"xaacp_read", "xaacp_subjects"})

    def _protocol_cache(self) -> dict[str, int]:
        if self._http_injected:
            return self.__dict__.setdefault("_instance_protocol_cache", {})
        return RemoteMcpXaacpAuthority._PROTOCOL_VERIFIED

    def _needs_protocol(self, args: dict, meta: dict | None = None) -> bool:
        """Does this call rely on a protocol-2 feature? A send always does (its
        subject is required); so does any receipt / page_token / offset, a
        protocol-2 mode, and a forwarded stream op that carries a subject."""
        from .host_identity_wire import META_AIDOCS_STREAM_OP

        mode = str(args.get("mode") or "").strip().lower()
        if mode == "xaacp_send" or mode in self._PROTOCOL_MODES:
            return True
        if any(str(args.get(k) or "").strip() for k in ("subject", "receipt", "page_token")):
            return True
        if args.get("offset"):
            return True
        op = (meta or {}).get(META_AIDOCS_STREAM_OP) if isinstance(meta, dict) else None
        return isinstance(op, dict) and "subject" in op

    @staticmethod
    def _incompatible(why: str, **extra: Any) -> dict:
        from .xaacp_protocol import XAACP_PROTOCOL_VERSION

        return _error(
            "incompatible_gate",
            f"old gate detected: {why}. This client requires xaacp_protocol "
            f"{XAACP_PROTOCOL_VERSION}; upgrade the gate. Nothing is resent or replayed.",
            required_protocol=XAACP_PROTOCOL_VERSION,
            resent=False,
            **extra,
        )

    def _verify_protocol(self, meta: dict[str, str], session_id: str) -> str:
        """``(None, None)`` once THIS gate connection has shown a protocol-2
        marker. Otherwise ``(why, None)`` for an old gate, or ``(None, refusal)``
        when the gate REFUSED the probe before its dispatcher ran (a transport,
        auth or binding refusal, verbatim, so its remedy survives). Probes with
        xaacp_directory (pure, present on every gate build) only when nothing
        is cached."""
        from .xaacp_protocol import XAACP_PROTOCOL_VERSION, check

        cache = self._protocol_cache()
        if cache.get(self._url, 0) >= XAACP_PROTOCOL_VERSION:
            return None, None
        from .host_identity_wire import META_AIDOCS_STREAM_OP

        # The probe never carries an internal op (#1235): identity only.
        probe_meta = {k: v for k, v in (meta or {}).items() if k != META_AIDOCS_STREAM_OP}
        probe = self._tool_call("ai_msg", {"mode": "xaacp_directory", "session_id": session_id}, probe_meta)
        why = check(probe)
        if not why:
            cache[self._url] = int(probe["xaacp_protocol"])
            return None, None
        if self._pre_dispatch_refusal(probe):
            return None, {**probe, "protocol_verified": False}
        return why, None

    @staticmethod
    def _pre_dispatch_refusal(reply: Any) -> bool:
        """A reply that never reached the gate's ai_msg dispatcher (it carries no
        marker by construction): a transport failure or a JSON-RPC refusal."""
        return (
            isinstance(reply, dict)
            and reply.get("ok") is False
            and str(reply.get("status") or "") in {"unavailable", "refused"}
        )

    def _protocol_call(self, name: str, args: dict, meta: dict[str, str], *, session_id: str) -> dict:
        """One gate call, marker-guarded. Never retried, never replayed."""
        from .xaacp_protocol import check

        if not self._needs_protocol(args, meta):
            return self._tool_call(name, args, meta)
        why, refusal = self._verify_protocol(meta, session_id)
        if refusal is not None:
            return refusal
        if why:
            return self._incompatible(why)
        out = self._tool_call(name, args, meta)
        lost = check(out)
        if lost and not self._pre_dispatch_refusal(out):
            # The gate behind this connection stopped speaking protocol 2
            # (an incompatible rollback). The call may already have run there;
            # it is reported, the cache is dropped, and it is NOT resent.
            self._protocol_cache().pop(self._url, None)
            return self._incompatible(lost + " on a reply after verification", may_have_executed=True,
                                      gate_reply=out if isinstance(out, dict) else None)
        return out

    @staticmethod
    def _identity_meta(
        *, host_session_id: str, host_kind: str, host_agent_id: str, project_id: str, session_id: str
    ) -> dict[str, str]:
        from .host_identity_wire import (
            META_AIDOCS_HOST_AGENT,
            META_AIDOCS_HOST_KIND,
            META_AIDOCS_HOST_SESSION,
            META_AIDOCS_PROJECT_ID,
            META_AIDOCS_SESSION_ID,
        )

        meta = {
            META_AIDOCS_HOST_SESSION: host_session_id,
            META_AIDOCS_HOST_KIND: host_kind,
            META_AIDOCS_PROJECT_ID: project_id,
            META_AIDOCS_SESSION_ID: session_id,
        }
        if host_agent_id:
            meta[META_AIDOCS_HOST_AGENT] = host_agent_id
        return meta

    def attach_lifecycle(
        self,
        project_root: Path,
        *,
        host_session_id: str,
        host_kind: str,
        host_agent_id: str,
        session_id: str,
        timeout: float = 3.0,
    ) -> dict:
        """INTERNAL lifecycle attach (#1095 step 4; r0b2 804329fc-66d item 4).

        Called by SubagentStart / SessionStart with the TRUSTED, host-measured
        hook identity -- a hook is not an MCP tools/call, so the request
        ContextVars ``dispatch`` reads do not exist there. These identity
        fields are never on the public xaacp_attach schema and never come from
        a model. The parent host session must already hold a local managed
        binding to ``session_id``; the gate then derives the actor (the
        subagent axis from host_agent_id) exactly as for any forwarded call.
        Bounded by ``timeout``; the caller owes a failure to the outbox.
        """
        hsid = str(host_session_id or "").strip()
        hkind = str(host_kind or "").strip()
        sid = str(session_id or "").strip()
        if not hsid or not hkind or hkind == "unknown" or not sid:
            return _error("forbidden", "lifecycle attach requires a host-measured identity")
        # A NAMED-HOST lookup: a hook or the attach outbox names this host; it
        # is not the request's caller (there is no request in a hook).
        from .managed_mode_service import ManagedModeService, resolve_named_host_session

        try:
            bound = resolve_named_host_session(ManagedModeService(), project_root, host_session_id=hsid)
        except Exception as exc:  # noqa: BLE001
            return _error("forbidden", f"managed binding unreadable: {type(exc).__name__}")
        if bound != sid:
            return _error(
                "needs_binding",
                "the parent host session holds no managed binding to this session",
                remedy=f"ai_session(mode='connect', session_id='{sid}')",
            )
        meta = self._identity_meta(
            host_session_id=hsid,
            host_kind=hkind,
            host_agent_id=str(host_agent_id or "").strip(),
            project_id=self._project_id,
            session_id=sid,
        )
        previous = self._timeout
        self._timeout = min(float(timeout), previous) if timeout else previous
        try:
            # #1074 round 3: no gate-selection preflight (see dispatch). The
            # gate verifies this caller's claimed project identity + ACL itself.
            return self._tool_call("ai_msg", {"mode": "xaacp_attach", "session_id": sid}, meta)
        finally:
            self._timeout = previous

    def connect_and_attach(
        self, project_root: Path, *, session_id: str, confirm_token: str = ""
    ) -> dict:
        """Attach the CALLER on the gate as part of its explicit local connect.

        First an explicit xaacp_attach (request identity, same path as every
        forwarded call). If the gate says the caller has no gate-side binding,
        THIS explicit connect performs the gate's two-phase ai_session(connect)
        and relays its confirmation; the operator re-invokes the local connect
        with that confirm_token. Never reached from an ordinary XAACP call.
        """
        sid = str(session_id or "").strip()
        first = self.dispatch(project_root, mode="xaacp_attach", session_id=sid)
        if not _gate_says_bind_needed(first):
            return first
        from .mcp_server_runtime_helpers import (
            current_calling_agent_id,
            current_calling_host_kind,
            current_calling_host_session_id,
        )

        meta = self._identity_meta(
            host_session_id=str(current_calling_host_session_id() or "").strip(),
            host_kind=str(current_calling_host_kind() or "").strip(),
            host_agent_id=str(current_calling_agent_id() or "").strip(),
            project_id=self._project_id,
            session_id=sid,
        )
        connect_args = {"mode": "connect", "session_id": sid}
        if confirm_token:
            connect_args["confirm_token"] = str(confirm_token)
        bound = self._tool_call("ai_session", connect_args, meta)
        if bound.get("confirmed") is True and str(bound.get("session_id") or "") == sid:
            return self.dispatch(project_root, mode="xaacp_attach", session_id=sid)
        if str(bound.get("_error") or "") == "confirm_required" and bound.get("confirm_token"):
            return {
                "ok": False,
                "status": "confirm_required",
                "error": (
                    "this caller has no binding on the gate yet; binding it there "
                    "is part of this connect and needs confirmation"
                ),
                "action": "xaacp_gate_connect",
                "session_id": sid,
                "confirm_token": bound.get("confirm_token"),
                "summary": bound.get("summary", ""),
                "remedy": (
                    f"ai_session(mode='connect', session_id='{sid}', "
                    "confirm_token=<the token above>)"
                ),
            }
        return {
            "ok": False,
            "status": "forbidden",
            "error": "gate-side session bind failed",
            "bind_result": bound,
        }



    def claim_seat(
        self,
        project_root: Path,
        *,
        session_id: str,
        role: str,
        confirm_token: str = "",
    ) -> dict:
        """Claim a conductor/co-conductor seat through the gate's ai_seat door.

        The public messaging surface never exposes a seat-claim mode. We first
        establish the same authenticated actor/session binding XAACP messaging
        uses, then invoke the gate's existing seat lifecycle tool.
        """
        seat = str(role or "").strip().lower()
        if seat not in {"conductor", "co_conductor"}:
            return _error("invalid", "remote XAACP seat claims are conductor/co_conductor only")
        sid = str(session_id or "").strip()
        # #1095 step 4: seat entry is an explicit actor lifecycle event, so it
        # ATTACHES the candidate explicitly. It used to probe with a directory
        # READ whose failure triggered the bridge's auto-connect -- a read used
        # as a hidden registration door. A missing gate binding now surfaces as
        # needs_binding (remedy: explicit ai_session(connect)).
        ready = self.dispatch(project_root, mode="xaacp_attach", session_id=sid)
        if not ready.get("ok"):
            return ready

        from .mcp_server_runtime_helpers import (
            current_calling_host_kind,
            current_calling_host_session_id,
        )
        from .host_identity_wire import (
            META_AIDOCS_HOST_KIND,
            META_AIDOCS_HOST_SESSION,
            META_AIDOCS_PROJECT_ID,
            META_AIDOCS_SESSION_ID,
        )

        hsid = str(current_calling_host_session_id() or "").strip()
        hkind = str(current_calling_host_kind() or "").strip()
        if not hsid or not hkind or hkind == "unknown":
            return _error("forbidden", "caller has no canonical host identity for remote seat claim")
        meta = {
            META_AIDOCS_HOST_SESSION: hsid,
            META_AIDOCS_HOST_KIND: hkind,
            META_AIDOCS_PROJECT_ID: self._project_id,
            META_AIDOCS_SESSION_ID: sid,
        }
        args = {
            "mode": "enter" if seat == "conductor" else "co-enter",
            "session_id": sid,
        }
        if confirm_token:
            args["confirm_token"] = str(confirm_token)
        out = self._tool_call("ai_seat", args, meta)
        if not isinstance(out, dict):
            return _error("unavailable", "gate ai_seat returned a non-object")
        if out.get("error") or out.get("status") in {"forbidden", "occupied", "unavailable", "invalid", "refused"}:
            return out
        if str(out.get("mode") or "") not in {"conductor", "co_conductor"}:
            return _error("refused", "gate ai_seat did not confirm the requested seat", seat_result=out)
        return {
            "ok": True,
            "status": "claimed",
            "session_id": sid,
            "role": seat,
            "remote_result": out,
        }

    def _seat_lifecycle_call(
        self,
        project_root: Path,
        *,
        session_id: str,
        role: str,
        seat_args: dict,
        attach: bool = True,
    ) -> dict:
        """The shared door for the seat lifecycle modes that are not a claim.

        ONE HOME OR NONE. The measured defect was a succession that went to
        local SQLite while the claim went to the gate: the gate's registry held
        the seat, the local copy did not, and the operator was told 'occupied'
        and 'vacant' about the same seat inside one minute. Succession and
        release now travel the SAME authenticated route the claim does.
        """
        seat = str(role or "").strip().lower()
        if seat and seat not in {"conductor", "co_conductor"}:
            return _error("invalid", "remote XAACP seats are conductor/co_conductor only")
        sid = str(session_id or "").strip()
        # #1095 step 4: succession is an occupancy lifecycle event and attaches
        # the successor explicitly; RELEASE never mints a missing actor merely
        # to release (r0b2 804329fc-66d item 2), so it skips the attach.
        if attach:
            ready = self.dispatch(project_root, mode="xaacp_attach", session_id=sid)
            if not ready.get("ok"):
                return ready

        from .mcp_server_runtime_helpers import (
            current_calling_host_kind,
            current_calling_host_session_id,
        )
        from .host_identity_wire import (
            META_AIDOCS_HOST_KIND,
            META_AIDOCS_HOST_SESSION,
            META_AIDOCS_PROJECT_ID,
            META_AIDOCS_SESSION_ID,
        )

        hsid = str(current_calling_host_session_id() or "").strip()
        hkind = str(current_calling_host_kind() or "").strip()
        if not hsid or not hkind or hkind == "unknown":
            return _error(
                "forbidden", "caller has no canonical host identity for a remote seat call"
            )
        meta = {
            META_AIDOCS_HOST_SESSION: hsid,
            META_AIDOCS_HOST_KIND: hkind,
            META_AIDOCS_PROJECT_ID: self._project_id,
            META_AIDOCS_SESSION_ID: sid,
        }
        out = self._tool_call("ai_seat", {**seat_args, "session_id": sid}, meta)
        if not isinstance(out, dict):
            return _error("unavailable", "gate ai_seat returned a non-object")
        return out

    def succeed_seat(
        self,
        project_root: Path,
        *,
        session_id: str,
        role: str,
        reason: str = "",
    ) -> dict:
        """Inherit a seat on the gate — the authority that owns the registry.

        No grace knob crosses the wire: the gate applies its own floor, and a
        claimant that could name the grace could name zero.
        """
        return self._seat_lifecycle_call(
            project_root,
            session_id=session_id,
            role=role,
            seat_args={"mode": "succeed", "role": str(role or "").strip().lower(),
                       "reason": str(reason or "")},
        )

    def release_seat(
        self,
        project_root: Path,
        *,
        session_id: str,
        role: str = "",
        reason: str = "",
    ) -> dict:
        """Hand back the CALLER'S OWN seat on the gate. No actor crosses the wire.

        The gate answers ai_seat(exit) with ITS conductor_mode_exit envelope
        ({seat_released, seat_release: {ok, status, ...}}), which carries no
        top-level ``ok``; the local exit reads ``ok`` and so reported
        ``seat_released: false`` for a seat the gate HAD released (live
        2026-11-15). The release verdict is the nested ``seat_release`` --
        the authority's own result -- so that is what this returns. A refusal
        (top-level ``ok``/``error``) passes through unchanged.
        """
        out = self._seat_lifecycle_call(
            project_root,
            session_id=session_id,
            role=role,
            seat_args={"mode": "exit", "role": str(role or "").strip().lower()},
            attach=False,
        )
        inner = out.get("seat_release")
        if "ok" not in out and isinstance(inner, dict) and "ok" in inner:
            return {**inner, "ok": inner.get("ok") is True, "remote_result": out}
        return out

    #: Bounded transport retry for operator_append (#1061).
    OPERATOR_APPEND_MAX_ATTEMPTS = 3

    def operator_append(
        self,
        *,
        session_id: str,
        target_actor_id: str,
        body: str,
        subject: str,
        causal_ref: str,
        operator_principal: dict,
        transport: str,
    ) -> dict:
        """Append an operator-origin stream entry ON THE AUTHORITY (#1061).

        The SUBJECT is the sender's (the bridge sets it); the authority never
        derives one. Carrying it needs a protocol-2 gate (marker-verified).

        Executed gate-side by ``conductor_comms.xaacp_operator_append`` behind
        the gate-resolved org-admin principal check; this edge only carries
        the request with its own gate credential. Idempotent at the authority
        on (session_id, origin='operator', causal_ref), so a transport retry
        can never create a second entry. Transport failure: bounded retry, then
        a named ``unavailable``.
        """
        from .mcp_server_runtime_helpers import current_calling_host_kind, current_calling_host_session_id
        from .host_identity_wire import (
            META_AIDOCS_HOST_KIND,
            META_AIDOCS_HOST_SESSION,
            META_AIDOCS_PROJECT_ID,
            META_AIDOCS_SESSION_ID,
            META_AIDOCS_STREAM_OP,
        )

        sid = str(session_id or "").strip()
        if not sid:
            return _error("invalid", "operator_append requires session_id")
        # #1235: A NATIVE ENVELOPE. The op rides in _meta, and the gate honours
        # it only on a request it verified as THIS install's proven native edge
        # (per-request signature) -- so it needs the host identity that makes
        # the request native. The prompting host session (UPS) is the request's
        # own identity, or the bridge's host-measured attribution; with neither
        # nothing is sent (fail closed), never a non-native op.
        principal = dict(operator_principal or {})
        hsid = str(current_calling_host_session_id() or "").strip() or str(
            principal.get("host_session_id") or ""
        ).strip()
        hkind = str(current_calling_host_kind() or "").strip()
        if not hkind or hkind == "unknown":
            hkind = "claude_code"
        if not hsid:
            return _error(
                "forbidden",
                "operator_append needs the prompting host session to send a native, "
                "proof-verified request (#1235); nothing was sent",
            )
        meta = {
            META_AIDOCS_HOST_SESSION: hsid,
            META_AIDOCS_HOST_KIND: hkind,
            META_AIDOCS_PROJECT_ID: self._project_id,
            META_AIDOCS_SESSION_ID: sid,
            META_AIDOCS_STREAM_OP: {
                "op": "operator_append",
                "target_actor_id": str(target_actor_id or ""),
                "body": str(body or ""),
                "subject": str(subject or ""),
                "causal_ref": str(causal_ref or ""),
                "operator_principal": principal,
                "transport": str(transport or ""),
            },
        }
        # The tool arguments carry NO op: a plain timeout-0 wait_next shape.
        args = {"mode": "wait_next", "session_id": sid, "timeout_seconds": 0.0}
        last: dict = {}
        for _attempt in range(self.OPERATOR_APPEND_MAX_ATTEMPTS):
            # Transport retry only (idempotent at the authority on causal_ref);
            # an old gate is refused before anything is sent, never retried.
            last = self._protocol_call("ai_msg", args, meta, session_id=sid)
            if isinstance(last, dict) and last.get("status") == "incompatible_gate":
                return last
            if not (
                isinstance(last, dict)
                and last.get("ok") is False
                and last.get("status") == "unavailable"
                and "unreachable" in str(last.get("error") or "")
            ):
                return last
        return {**last, "attempts": self.OPERATOR_APPEND_MAX_ATTEMPTS}


class UnavailableXaacpAuthority:
    """A bound project whose single XAACP authority cannot be reached/configured."""

    def __init__(self, reason: str, *, project_id: str = "") -> None:
        self.reason = reason
        # BOUND with an unusable credential: the exact project it was resolved
        # for. UNRESOLVABLE: blank -- nothing replayable may be minted from it.
        self.pinned_project_id = str(project_id or "").strip()

    def dispatch(self, project_root: Path, **payload: Any) -> dict:
        return _error("unavailable", self.reason)

    def operator_append(self, **_kwargs: Any) -> dict:
        return _error("unavailable", self.reason)

    # #1095 step 4: an unreachable authority can attach nothing; the lifecycle
    # caller owes the attach to the outbox, and connect reports it honestly.
    def attach_lifecycle(self, project_root: Path, **_kwargs: Any) -> dict:
        return _error("unavailable", self.reason)

    def connect_and_attach(self, project_root: Path, **_kwargs: Any) -> dict:
        return _error("unavailable", self.reason)

    def claim_seat(
        self,
        project_root: Path,
        *,
        session_id: str,
        role: str,
        confirm_token: str = "",
    ) -> dict:
        return _error("unavailable", self.reason)

    # AN UNREACHABLE AUTHORITY IS NOT A LICENCE TO WRITE THE LOCAL COPY. Every
    # seat-lifecycle door refuses identically here; a fallback on any one of
    # them is how the registry forks into two universes that both say ok.
    def succeed_seat(
        self,
        project_root: Path,
        *,
        session_id: str,
        role: str,
        reason: str = "",
    ) -> dict:
        return _error("unavailable", self.reason)

    def release_seat(
        self,
        project_root: Path,
        *,
        session_id: str,
        role: str = "",
        reason: str = "",
    ) -> dict:
        return _error("unavailable", self.reason)

def remote_authority_for(project_root: Path):
    """Return remote authority for a cloud-bound project, ``None`` iff PROVEN local.

    Critical anti-fork rule: once a canonical project id exists, missing hub
    credentials produce an UNAVAILABLE authority, never a fallback local write.
    The same rule now holds one step earlier (#1095, r0b2 dddda188-dad): an
    UNRESOLVABLE project identity is also UNAVAILABLE, never "local".
    """
    root = Path(project_root)
    ident = classify_xaacp_project(root)
    if ident.state == XAACP_PROJECT_LOCAL:
        # PROVEN local (or gate-side execution): the local-only floor is
        # untouched.
        return None
    if ident.state == XAACP_PROJECT_UNRESOLVABLE:
        return UnavailableXaacpAuthority(
            f"this project's canonical identity could not be read ({ident.reason}); "
            "refusing to fork XAACP into local SQLite on an unknown answer"
        )
    return _remote_authority_with_credential(root, ident.project_id)


#: The three answers to "which XAACP registry owns this project". There is no
#: fourth: an unreadable identity is UNRESOLVABLE, never folded into LOCAL.
XAACP_PROJECT_BOUND = "bound"
XAACP_PROJECT_LOCAL = "local"
XAACP_PROJECT_UNRESOLVABLE = "unresolvable"


@dataclass(frozen=True)
class XaacpProjectIdentity:
    state: str
    project_id: str = ""
    reason: str = ""


def classify_xaacp_project(project_root: Path) -> XaacpProjectIdentity:
    """WHICH PROJECT AM I, for XAACP -- typed, credential-free (#1095 step 4).

      BOUND(project_id)  cloud-bound: the gate owns the registry; no local
                         xaacp row may be written or refreshed.
      LOCAL              PROVEN local-unregistered (the registration store is
                         absent or has no row for this root), or gate-side
                         execution, which IS the canonical copy.
      UNRESOLVABLE       the question could not be answered (the config or the
                         registration store is unreadable). Treated as neither
                         local nor bound by every caller: no local write, no
                         fallback authority, owed debt stays owed.

    ``remote_authority_for``, the liveness touch and the attach-outbox scope
    proof all read THIS, so "cloud-bound" and "local" have one definition.
    """
    from .mcp_server_runtime_helpers import current_gate_principal

    # Gate execution IS the canonical copy. Forwarding again would recurse.
    if current_gate_principal():
        return XaacpProjectIdentity(XAACP_PROJECT_LOCAL, reason="gate_canonical_copy")

    root = Path(project_root)
    try:
        from .config import get_setting

        project_id = str(
            get_setting("sync.vps_hub_project_id", project_root=root, default="") or ""
        ).strip()
    except Exception as exc:  # noqa: BLE001 -- an unreadable config is not "unset"
        return XaacpProjectIdentity(
            XAACP_PROJECT_UNRESOLVABLE, reason=f"config_unreadable: {type(exc).__name__}"
        )
    if project_id:
        return XaacpProjectIdentity(XAACP_PROJECT_BOUND, project_id=project_id)
    # CANONICAL IDENTITY, NOT THE BACKLOG'S CONVERGENCE VERDICT (#981). The
    # backlog helper answers "converged enough to exchange rows" (needs an
    # org); XAACP asks "which project am I" -- borrowing the stricter verdict
    # once turned a missing org into a missing project and forked XAACP.
    try:
        from . import project_binding_resolver as pbr

        binding = pbr.resolve(root)
    except Exception as exc:  # noqa: BLE001 -- an unanswerable identity is NOT local
        return XaacpProjectIdentity(
            XAACP_PROJECT_UNRESOLVABLE, reason=f"resolver_raised: {type(exc).__name__}"
        )
    project_id = str(binding.project_id or "").strip()
    if project_id:
        return XaacpProjectIdentity(XAACP_PROJECT_BOUND, project_id=project_id)
    reason = str(getattr(binding, "reason", "") or "")
    if reason == pbr.REASON_LOCAL_UNREGISTERED:
        return XaacpProjectIdentity(XAACP_PROJECT_LOCAL, reason=reason)
    # REASON_LOCAL_REGISTRY_ERROR (or any other non-answer) is UNKNOWN.
    return XaacpProjectIdentity(XAACP_PROJECT_UNRESOLVABLE, reason=reason or "no_answer")


def _remote_authority_with_credential(root: Path, project_id: str):
    """The credential half of ``remote_authority_for`` for a project that
    ``canonical_project_id_for`` already proved cloud-bound."""
    # THE GATE CREDENTIAL, NOT THE LOCAL ONE. `resolve_operator_token` answers
    # "what proves me to THIS MACHINE" — a local `identity_tokens` row the gate
    # has never issued. Presenting it to the hub is a guaranteed 401, and this
    # function used to do exactly that on every XAACP call.
    #
    # What the operator saw was not "your credential is wrong". `_tool_call`
    # flattens every failure into an error dict, `dispatch` reads the missing
    # "project" key as an EMPTY SELECTION, and reports it as
    # "gate project selection does not match this local project's binding" —
    # an auth failure wearing a project conflict's clothes. Measured
    # 2026-09-01: the same gate tool called with the LABELLED credential
    # returned the project correctly.
    #
    # And the 401s are not free: repeated failed requests can get a machine
    # rate-limited at the gate's edge, including the sign-in that would
    # refresh the credential (#992). So an unusable
    # credential must refuse HERE, before the socket, spending no request —
    # the same rule `_probe_the_gate` follows for the same reason.
    # RENEW BEFORE PRESENTING (#1000), the same door local_cloud_link and the
    # backlog sitter already use. `ensure_gate_credential` is, by its own
    # commit, "the one door every cloud caller goes through"; XAACP called
    # `cached_gate_credential` directly and so turned an EXPIRED-BUT-RENEWABLE
    # credential into a terminal `gate_token_expired`. An unattended surface
    # went dark an hour after each sign-in and stayed dark until a human opened
    # a browser — for a credential the machine could have refreshed itself.
    #
    # THIS DOES NOT WEAKEN THE RULE ABOVE. That comment forbids spending a
    # request on a credential the authority will REJECT; a renewal is not that
    # request — it is the one that ends the rejection, and #992's sting is
    # precisely that the ban blocks the sign-in which would have fixed it.
    # `ensure_gate_credential` returns the cached credential untouched when it
    # is live and its hourly permission answer is fresh, so the ordinary call
    # spends nothing, and it self-limits to ONE attempt per window recorded on
    # disk — the retry loop that banned this machine cannot re-form here.
    from .gate_credential_renewal import ensure_gate_credential
    from .operator_token_resolution import GATE_CRED_OK, GATE_CRED_REMEDY

    # THE DOOR IS THE SOLE DECISION. Every credential state reaches it — expired
    # above all. That is the #1000 bypass this change exists to end: an
    # expired-but-renewable credential must renew, not go terminal.
    #
    # TWO WRONG TURNS ON THE WAY HERE, both recorded because the second one
    # only looked right:
    #
    #   * The first cut read `cached_gate_credential` and treated an expired
    #     credential as terminal — the #1000 bypass this change exists to end.
    #   * The second added a cached PRE-CHECK that refused REJECTED / ABSENT /
    #     LOCAL_ONLY / no-refresh before the door. MEASURED 2026-09-07 against a
    #     copy of the live cache, that was wrong twice over. The door already
    #     answers unusable for absent and local-only on its own, so those
    #     branches were dead weight; and refusing on REJECTED was actively
    #     harmful — it would refuse forever after ONE 401 even when a refresh
    #     could repair it. #992's latch exists to stop the same rejected token
    #     being PRESENTED again; a renewal mints a DIFFERENT token, which is the
    #     remedy, not the retry. The bound on renewal attempts is the door's own
    #     one-per-window record on disk, not a caller's guesswork.
    #
    # Reading it twice was also a defect in itself: the cached read and the door
    # do not share a read, so any divergence produced a caller that had
    # CLASSIFIED one credential and PRESENTED another — the substitute-from-a-
    # broader-layer shape #1001 forbids for session identity, and it made
    # behaviour depend on what else had run in the process.
    outcome = ensure_gate_credential(project_root=root)
    cred = outcome.credential
    if cred.reason != GATE_CRED_OK or not cred.token:
        # DISTINGUISH THE TWO DEAD ENDS, because they have different remedies
        # and only one of them is the operator's to act on.
        if getattr(cred, "renewable", False):
            remedy = (
                "renewal was attempted and did not restore it"
                f"{': ' + outcome.reason if outcome.reason else ''}"
            )
        else:
            from .operator_token_resolution import GATE_CRED_REJECTED

            # #1118 F6: NAME THE CAUSE. A latched credential failed because the
            # authority refused it; the missing refresh is only why it cannot
            # be repaired here. Saying just "no refresh" hid the refusal.
            cause = (
                "the authority refused this exact credential (latched, #992) and "
                "there is no refresh credential to renew from"
                if cred.reason == GATE_CRED_REJECTED
                else "there is no refresh credential to renew from"
            )
            remedy = f"{cause} — sign in again from the Dashboard: {GATE_CRED_REMEDY}"
        # THE ORIGINAL CLAUSE IS LOAD-BEARING AND STAYS VERBATIM. #54 and #981
        # match on "refusing to fork XAACP into local SQLite" — the promise
        # that a credential outage never silently becomes a second, divergent
        # local mailbox. The renewal remedy is APPENDED; it does not reword the
        # guarantee it sits beside.
        return UnavailableXaacpAuthority(
            f"project is cloud-bound but this machine holds no usable gate "
            f"credential ({cred.reason}); refusing to fork XAACP into local "
            f"SQLite, and spending no request on a credential the authority "
            f"will not accept. {remedy}",
            project_id=project_id,
        )
    token = cred.token
    try:
        from .config import get_setting

        base_url = str(get_setting("sync.vps_hub_url", project_root=root, default=DEFAULT_GATE_URL) or DEFAULT_GATE_URL)
    except Exception:
        base_url = DEFAULT_GATE_URL
    # #1074 round 6: this install's per-call proof signer, when the cached
    # credential's family and the keystore's active key agree. None => no
    # proof => the gate answers native_edge_unverified with the sign-in remedy.
    try:
        from .native_install_client import load_request_signer

        signer = load_request_signer()
    except Exception:  # noqa: BLE001 -- an unreadable keystore proves nothing
        signer = None
    def _renew_after_401(refused: str) -> str:
        # THE SAME ONE DOOR, asked again only because the gate refused the
        # bearer this authority was built with (2026-10-18: a long park
        # outlives a 3600 s bearer). After `record_gate_answer` filed that
        # 401, an expiry-shaped refusal reads EXPIRED-renewable and the door
        # renews it; a latched one reads REJECTED and the door returns no
        # bearer, so nothing is resent. A different current bearer (another
        # process already renewed) is handed back as-is.
        renewed = ensure_gate_credential(project_root=root).credential
        if renewed.reason != GATE_CRED_OK or not renewed.token or renewed.token == refused:
            return ""
        return renewed.token

    return RemoteMcpXaacpAuthority(
        base_url=base_url,
        token=token,
        project_id=project_id,
        native_signer=signer,
        renew_credential=_renew_after_401,
        # Looked up by NAME at call time, so the store reader is one function.
        current_bearer=lambda: current_gate_bearer(root),
    )


def current_gate_bearer(project_root: Path | None) -> str:
    """The bearer a forwarded request should present NOW, or "" (2026-10-18).

    Operator decision: "a token expiring must not affect an XAACP wait." A
    park reuses one authority for every 20 s slice, so the bearer is taken
    per request from the credential store, never from the copy captured when
    the authority was built (the authority itself is NOT re-resolved).

      * ONE local read (``cached_gate_credential``). A live bearer whose own
        recorded expiry is outside the refresh-ahead margin
        (``RENEW_EARLY_SECONDS``) is returned as-is: no network, no renewal --
        it is simply whatever the last renewal, here or elsewhere, stored. An
        unknown expiry is not inferred (#627); the 401 backstop covers it.
        An hourly authz recheck alone is NOT a reason to renew here.
      * Inside the margin, or already expired: the one door,
        ``ensure_gate_credential``, which renews claim-serialised (one
        presenter per refresh, #1118 D5) and returns what it holds.
      * Refused (#992 latch), absent, local-only: also the door, which
        answers them unusable with no network; that, or a renewal that
        produced nothing usable, is "" -- the caller sends nothing.
    Never raises.
    """
    try:
        from .operator_token_resolution import (
            GATE_CRED_OK,
            RENEW_EARLY_SECONDS,
            _iso_in,
            cached_gate_credential,
        )

        cred = cached_gate_credential()
        if cred.reason == GATE_CRED_OK and cred.token:
            expiry = str(getattr(cred, "expires_at", "") or "")
            if not expiry or expiry > _iso_in(RENEW_EARLY_SECONDS):
                return cred.token
        # Every other answer -- inside the margin, expired, latched, absent,
        # local-only -- is the DOOR's to decide (one decision, one place). It
        # spends a request only to renew a renewable credential; a latched or
        # absent one comes back unusable with no network at all.
        from . import gate_credential_renewal as _gcr

        held = _gcr.ensure_gate_credential(project_root=project_root).credential
        if held.reason == GATE_CRED_OK and held.token:
            return str(held.token)
        return ""
    except Exception:  # noqa: BLE001 -- an unreadable store is no credential
        return ""
